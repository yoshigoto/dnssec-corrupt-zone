"""MTL-ML-DSA-44 signing primitives for DNSSEC RRsets."""

from __future__ import annotations

import os

from Crypto.Hash import cSHAKE128
import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataset
import dns.rdatatype
from dns.rdtypes.ANY.RRSIG import RRSIG
from cryptography.hazmat.primitives.asymmetric import mldsa

MTL_MLDSA44_ALGORITHM = 19
SID_SIZE = 32
RANDOMIZER_SIZE = 16
HASH_SIZE = 16
MLDSA44_SIGNATURE_SIZE = 2420


def _leaf_hash(sid: bytes, randomizer: bytes, index: int, message: bytes) -> bytes:
    data = sid + randomizer + index.to_bytes(8, "big") + b"\x00" + message
    return cSHAKE128.new(data=data, custom=b"MTLLEAF").read(HASH_SIZE)


def _internal_hash(
    sid: bytes, left: int, right: int, left_hash: bytes, right_hash: bytes
) -> bytes:
    data = (
        sid
        + left.to_bytes(8, "big")
        + right.to_bytes(8, "big")
        + left_hash
        + right_hash
    )
    return cSHAKE128.new(data=data, custom=b"MTLINT").read(HASH_SIZE)


def _binary_ladder_blocks(message_count: int) -> list[tuple[int, int]]:
    blocks = []
    left = 0
    remaining = message_count
    while remaining:
        width = 1 << (remaining.bit_length() - 1)
        blocks.append((left, left + width - 1))
        left += width
        remaining -= width
    return blocks


def _canonical_owner(owner: dns.name.Name, origin: dns.name.Name) -> dns.name.Name:
    return owner if owner.is_absolute() else owner.derelativize(origin)


def _rrsig_template(
    owner: dns.name.Name,
    rrset: dns.rdataset.Rdataset,
    dnskey: dns.rdata.Rdata,
    signer: dns.name.Name,
    inception: int,
    expiration: int,
) -> RRSIG:
    labels = len(owner) - 1
    if owner.is_wild():
        labels -= 1
    return RRSIG(
        rrset.rdclass,
        dns.rdatatype.RRSIG,
        rrset.rdtype,
        MTL_MLDSA44_ALGORITHM,
        labels,
        rrset.ttl,
        expiration,
        inception,
        dns.dnssec.key_id(dnskey),
        signer,
        b"",
    )


def sign_rrsets(
    rrsets: list[tuple[dns.name.Name, dns.rdataset.Rdataset]],
    private_key: mldsa.MLDSA44PrivateKey,
    dnskey: dns.rdata.Rdata,
    signer: dns.name.Name,
    origin: dns.name.Name,
    inception: int,
    expiration: int,
) -> list[tuple[dns.name.Name, RRSIG]]:
    if not rrsets:
        return []
    if dnskey.algorithm != MTL_MLDSA44_ALGORITHM:
        raise ValueError("MTL-ML-DSA signing requires a DNSKEY with algorithm 19")
    if private_key.public_key().public_bytes_raw() != dnskey.key:
        raise ValueError("private key does not match the MTL-ML-DSA DNSKEY")

    ordered_rrsets = sorted(
        rrsets,
        key=lambda item: (
            _canonical_owner(item[0], origin),
            int(item[1].rdtype),
        ),
    )
    sid = os.urandom(SID_SIZE)
    leaf_data = []
    for index, (owner, rrset) in enumerate(ordered_rrsets):
        absolute_owner = _canonical_owner(owner, origin)
        template = _rrsig_template(
            absolute_owner, rrset, dnskey, signer, inception, expiration
        )
        message = dns.dnssec._make_rrsig_signature_data(  # type: ignore[attr-defined]
            (absolute_owner, rrset), template, origin
        )
        randomizer = os.urandom(RANDOMIZER_SIZE)
        leaf_data.append(
            (
                owner,
                template,
                randomizer,
                _leaf_hash(sid, randomizer, index, message),
            )
        )

    blocks = _binary_ladder_blocks(len(leaf_data))
    nodes: dict[tuple[int, int], bytes] = {
        (index, index): leaf[3] for index, leaf in enumerate(leaf_data)
    }
    for block_left, block_right in blocks:
        block_width = block_right - block_left + 1
        width = 1
        while width < block_width:
            for left in range(block_left, block_right + 1, 2 * width):
                middle = left + width
                right = left + 2 * width - 1
                nodes[(left, right)] = _internal_hash(
                    sid,
                    left,
                    right,
                    nodes[(left, middle - 1)],
                    nodes[(middle, right)],
                )
            width *= 2

    ladder_payload = (
        b"\x00\x00"
        + sid
        + len(blocks).to_bytes(2, "big")
        + b"".join(
            left.to_bytes(8, "big")
            + right.to_bytes(8, "big")
            + nodes[(left, right)]
            for left, right in blocks
        )
    )
    ladder_signature = private_key.sign(ladder_payload)
    if len(ladder_signature) != MLDSA44_SIGNATURE_SIZE:
        raise ValueError("cryptography returned an invalid ML-DSA-44 signature length")
    signed_ladder = (
        ladder_payload
        + len(ladder_signature).to_bytes(4, "big")
        + ladder_signature
    )

    signatures = []
    for index, (owner, template, randomizer, _leaf) in enumerate(leaf_data):
        block_left, block_right = next(
            (left, right) for left, right in blocks if left <= index <= right
        )
        block_width = block_right - block_left + 1
        sibling_hashes = []
        width = 1
        while width < block_width:
            position = (index - block_left) // width
            group_left = block_left + (position // 2) * (2 * width)
            if position % 2 == 0:
                sibling_left = group_left + width
                sibling_right = sibling_left + width - 1
            else:
                sibling_left = group_left
                sibling_right = group_left + width - 1
            sibling_hashes.append(nodes[(sibling_left, sibling_right)])
            width *= 2

        mtl_signature = (
            b"\x00\x00"
            + sid
            + randomizer
            + index.to_bytes(8, "big")
            + block_left.to_bytes(8, "big")
            + block_right.to_bytes(8, "big")
            + len(sibling_hashes).to_bytes(2, "big")
            + b"".join(sibling_hashes)
            + signed_ladder
        )
        signatures.append((owner, template.replace(signature=mtl_signature)))
    return signatures
