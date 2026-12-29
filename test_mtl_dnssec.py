from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest

from Crypto.Hash import cSHAKE128
import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.zone
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

import corrupt_zone
from scripts import dnssec_mldsa_keygen

IN = dns.rdataclass.IN
ORIGIN = dns.name.from_text("example.")


def verify_mtl_rrsig(
    owner: dns.name.Name,
    rrset: dns.rdataset.Rdataset,
    rrsig: dns.rdata.Rdata,
    dnskey: dns.rdata.Rdata,
) -> bool:
    data = rrsig.signature
    sid = data[2:34]
    randomizer = data[34:50]
    leaf_index = int.from_bytes(data[50:58], "big")
    rung_left = int.from_bytes(data[58:66], "big")
    rung_right = int.from_bytes(data[66:74], "big")
    sibling_count = int.from_bytes(data[74:76], "big")
    offset = 76
    siblings = []
    for _ in range(sibling_count):
        siblings.append(data[offset : offset + 16])
        offset += 16

    ladder_start = offset
    ladder_flags = data[offset : offset + 2]
    ladder_sid = data[offset + 2 : offset + 34]
    rung_count = int.from_bytes(data[offset + 34 : offset + 36], "big")
    payload_end = offset + 36 + rung_count * 32
    ladder_payload = data[ladder_start:payload_end]
    offset = payload_end
    signature_length = int.from_bytes(data[offset : offset + 4], "big")
    offset += 4
    ladder_signature = data[offset : offset + signature_length]
    if offset + signature_length != len(data):
        return False
    if ladder_flags != b"\x00\x00" or ladder_sid != sid:
        return False

    try:
        mldsa.MLDSA44PublicKey.from_public_bytes(dnskey.key).verify(
            ladder_signature, ladder_payload
        )
    except (InvalidSignature, ValueError):
        return False

    message = dns.dnssec._make_rrsig_signature_data(  # type: ignore[attr-defined]
        (owner, rrset), rrsig, ORIGIN
    )
    leaf_input = (
        sid + randomizer + leaf_index.to_bytes(8, "big") + b"\x00" + message
    )
    digest = cSHAKE128.new(data=leaf_input, custom=b"MTLLEAF").read(16)
    node_left = leaf_index
    node_right = leaf_index
    width = 1
    for sibling in siblings:
        position = (leaf_index - rung_left) // width
        if position % 2 == 0:
            sibling_left = node_right + 1
            sibling_right = sibling_left + width - 1
            node_input = (
                sid
                + node_left.to_bytes(8, "big")
                + sibling_right.to_bytes(8, "big")
                + digest
                + sibling
            )
            node_right = sibling_right
        else:
            sibling_right = node_left - 1
            sibling_left = sibling_right - width + 1
            node_input = (
                sid
                + sibling_left.to_bytes(8, "big")
                + node_right.to_bytes(8, "big")
                + sibling
                + digest
            )
            node_left = sibling_left
        digest = cSHAKE128.new(data=node_input, custom=b"MTLINT").read(16)
        width *= 2

    for index in range(rung_count):
        rung_offset = ladder_start + 36 + index * 32
        left = int.from_bytes(data[rung_offset : rung_offset + 8], "big")
        right = int.from_bytes(data[rung_offset + 8 : rung_offset + 16], "big")
        rung_hash = data[rung_offset + 16 : rung_offset + 32]
        if (
            left == rung_left
            and right == rung_right
            and node_left == left
            and node_right == right
            and digest == rung_hash
        ):
            return True
    return False


class MtlDnssecTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.key_directory = Path(self.temporary_directory.name)
        self.zone_file = self.key_directory / "example.zone"
        self.private_keys = {}
        self.dnskeys = {}
        for flags in (257, 256):
            private_key = mldsa.MLDSA44PrivateKey.generate()
            base, public, private, _ds = dnssec_mldsa_keygen.key_file_contents(
                ORIGIN, 300, flags, private_key, 19
            )
            (self.key_directory / f"{base}.key").write_text(public, encoding="ascii")
            private_path = self.key_directory / f"{base}.private"
            private_path.write_text(private, encoding="ascii")
            self.private_keys[flags] = private_path
            self.dnskeys[flags] = dns.rdata.from_text(
                IN,
                dns.rdatatype.DNSKEY,
                public.split("DNSKEY ", 1)[1].strip(),
                ORIGIN,
            )
        self.zone = dns.zone.from_text(
            "@ 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300\n"
            "@ 300 IN NS ns.example.\n"
            "ns 300 IN A 192.0.2.53\n"
            "www 300 IN A 192.0.2.1\n"
            "mail 300 IN AAAA 2001:db8::1\n",
            origin=ORIGIN,
            relativize=True,
            check_origin=False,
        )

    def sign_zone(
        self, mode: str = "success", zone: dns.zone.Zone | None = None
    ) -> None:
        corrupt_zone.sign_zone_with_ldns_keys(
            zone if zone is not None else self.zone,
            self.zone_file,
            self.key_directory,
            mode,
        )

    def assert_mtl_signatures_valid(self, zone: dns.zone.Zone | None = None) -> None:
        zone = zone if zone is not None else self.zone
        found = 0
        for owner, node in zone.nodes.items():
            absolute_owner = owner.derelativize(ORIGIN)
            for rrsig_set in node.rdatasets:
                if rrsig_set.rdtype != dns.rdatatype.RRSIG:
                    continue
                for rrsig in rrsig_set:
                    if rrsig.algorithm != 19:
                        continue
                    found += 1
                    rrset = node.get_rdataset(IN, rrsig.type_covered)
                    self.assertIsNotNone(rrset)
                    self.assertEqual(rrsig_set.ttl, rrset.ttl)
                    dnskey = next(
                        key
                        for key in node_rdatasets(zone, ORIGIN, dns.rdatatype.DNSKEY)
                        if dns.dnssec.key_id(key) == rrsig.key_tag
                    )
                    self.assertTrue(
                        verify_mtl_rrsig(absolute_owner, rrset, rrsig, dnskey),
                        f"invalid MTL signature at {absolute_owner} "
                        f"for {dns.rdatatype.to_text(rrsig.type_covered)}",
                    )
        self.assertGreater(found, 0)

    def test_signing_includes_delegation_nsec_and_preserves_rrsig_ttl(self) -> None:
        zone = dns.zone.from_text(
            "@ 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300\n"
            "@ 300 IN NS ns.example.\n"
            "ns 300 IN A 192.0.2.53\n"
            "child 300 IN NS ns.child.example.\n"
            "child 300 IN DS 12345 19 2 "
            "0000000000000000000000000000000000000000000000000000000000000000\n"
            "ns.child 300 IN A 192.0.2.54\n",
            origin=ORIGIN,
            relativize=True,
            check_origin=False,
        )
        corrupt_zone.generate_nsec_records(zone)
        self.sign_zone(zone=zone)

        self.assert_mtl_signatures_valid(zone)
        delegation_rrsigs = zone.get_rdataset(
            dns.name.from_text("child", ORIGIN),
            dns.rdatatype.RRSIG,
            dns.rdatatype.NSEC,
        )
        self.assertIsNotNone(delegation_rrsigs)
        self.assertTrue(any(rrsig.algorithm == 19 for rrsig in delegation_rrsigs))

    def test_signing_uses_algorithm_19_mtl_signatures(self) -> None:
        self.sign_zone()

        self.assert_mtl_signatures_valid()
        dnskey_signature = next(
            rrsig
            for rrsig in self.zone.get_rdataset(
                ORIGIN, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY
            )
            if rrsig.algorithm == 19
        )
        soa_signature = next(
            rrsig
            for rrsig in self.zone.get_rdataset(
                ORIGIN, dns.rdatatype.RRSIG, dns.rdatatype.SOA
            )
            if rrsig.algorithm == 19
        )
        self.assertNotEqual(
            dnskey_signature.signature[2:34], soa_signature.signature[2:34]
        )

    def test_existing_dnskey_corruption_mode_breaks_mtl_signature(self) -> None:
        self.sign_zone()
        owner = ORIGIN.relativize(ORIGIN)
        node = self.zone.get_node(owner)
        rrsig_set = node.get_rdataset(IN, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY)
        mtl_rrsig = next(rrsig for rrsig in rrsig_set if rrsig.algorithm == 19)
        dnskey = next(
            key
            for key in self.zone.get_rdataset(ORIGIN, dns.rdatatype.DNSKEY)
            if dns.dnssec.key_id(key) == mtl_rrsig.key_tag
        )
        self.assertTrue(
            verify_mtl_rrsig(
                ORIGIN,
                self.zone.get_rdataset(ORIGIN, dns.rdatatype.DNSKEY),
                mtl_rrsig,
                dnskey,
            )
        )
        self.assertEqual(
            corrupt_zone.modify_child_zone(
                self.zone, "dnskey-rrsig-corrupt", None, dns.rdatatype.A
            ),
            1,
        )
        corrupted = self.zone.get_rdataset(
            ORIGIN, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY
        )
        corrupted_mtl = next(rrsig for rrsig in corrupted if rrsig.algorithm == 19)
        self.assertFalse(
            verify_mtl_rrsig(
                ORIGIN,
                self.zone.get_rdataset(ORIGIN, dns.rdatatype.DNSKEY),
                corrupted_mtl,
                dnskey,
            )
        )

    def test_cli_signs_and_writes_readable_mtl_zone(self) -> None:
        source = self.key_directory / "example.zone"
        output = self.key_directory / "example.zone.signed"
        self.zone.to_file(str(source), relativize=False)
        with patch(
            "sys.argv",
            [
                "corrupt_zone.py",
                "--input",
                str(source),
                "--output",
                str(output),
                "--origin",
                "example.",
                "--mode",
                "success",
                "--key-directory",
                str(self.key_directory),
                "--sign-zone",
            ],
        ):
            corrupt_zone.main()

        self.zone = dns.zone.from_file(
            str(output), origin=ORIGIN, relativize=True, check_origin=False
        )
        self.assert_mtl_signatures_valid()

    def test_nsec3_changed_rrset_is_resigned_with_mtl(self) -> None:
        self.sign_zone("nsec3-cover-mismatch")
        before = corrupt_zone.denial_rrset_snapshot(self.zone, dns.rdatatype.NSEC3)

        self.assertEqual(
            corrupt_zone.modify_child_zone(
                self.zone,
                "nsec3-cover-mismatch",
                "missing",
                dns.rdatatype.A,
            ),
            1,
        )
        after = corrupt_zone.denial_rrset_snapshot(self.zone, dns.rdatatype.NSEC3)
        changed_owners = {
            owner for owner, records in after.items() if records != before.get(owner)
        }

        self.assertEqual(
            corrupt_zone.resign_denial_rrsets(
                self.zone,
                dns.rdatatype.NSEC3,
                self.private_keys[256],
                changed_owners,
            ),
            1,
        )
        self.assert_mtl_signatures_valid()


def node_rdatasets(
    zone: dns.zone.Zone, owner: dns.name.Name, rdtype: dns.rdatatype.RdataType
) -> list[dns.rdata.Rdata]:
    rdataset = zone.get_rdataset(owner, rdtype)
    return list(rdataset) if rdataset is not None else []


if __name__ == "__main__":
    unittest.main()
