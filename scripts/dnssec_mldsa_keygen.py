#!/usr/bin/env python3
"""Generate MLDSA44 DNSSEC KSK/ZSK files in ldns-compatible format."""

import argparse
import base64
import os
from pathlib import Path

import dns.dnssec
import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric import mldsa


MLDSA44_ALGORITHM = dns.dnssec.MLDSA44
MTL_MLDSA44_ALGORITHM = 19
ALGORITHM_NAMES = {
    MLDSA44_ALGORITHM: "MLDSA44",
    MTL_MLDSA44_ALGORITHM: "MTLMLDSA44",
}
DEFAULT_TTL = 300


def key_file_contents(
    origin: dns.name.Name,
    ttl: int,
    flags: int,
    private_key: mldsa.MLDSA44PrivateKey,
    algorithm: int,
) -> tuple[str, str, str, str | None]:
    if algorithm not in ALGORITHM_NAMES:
        raise ValueError(f"Unsupported DNSSEC algorithm: {algorithm}")
    public_key = base64.b64encode(
        private_key.public_key().public_bytes_raw()
    ).decode("ascii")
    dnskey = dns.rdata.from_text(
        dns.rdataclass.IN,
        dns.rdatatype.DNSKEY,
        f"{flags} 3 {algorithm} {public_key}",
        origin,
    )
    key_tag = dns.dnssec.key_id(dnskey)
    algorithm_name = ALGORITHM_NAMES[algorithm]
    base_name = f"K{origin.to_text()[:-1]}.+{algorithm:03d}+{key_tag:05d}"
    public = f"{origin} {ttl} IN DNSKEY {dnskey.to_text()}\n"
    seed = base64.b64encode(private_key.private_bytes_raw()).decode("ascii")
    private = (
        "Private-key-format: v1.3\n"
        f"Algorithm: {algorithm} ({algorithm_name})\n"
        f"PrivateKey: {seed}\n"
    )
    ds = None
    if flags == 257:
        ds_rdata = dns.dnssec.make_ds(origin, dnskey, "SHA256")
        ds = f"{origin} {ttl} IN DS {ds_rdata.to_text()}\n"
    return base_name, public, private, ds


def write_exclusive(path: Path, contents: str, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            output.write(contents)
    except OSError:
        path.unlink(missing_ok=True)
        raise


def generate_keys(
    origin: dns.name.Name,
    key_directory: Path,
    ttl: int,
    algorithm: int = MLDSA44_ALGORITHM,
) -> list[Path]:
    generated: list[Path] = []
    try:
        for flags in (257, 256):
            while True:
                private_key = mldsa.MLDSA44PrivateKey.generate()
                base_name, public, private, ds = key_file_contents(
                    origin, ttl, flags, private_key, algorithm
                )
                if (key_directory / f"{base_name}.key") not in generated:
                    break

            paths_and_contents = [
                (key_directory / f"{base_name}.key", public, 0o644),
                (key_directory / f"{base_name}.private", private, 0o600),
            ]
            if ds is not None:
                paths_and_contents.append(
                    (key_directory / f"{base_name}.ds", ds, 0o644)
                )
            for path, contents, mode in paths_and_contents:
                write_exclusive(path, contents, mode)
                generated.append(path)
    except (OSError, ValueError):
        for path in generated:
            path.unlink(missing_ok=True)
        raise
    return generated


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate MLDSA44 KSK and ZSK files for a DNS zone."
    )
    parser.add_argument("zone", help="Zone name (with or without a trailing dot)")
    parser.add_argument(
        "--key-directory",
        type=Path,
        default=Path("."),
        help="Directory for generated key files (default: current directory)",
    )
    parser.add_argument(
        "--ttl",
        type=int,
        default=DEFAULT_TTL,
        help=f"DNSKEY and DS TTL (default: {DEFAULT_TTL})",
    )
    parser.add_argument(
        "--algorithm",
        type=int,
        choices=ALGORITHM_NAMES,
        default=MLDSA44_ALGORITHM,
        help="DNSSEC algorithm number (18: MLDSA44, 19: MTLMLDSA44; default: 18)",
    )
    arguments = parser.parse_args()

    try:
        origin = dns.name.from_text(arguments.zone, origin=dns.name.root)
        if origin == dns.name.root:
            raise ValueError("Zone name must not be the DNS root")
        if not 0 <= arguments.ttl <= 0xFFFFFFFF:
            raise ValueError("TTL must be between 0 and 4294967295")
        arguments.key_directory.mkdir(parents=True, exist_ok=True)
        generated = generate_keys(
            origin, arguments.key_directory, arguments.ttl, arguments.algorithm
        )
    except (dns.exception.DNSException, OSError, ValueError) as error:
        parser.error(str(error))

    for path in generated:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
