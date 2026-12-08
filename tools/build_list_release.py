#!/usr/bin/env python3
"""Build a signed Balanced list bundle from a pinned HaGeZi Git commit."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from pack_blocklist import SOURCE_LIMIT, pack, read_keys, verify


SOURCE = "wildcard/multi-onlydomains.txt"
MAX_IMAGE = 0x140000
MIN_DOMAINS = 120_000
MAX_DOMAINS = 210_000
MANIFEST = struct.Struct("<4sHHQII20s32s")
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def checked_output(arguments: list[str], data: bytes | None = None) -> bytes:
    return subprocess.run(
        arguments, input=data, capture_output=True, check=True, timeout=30,
    ).stdout


def read_git_file(repo: Path, commit: str, name: str, byte_limit: int) -> bytes:
    spec = f"{commit}:{name}"
    git = ["git", "-C", str(repo), "cat-file"]
    size = int(checked_output([*git, "-s", spec]))
    if not 0 < size <= byte_limit:
        raise ValueError(f"{name} exceeds the permitted size")
    contents = checked_output([*git, "blob", spec])
    if len(contents) != size:
        raise ValueError(f"{name} is incomplete")
    return contents


def make_manifest(commit: str, generation: int, count: int, image: bytes) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or commit == "0" * 40:
        raise ValueError("source requires a full nonzero Git commit")
    if not 0 < generation < 1 << 64:
        raise ValueError("generation must fit an unsigned 64-bit counter")
    if not MIN_DOMAINS <= count <= MAX_DOMAINS:
        raise ValueError(f"implausible Balanced domain count: {count}")
    if not 56 <= len(image) <= MAX_IMAGE:
        raise ValueError(f"image requires {len(image)} bytes, limit is {MAX_IMAGE}")
    return MANIFEST.pack(
        b"HSLU", 1, MANIFEST.size, generation, count, len(image), bytes.fromhex(commit),
        hashlib.sha256(image).digest(),
    )


def sign(manifest: bytes, key: Path) -> tuple[bytes, bytes]:
    # Public DER identifies an uncompressed P-256 key without printing private material.
    pub = checked_output(
        ["openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout", "-outform", "DER"],
    )
    if len(pub) != len(P256_SPKI_PREFIX) + 64 or not pub.startswith(P256_SPKI_PREFIX):
        raise ValueError("signing key must be an uncompressed ECDSA P-256 key")
    signature = checked_output(
        ["openssl", "dgst", "-sha256", "-sign", str(key), "-passin", "pass:"], manifest,
    )
    if not 8 <= len(signature) <= 72:
        raise ValueError("unexpected ECDSA signature length")
    return signature, pub


def build(source_repo: Path, commit: str, generation: int, key: Path, output: Path) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or commit == "0" * 40:
        raise ValueError("source requires a full nonzero Git commit")
    if output.exists():
        raise ValueError("the generation directory already exists")
    actual = checked_output(["git", "-C", str(source_repo), "rev-parse", f"{commit}^{{commit}}"])
    if actual.decode("ascii").strip() != commit:
        raise ValueError("the source is not the specified commit")
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        staging = Path(temp) / "generation"
        staging.mkdir()
        source = staging / "balanced-source.txt"
        source.write_bytes(read_git_file(source_repo, commit, SOURCE, SOURCE_LIMIT))
        license_data = read_git_file(source_repo, commit, "LICENSE", 128 * 1024)
        if b"Version 3, 29 June 2007" not in license_data:
            raise ValueError("unexpected license at pinned source revision")
        keys, source_hash = read_keys(source)
        image, _ = pack(keys)
        manifest = make_manifest(commit, generation, len(keys), image)
        verify(image, keys)
        signature, public_key = sign(manifest, key)
        bundle = manifest + struct.pack("<H", len(signature)) + signature + image
        (staging / "balanced.hslu").write_bytes(bundle)
        (staging / "LICENSE-HAGEZI.txt").write_bytes(license_data)
        summary = {
            "profile": "Balanced",
            "source_url": f"https://github.com/hagezi/dns-blocklists/blob/{commit}/{SOURCE}",
            "license": "GPL-3.0",
            "transformation": "Normalized, deduplicated, sorted and encoded as HSBL v1.",
            "generation": generation,
            "count": len(keys),
            "image_bytes": len(image),
            "image_sha256": hashlib.sha256(image).hexdigest(),
            "source_sha256": source_hash,
            "signing_public_key_sha256": hashlib.sha256(public_key).hexdigest(),
        }
        (staging / "balanced.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        staging.rename(output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_repo", type=Path, help="local clone of hagezi/dns-blocklists")
    parser.add_argument("source_commit")
    parser.add_argument("generation", type=int)
    parser.add_argument("signing_key", type=Path, help="external ECDSA P-256 PEM key")
    parser.add_argument("output", type=Path, help="new generation directory")
    args = parser.parse_args()
    try:
        build(args.source_repo, args.source_commit, args.generation, args.signing_key, args.output)
    except (OSError, ValueError, zlib.error) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    except subprocess.SubprocessError:
        parser.exit(1, f"{parser.prog}: git or OpenSSL failed\n")


if __name__ == "__main__":
    main()
