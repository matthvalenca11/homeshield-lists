#!/usr/bin/env python3
"""Estimate list storage from official HaGeZi wildcard domain exports."""

import argparse
import hashlib
import json
import zlib
from pathlib import Path


def front_encode(keys: list[str]) -> bytes:
    previous = ""
    block = bytearray()
    for key in keys:
        shared = 0
        for left, right in zip(previous, key):
            if left != right:
                break
            shared += 1
        block.extend((shared, len(key) - shared))
        block.extend(key[shared:].encode("ascii"))
        previous = key
    return bytes(block)


def measure(path: Path, block_entries: int, deflate_window_bits: int | None = None) -> dict[str, str | int]:
    original = path.read_bytes()
    rows = [
        line.strip().lower()
        for line in original.decode("ascii").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    domains = set(rows)
    keys = sorted(".".join(reversed(name.split("."))) for name in domains)
    if not keys or any(len(key) > 253 for key in keys):
        raise ValueError(f"empty list or name exceeds 253 bytes in {path}")

    # One index offset (uint32) per block. Each entry stores one byte for the
    # shared prefix length, one for the remaining length, and the remaining bytes.
    stored = compressed = max_uncompressed_block = 0
    for start in range(0, len(keys), block_entries):
        block = front_encode(keys[start : start + block_entries])
        stored += 4 + len(block)
        if deflate_window_bits is not None:
            encoder = zlib.compressobj(level=9, wbits=-deflate_window_bits)
            encoded = encoder.compress(block) + encoder.flush()
            if zlib.decompress(encoded, wbits=-deflate_window_bits) != block:
                raise ValueError(f"compressed block failed round trip in {path}")
            compressed += 4 + len(encoded)
            max_uncompressed_block = max(max_uncompressed_block, len(block))

    result = {
        "file": path.name,
        "sha256": hashlib.sha256(original).hexdigest(),
        "source_bytes": len(original),
        "entries": len(rows),
        "unique_entries": len(domains),
        "plain_names_with_delimiters_bytes": sum(len(name) + 1 for name in domains),
        "front_coded_bytes": stored,
        "two_front_coded_generations_bytes": 2 * stored,
    }
    if deflate_window_bits is not None:
        result.update(
            deflate_block_bytes=compressed,
            two_deflate_generations_bytes=2 * compressed,
            max_decoded_block_bytes=max_uncompressed_block,
        )
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", nargs="+", type=Path)
    parser.add_argument("--block-entries", type=int, default=16)
    parser.add_argument("--deflate-window-bits", type=int, choices=range(9, 16))
    args = parser.parse_args()
    if args.block_entries < 1:
        parser.error("--block-entries must be positive")
    report = {"block_entries": args.block_entries}
    if args.deflate_window_bits is not None:
        report["deflate_window_bits"] = args.deflate_window_bits
    report["lists"] = [measure(source, args.block_entries, args.deflate_window_bits) for source in args.sources]
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
