#!/usr/bin/env python3
"""Build and verify a compact exact-domain candidate index on the host."""

import argparse
import hashlib
import json
import re
import struct
import tempfile
import zlib
from pathlib import Path

from measure_list_storage import front_encode


MAGIC = b"HSBL"
VERSION = 1
SOURCE_LIMIT = 12 * 1024 * 1024
ENTRY_LIMIT = 300_000
BLOCK_ROWS = 128
BLOCK_SIZE = 4096
WINDOW_BITS = 11
HEADER = struct.Struct("<4sHHIIII32s")
INDEX = struct.Struct("<IIHHB")
HOST = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})+", flags=re.ASCII)


def valid_name(name: str) -> bool:
    return len(name) <= 253 and HOST.fullmatch(name) is not None


def read_keys(source: Path) -> tuple[list[str], str]:
    with source.open("rb") as stream:
        data = stream.read(SOURCE_LIMIT + 1)
    if len(data) > SOURCE_LIMIT:
        raise ValueError("source exceeds byte limit")
    keys = set()
    for number, original in enumerate(data.decode("ascii").splitlines(), 1):
        name = original.strip()
        if not name or name.startswith("#"):
            continue
        name = name.lower().removesuffix(".")
        if not valid_name(name):
            raise ValueError(f"invalid domain on line {number}")
        keys.add(".".join(reversed(name.split("."))))
        if len(keys) > ENTRY_LIMIT:
            raise ValueError("source exceeds entry limit")
    if not keys:
        raise ValueError("source is empty")
    return sorted(keys), hashlib.sha256(data).hexdigest()


def pack(keys: list[str]) -> tuple[bytes, int]:
    index, anchors, payload = bytearray(), bytearray(), bytearray()
    largest = 0
    for start in range(0, len(keys), BLOCK_ROWS):
        batch = keys[start : start + BLOCK_ROWS]
        # Reserve the full uncompressed limit for the decoder. Large-name batches
        # split into smaller blocks rather than raising the embedded memory budget.
        while batch:
            size = len(batch)
            block = front_encode(batch[:size])
            while len(block) > BLOCK_SIZE:
                size //= 2
                block = front_encode(batch[:size])
            compressor = zlib.compressobj(level=9, wbits=-WINDOW_BITS)
            encoded = compressor.compress(block) + compressor.flush()
            anchor = batch[0].encode("ascii")
            index.extend(INDEX.pack(len(anchors), len(payload), len(encoded), len(block), len(anchor)))
            anchors.extend(anchor)
            payload.extend(encoded)
            largest = max(largest, len(block))
            batch = batch[size:]
    body = bytes(index + anchors + payload)
    return HEADER.pack(
        MAGIC, VERSION, HEADER.size, len(keys), len(index) // INDEX.size,
        len(anchors), len(payload), hashlib.sha256(body).digest(),
    ) + body, largest


def verify(image: bytes, expected: list[str]) -> None:
    if len(image) < HEADER.size:
        raise ValueError("invalid header size")
    magic, version, header_size, count, blocks, anchors_size, payload_size, digest = HEADER.unpack_from(image)
    anchors_start = HEADER.size + blocks * INDEX.size
    payload_start = anchors_start + anchors_size
    if (magic, version, header_size, count) != (MAGIC, VERSION, HEADER.size, len(expected)):
        raise ValueError("header fields do not match")
    if not 0 < blocks <= count or payload_start + payload_size != len(image):
        raise ValueError("invalid image lengths")
    if hashlib.sha256(image[HEADER.size:]).digest() != digest:
        raise ValueError("body checksum mismatch")
    anchor_end = block_end = position = 0
    for i in range(blocks):
        name_at, block_at, compressed_size, decoded_size, name_size = INDEX.unpack_from(
            image, HEADER.size + i * INDEX.size,
        )
        if (name_at, block_at) != (anchor_end, block_end):
            raise ValueError("noncontiguous image blocks")
        anchor_end += name_size
        block_end += compressed_size
        if (not 0 < name_size <= 253 or anchor_end > anchors_size or block_end > payload_size
                or not 0 < decoded_size <= BLOCK_SIZE or not compressed_size):
            raise ValueError("invalid block bounds")
        compressed = image[payload_start + block_at : payload_start + block_end]
        decoder = zlib.decompressobj(wbits=-WINDOW_BITS)
        decoded = decoder.decompress(compressed, BLOCK_SIZE + 1)
        if len(decoded) != decoded_size or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError("invalid compressed block")
        previous = b""
        cursor = 0
        while cursor < len(decoded):
            if cursor + 2 > len(decoded):
                raise ValueError("truncated front-coded entry")
            shared, rest = decoded[cursor : cursor + 2]
            cursor += 2
            if shared > len(previous) or not rest or cursor + rest > len(decoded):
                raise ValueError("invalid front-coded entry")
            key = previous[:shared] + decoded[cursor : cursor + rest]
            if not previous and key != image[anchors_start + name_at : anchors_start + anchor_end]:
                raise ValueError("index anchor does not match block")
            if position >= len(expected) or key != expected[position].encode("ascii"):
                raise ValueError("decoded name does not match source")
            position += 1
            previous = key
            cursor += rest
    if (anchor_end, block_end, position) != (anchors_size, payload_size, count):
        raise ValueError("incomplete image")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--max-image-bytes", type=int, default=0x140000)
    args = parser.parse_args()
    if args.source.resolve() == args.output.resolve():
        parser.error("source and output must differ")
    try:
        keys, source_hash = read_keys(args.source)
        image, largest = pack(keys)
        if len(image) > args.max_image_bytes:
            raise ValueError(f"image requires {len(image)} bytes, limit is {args.max_image_bytes}")
        verify(image, keys)
        with tempfile.TemporaryDirectory(dir=args.output.parent) as directory:
            candidate = Path(directory) / "candidate.bin"
            candidate.write_bytes(image)
            candidate.replace(args.output)
    except (OSError, ValueError, zlib.error) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(json.dumps({
        "domains": len(keys),
        "source_sha256": source_hash,
        "image_sha256": hashlib.sha256(image).hexdigest(),
        "image_bytes": len(image),
        "max_decoded_block_bytes": largest,
    }, indent=2))


if __name__ == "__main__":
    main()
