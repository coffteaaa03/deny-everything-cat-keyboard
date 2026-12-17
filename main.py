#!/usr/bin/env python3
"""Deny Everything: The Cat on the Keyboard (make.fun entry).

Writes one picture-book illustration to /output/entry.png: a grey tabby
cat sits on top of a computer keyboard, caught mid-crime with one paw
still pressed on a huge red DELETE key and the other paw raised in
innocent denial, enormous wide denying eyes staring at the viewer,
while the glowing screen behind it shows a trash can, a full red
progress bar, gibberish filenames and 1,284 files already deleted --
and the horrified owner reacts at the frame's edge. The image asset
(entry.png, 1024x1024 PNG) ships in this repo and is copied
byte-for-byte after gate checks. Self-contained: no network, no secrets.
"""

import hashlib
import struct
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASSET = HERE / "entry.png"
OUTPUT_PATH = Path("/output/entry.png")
MAX_BYTES = 1024 * 1024  # bounty gate: at most 1 MiB
EXPECTED_SIZE = (1024, 1024)  # bounty gate: exactly 1024x1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def check_ihdr(data: bytes) -> None:
    """Verify the first chunk is a well-formed IHDR of the right size."""
    if len(data) < 33:
        raise SystemExit("entry image is too short to hold a PNG header")
    chunk_length = struct.unpack(">I", data[8:12])[0]
    chunk_type = data[12:16]
    if chunk_type != b"IHDR" or chunk_length != 13:
        raise SystemExit("entry image does not start with a PNG IHDR chunk")
    ihdr = data[16:29]
    stored_crc = struct.unpack(">I", data[29:33])[0]
    if zlib.crc32(chunk_type + ihdr) & 0xFFFFFFFF != stored_crc:
        raise SystemExit("entry image IHDR chunk fails its CRC check")
    width, height = struct.unpack(">II", ihdr[0:8])
    if (width, height) != EXPECTED_SIZE:
        raise SystemExit(f"entry image must be 1024x1024, got {width}x{height}")


def check_asset(path: Path) -> bytes:
    """Verify the shipped asset passes the bounty image gate."""
    if not path.is_file():
        raise SystemExit(f"missing entry image asset: {path}")
    data = path.read_bytes()
    if not 0 < len(data) <= MAX_BYTES:
        raise SystemExit(f"entry image must be at most 1 MiB, got {len(data)}")
    if data[:8] != PNG_SIGNATURE:
        raise SystemExit("entry image must be a PNG")
    check_ihdr(data)
    if not data.endswith(b"IEND\xaeB`\x82"):
        raise SystemExit("entry image does not end with a PNG IEND chunk")
    return data


def main() -> None:
    data = check_asset(ASSET)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Write the exact bytes that passed the gate checks above, so the
    # output can never drift from the asset that was verified.
    OUTPUT_PATH.write_bytes(data)
    written = OUTPUT_PATH.read_bytes()
    if hashlib.sha256(written).digest() != hashlib.sha256(data).digest():
        raise SystemExit("written entry.png differs from the checked asset")
    digest = hashlib.sha256(written).hexdigest()
    print(f"wrote {OUTPUT_PATH} ({len(written)} bytes, sha256 {digest})")


if __name__ == "__main__":
    main()
