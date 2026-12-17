#!/usr/bin/env python3
"""Extract saved Adobe Acrobat Fill & Sign signature images on Windows.

Reads the local Fill & Sign storage in:
    %APPDATA%\\Adobe\\Acrobat\\DC\\Security\\
      - acrobat_fss_signature_initialsk  (DPAPI-wrapped 128-bit AES hex key)
      - acrobat_fss_signature_initials   (encrypted signature/asset store)

Verified against Windows / 32-bit Adobe Acrobat DC.
Requires: cryptography>=41.0.0 (optional: Pillow for printing image dimensions).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ctypes
import ctypes.wintypes
import hashlib
import os
import re
import struct
import sys
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from PIL import Image
except ImportError:
    Image = None


ADOBE_FSS_DPAPI_ENTROPY = bytes.fromhex(
    "c8abba52efc733fa0356706e4dfbb6b98d60db6b7e77bbc9811278380f4a29ab"
)


@dataclass
class FssRecord:
    index: int
    offset: int
    length: int
    header_crc: int
    ciphertext: bytes
    resynced: bool = False


def default_security_dir() -> Path:
    appdata = os.environ.get("APPDATA", "")
    return Path(appdata) / "Adobe" / "Acrobat" / "DC" / "Security"


def dpapi_unprotect(blob: bytes, entropy: Optional[bytes] = None) -> tuple[bytes, str]:
    """Unwrap a Windows CurrentUser DPAPI blob via CryptUnprotectData."""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI (CryptUnprotectData) is only available on Windows.")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.POINTER(ctypes.wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_blob = DATA_BLOB(len(blob), (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob))
    if entropy:
        ent_blob = DATA_BLOB(len(entropy), (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy))
        ent_ptr = ctypes.byref(ent_blob)
    else:
        ent_ptr = None

    out_blob = DATA_BLOB()
    descr_ptr = ctypes.wintypes.LPWSTR()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(descr_ptr),
        ent_ptr,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.GetLastError()
        raise OSError(err, f"CryptUnprotectData failed (Win32 error 0x{err:08x}).")

    try:
        pt = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        descr = descr_ptr.value if descr_ptr and descr_ptr.value else ""
        return pt, descr
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
        if descr_ptr:
            kernel32.LocalFree(descr_ptr)


def parse_hex_key_bytes(raw: bytes) -> bytes:
    """Convert raw DPAPI plaintext (NUL-terminated 32-char ASCII hex or 16B binary) to AES-128 key."""
    if len(raw) == 16:
        return raw
    text = raw.decode("ascii", errors="strict").strip().rstrip("\x00")
    if re.fullmatch(r"[0-9a-fA-F]{32}", text):
        return bytes.fromhex(text)
    raise ValueError(f"Expected 16-byte key or 32-char ASCII hex string, got {len(raw)} bytes.")


def record_iv(offset: int) -> bytes:
    """Per-record IV: decimal file offset, right-'0'-padded to 32 hex digits."""
    return bytes.fromhex(str(offset).ljust(32, "0"))


def pkcs7_unpad(data: bytes, block_size: int = 16) -> tuple[bool, bytes]:
    if not data or len(data) % block_size != 0:
        return False, data
    pad = data[-1]
    if pad < 1 or pad > block_size or data[-pad:] != bytes([pad]) * pad:
        return False, data
    return True, data[:-pad]


def parse_fss_records(data_path: Path, max_record_len: int = 20_000_000) -> list[FssRecord]:
    """Parse [uint32 LE ct_len][uint32 LE crc32(ct)][ciphertext] records, resyncing across gaps."""
    try:
        data = data_path.read_bytes()
    except PermissionError as exc:
        raise PermissionError(
            f"Cannot read {data_path}: file is locked. Close Adobe Acrobat and try again."
        ) from exc

    n = len(data)
    records: list[FssRecord] = []
    pos = 0
    idx = 0

    def try_at(off: int) -> Optional[FssRecord]:
        if off + 8 > n:
            return None
        length, hdr_crc = struct.unpack_from("<II", data, off)
        if length < 16 or (length % 16) != 0 or length > min(max_record_len, n - off - 8):
            return None
        ct = data[off + 8 : off + 8 + length]
        if (zlib.crc32(ct) & 0xFFFFFFFF) != hdr_crc:
            return None
        return FssRecord(idx, off, length, hdr_crc, ct)

    while pos < n:
        if pos + 8 <= n and data[pos : pos + 8] == b"\x00" * 8:
            while pos + 8 <= n and data[pos : pos + 8] == b"\x00" * 8:
                pos += 8
            if pos < n and all(b == 0 for b in data[pos:]):
                break
            continue

        rec = try_at(pos)
        if rec is not None:
            records.append(rec)
            idx += 1
            pos += 8 + rec.length
            continue

        scan = pos + 4
        found: Optional[FssRecord] = None
        while scan + 8 <= n:
            cand = try_at(scan)
            if cand is not None:
                found = cand
                found.resynced = True
                break
            scan += 4

        if found is None:
            break
        records.append(found)
        idx += 1
        pos = found.offset + 8 + found.length

    return records


def decrypt_record(rec: FssRecord, aes128_key: bytes) -> tuple[bytes, bool, bool]:
    """Decrypt a record with AES-128-CBC and verify its leading 20-byte SHA-1."""
    dec = Cipher(algorithms.AES(aes128_key), modes.CBC(record_iv(rec.offset))).decryptor()
    pt_raw = dec.update(rec.ciphertext) + dec.finalize()
    p7_ok, pt = pkcs7_unpad(pt_raw, 16)
    if len(pt) >= 20:
        body = pt[20:]
        sha1_ok = hashlib.sha1(body).digest() == pt[:20]
        return body, sha1_ok, p7_ok
    return pt, False, p7_ok


def _infer_asset_name(prefix: bytes, fallback: str) -> str:
    matches = re.findall(rb"[A-Za-z][A-Za-z0-9_-]{2,63}", prefix)
    if matches:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", matches[-1].decode("ascii", "ignore")).strip("._-")
        if safe:
            return safe
    return fallback


def extract_png_assets(
    body: bytes,
    offset: int,
    fallback_stem: str,
    out_dir: Path,
    used_names: set[str],
) -> list[Path]:
    """Extract Base64-encoded PNG signature assets from a decrypted record body."""
    written: list[Path] = []
    search_from = 0

    while True:
        pos = body.find(b"iVBORw0KGgo", search_from)
        if pos == -1:
            break

        b64_bytes: Optional[bytes] = None
        if pos >= 4:
            declared_len = int.from_bytes(body[pos - 4 : pos], "little")
            if 16 <= declared_len <= len(body) - pos:
                cand = body[pos : pos + declared_len]
                if re.fullmatch(rb"[A-Za-z0-9+/=\r\n]+", cand):
                    b64_bytes = cand

        if b64_bytes is None:
            m = re.match(rb"[A-Za-z0-9+/=\r\n]{16,}", body[pos:])
            if m:
                b64_bytes = m.group(0)

        if b64_bytes is not None:
            png_bytes: Optional[bytes] = None
            try:
                cand_png = base64.b64decode(b64_bytes, validate=True)
                if cand_png.startswith(b"\x89PNG\r\n\x1a\n"):
                    png_bytes = cand_png
            except (ValueError, binascii.Error):
                png_bytes = None

            if png_bytes is not None:
                out_dir.mkdir(parents=True, exist_ok=True)
                name = _infer_asset_name(body[:pos], fallback_stem)
                fname = f"{name}.png"
                if fname in used_names:
                    fname = f"{name}_0x{offset:04x}.png"
                used_names.add(fname)
                out_path = out_dir / fname
                out_path.write_bytes(png_bytes)
                written.append(out_path)

        search_from = pos + 11

    return written


def _make_minimal_rgba_png() -> bytes:
    """Create a valid 1x1 transparent RGBA PNG in pure stdlib Python for self-tests."""
    def chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def run_self_test() -> int:
    dummy_key = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    sample_png = _make_minimal_rgba_png()
    b64_png = base64.b64encode(sample_png)
    asset_body = (
        b"\x16\x00\x00\x00GlobalSignatureAsset1\x00"
        + struct.pack("<II", 2, len(b64_png))
        + b64_png
    )
    meta_body = b"\x18\x00\x00\x00fillSignAutoCSuggestion\x00" + b"[]"

    with tempfile.TemporaryDirectory(prefix="fss_test_") as tmp:
        tmp_path = Path(tmp)
        data_file = tmp_path / "acrobat_fss_signature_initials"
        buf = bytearray()
        for i, body in enumerate((meta_body, asset_body)):
            if i == 1:
                buf += b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"  # 8-byte unallocated gap
            off = len(buf)
            pt = hashlib.sha1(body).digest() + body
            pad = 16 - (len(pt) % 16)
            pt_padded = pt + bytes([pad]) * pad
            enc = Cipher(algorithms.AES(dummy_key), modes.CBC(record_iv(off))).encryptor()
            ct = enc.update(pt_padded) + enc.finalize()
            buf += struct.pack("<II", len(ct), zlib.crc32(ct) & 0xFFFFFFFF) + ct
        data_file.write_bytes(bytes(buf))

        recs = parse_fss_records(data_file)
        assert len(recs) == 2 and recs[1].resynced
        used: set[str] = set()
        extracted: list[Path] = []
        for rec in recs:
            bdy, sha1_ok, p7_ok = decrypt_record(rec, dummy_key)
            assert sha1_ok and p7_ok
            extracted.extend(extract_png_assets(bdy, rec.offset, f"rec_{rec.index:03d}", tmp_path / "out", used))

        assert len(extracted) == 1
        assert extracted[0].name == "GlobalSignatureAsset1.png"
        assert extracted[0].read_bytes() == sample_png

    print("Self-test passed (record framing, gap resync, AES-128-CBC offset IV, SHA-1, PNG extraction).")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    sec = default_security_dir()
    parser = argparse.ArgumentParser(
        description="Extract saved signature PNGs from Adobe Acrobat Fill & Sign local files."
    )
    parser.add_argument(
        "--data",
        type=Path,
        default=sec / "acrobat_fss_signature_initials",
        help="Path to acrobat_fss_signature_initials (default: %%APPDATA%%\\Adobe\\Acrobat\\DC\\Security\\acrobat_fss_signature_initials).",
    )
    parser.add_argument(
        "--key-file",
        type=Path,
        default=sec / "acrobat_fss_signature_initialsk",
        help="Path to acrobat_fss_signature_initialsk DPAPI blob.",
    )
    parser.add_argument("--key-hex", help="32-char hex AES-128 key (skips DPAPI unwrap).")
    parser.add_argument("--entropy-hex", help="Override 32-byte DPAPI entropy as hex.")
    parser.add_argument("--no-default-entropy", action="store_true", help="Pass NULL DPAPI entropy.")
    parser.add_argument("--out", type=Path, default=Path("out"), help="Output directory (default: ./out).")
    parser.add_argument(
        "--dump-records",
        action="store_true",
        help="Also write raw decrypted .bin records (warning: may include autofill PII).",
    )
    parser.add_argument("--self-test", action="store_true", help="Run synthetic self-test and exit.")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.key_hex:
        aes_key = parse_hex_key_bytes(args.key_hex.strip().encode("ascii"))
    else:
        if not args.key_file.is_file():
            parser.error(f"Key file not found: {args.key_file}")
        entropy = (
            None
            if args.no_default_entropy
            else (bytes.fromhex(re.sub(r"[\s:,-]+", "", args.entropy_hex)) if args.entropy_hex else ADOBE_FSS_DPAPI_ENTROPY)
        )
        raw_key, _ = dpapi_unprotect(args.key_file.read_bytes(), entropy=entropy)
        aes_key = parse_hex_key_bytes(raw_key)

    if not args.data.is_file():
        parser.error(f"Data file not found: {args.data}")

    records = parse_fss_records(args.data)
    if not records:
        print("No valid CRC32-verified records found.")
        return 1

    print(f"Found {len(records)} CRC32-verified record(s) in {args.data.name}.")
    used_names: set[str] = set()
    extracted_all: list[Path] = []

    for rec in records:
        body, sha1_ok, p7_ok = decrypt_record(rec, aes_key)
        tag = " [resynced]" if rec.resynced else ""
        print(
            f"  rec[{rec.index:02d}] off=0x{rec.offset:06x} len={rec.length:6d} "
            f"sha1={'OK' if sha1_ok else 'FAIL'} pkcs7={p7_ok}{tag}"
        )
        if args.dump_records:
            rec_dir = args.out / "records"
            rec_dir.mkdir(parents=True, exist_ok=True)
            (rec_dir / f"rec_{rec.index:03d}_0x{rec.offset:06x}.bin").write_bytes(body)

        extracted_all.extend(
            extract_png_assets(body, rec.offset, f"signature_{rec.index:03d}", args.out, used_names)
        )

    if not extracted_all:
        print("No Base64 PNG signature assets found in decrypted records.")
        return 1

    print(f"\nExtracted {len(extracted_all)} signature image(s) to {args.out.resolve()}:")
    for p in extracted_all:
        details = f"{p.stat().st_size:,} bytes"
        if Image is not None:
            with Image.open(p) as im:
                details += f", {im.size[0]}x{im.size[1]} {im.mode}"
        print(f"  - {p.name} ({details})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
