# Acrobat Fill & Sign Signature Extractor

Recover your own saved **Adobe Acrobat DC Fill & Sign** signature images as transparent-background PNGs directly from Acrobat's local Windows storage (`%APPDATA%\Adobe\Acrobat\DC\Security\`).

Adobe Acrobat does not provide an export button for Fill & Sign signatures. This tool decrypts your local `acrobat_fss_signature_initials` store using your own Windows DPAPI-protected key (`acrobat_fss_signature_initialsk`).

## Requirements

- Windows (for DPAPI `CryptUnprotectData` under your logged-in Windows user account; `--key-hex` can also be used offline if you already unwrapped the key)
- Python 3.9+
- [`cryptography`](https://pypi.org/project/cryptography/) (`pip install -r requirements.txt`)
- *(Optional)* `Pillow` to print image dimensions after extraction

## Quick Start

1. **Close Adobe Acrobat completely** (Acrobat holds an exclusive file lock on the security store while running).
2. Install dependencies and run the extractor:

```powershell
pip install -r requirements.txt
python extract_fss_signatures.py
```

By default, it reads from `%APPDATA%\Adobe\Acrobat\DC\Security\` and writes your recovered transparent PNGs (e.g., `GlobalSignatureAsset1.png`, `GlobalSignatureAsset2.png`) into `./out/`.

### CLI Options

| Flag | Description |
|---|---|
| `--data <path>` | Path to `acrobat_fss_signature_initials` |
| `--key-file <path>` | Path to `acrobat_fss_signature_initialsk` |
| `--key-hex <hex>` | 32-char hex AES-128 key (skips DPAPI unwrap) |
| `--entropy-hex <hex>` | Override the 32-byte DPAPI optional entropy |
| `--no-default-entropy` | Pass `NULL` as DPAPI optional entropy |
| `--out <dir>` | Output directory (default: `./out`) |
| `--dump-records` | Also write raw decrypted `.bin` record bodies (see privacy note below) |
| `--self-test` | Run built-in synthetic test vector check |

---

## Local Storage Format Reference

Verified on **Windows / 32-bit Adobe Acrobat DC** (all records validated with CRC32 + PKCS#7 + SHA-1):

1. **Key file (`acrobat_fss_signature_initialsk`, 264 bytes):**
   - Standard Windows DPAPI (`CurrentUser`) blob protected with a 32-byte `pOptionalEntropy` (`c8abba52efc733fa0356706e4dfbb6b98d60db6b7e77bbc9811278380f4a29ab`).
   - Unwraps to a 33-byte NUL-terminated uppercase ASCII hex string representing a **128-bit AES key** (16 bytes).
2. **Record framing (`acrobat_fss_signature_initials` & `acrobat_fss_signature_initialsi`):**
   - Sequential records of `[uint32 LE ct_len][uint32 LE crc32(ct)][ciphertext (ct_len bytes)]`, where `ct_len` is a multiple of 16.
   - Empty slots are 8-byte zero blocks (`00000000 00000000`), and deleted/freed spans appear as unmapped gaps between CRC32-verified records.
3. **Encryption (`rijndael-api-fst`):**
   - **AES-128-CBC** with PKCS#7 padding.
   - **Per-record IV:** the record's **decimal byte offset** formatted as ASCII digits, right-padded with `'0'` (`0x30`) to 32 characters, and decoded as 16 hex bytes:
     ```python
     iv = bytes.fromhex(str(offset).ljust(32, "0"))
     ```
4. **Decrypted record structure:**
   - `[20-byte SHA-1 of body][body]`
   - Signature image records (e.g. `GlobalSignatureAsset1`, `GlobalSignatureAsset2`) store the NUL-terminated asset name, a `uint32 LE` length, and a Base64-encoded transparent RGBA PNG (`iVBORw0KGgo...`).

---

## Scope, Privacy & Disclaimer

- **Your own data only:** Windows DPAPI (`CurrentUser`) binds `acrobat_fss_signature_initialsk` to the Windows user profile that created it. This tool cannot decrypt someone else's files from another user account or machine.
- **Privacy warning (`--dump-records`):** Fill & Sign stores autofill suggestions (`fillSignAutoCSuggestion` JSON records such as names, emails, or addresses you typed into PDFs) in the same file. Leave `--dump-records` off unless you need raw record inspection, and never commit `out/` or raw `.bin` dumps.
- **Compatibility:** Verified against Windows / 32-bit Adobe Acrobat DC. Other versions, 64-bit builds, or macOS (which uses Keychain instead of DPAPI) may differ.
- **Intent:** Provided strictly for personal data backup, portability, and recovery of your own signature artwork.
