# ENCFILE v1 Specification & Reference Implementation

## 📖 Overview
**ENCFILE** is a versioned, streaming-capable encrypted container format designed for securely storing arbitrary binary data (images, videos, archives, backups) using password-based encryption. It prioritizes cryptographic safety, cross-platform compatibility, and true streaming decryption for large files.

## 🎯 Goals
- ✅ Strong authenticated encryption (`AES-256-GCM`)
- 🔑 Secure password-based key derivation (`Argon2id` preferred)
- 🌊 True streaming support for low-memory & large-file workflows
- 🌍 Cross-platform deterministic parsing (Big-Endian byte order)
- 🔒 Strict auth-before-output enforcement
- 📈 Versioned & future-proof via flags & optional sections

## 🔐 Cryptography
| Component | Specification |
|-----------|---------------|
| **Cipher** | AES-256-GCM |
| **KDF Profiles** | `0x00`: PBKDF2-HMAC-SHA256 (600k iterations)<br>`0x01`: Argon2id (64 MB, 3 passes, 4 threads) |
| **Salt** | 16 bytes, cryptographically random per file |
| **Base Nonce** | 12 bytes, cryptographically random per file |
| **Chunk Nonce** | `BaseNonce[0:4] || ChunkIndex[8 bytes, Big-Endian]` |
| **Byte Order** | All multi-byte numeric fields are **Big-Endian** |

## 📦 File Structure
```
[Fixed Header (20B)]
[Crypto Parameters (29B)]
[Metadata Section (Optional)]
[Chunk Table (Optional)]
[Encrypted Payload (Mode 1 Chunks)]
```

### Fixed Header (20 bytes)
| Field | Size | Description |
|-------|------|-------------|
| Magic | 8 | `"ENCFILE1"` |
| Version | 1 | `0x01` |
| Flags | 1 | Bitmask (bit 0 = metadata, bit 1 = chunk table) |
| PayloadOffset | 4 | Byte offset to encrypted payload |
| Mode | 1 | `0` = whole-file, `1` = chunked streaming |
| Reserved | 5 | Must be zero |

### Crypto Parameters (29 bytes)
| Field | Size | Description |
|-------|------|-------------|
| Salt | 16 | Random per file |
| BaseNonce | 12 | Random per file |
| KDF Profile | 1 | `0x00` or `0x01` |

### Chunk Structure (Mode 1)
```
[ChunkLength (4B, Big-Endian)]
[ChunkCiphertext (variable)]
[ChunkAuthTag (16 bytes)]
```
*Each chunk is independently authenticated. Plaintext is never released until the 16-byte GCM tag verifies successfully.*

## 🚀 Installation
```bash
# Initialize project & install dependencies via uv
uv init encfile-py
cd encfile-py
uv add cryptography argon2-cffi click
uv pip install -e .

# Verify CLI is available
encfile --help
```

## 💻 CLI Usage
```bash
# Encrypt (interactive password prompt)
encfile encrypt input.mp4 output.enc

# Encrypt with stdin password (no shell history exposure)
echo -n "MyS3cretPass!" | encfile encrypt input.mp4 output.enc --stdin

# Encrypt with secure file descriptor (recommended for scripts)
encfile encrypt input.mp4 output.enc --pass-fd 3 3<<(echo -n "MyS3cretPass!")

# Add metadata & adjust chunk size
encfile encrypt data.bin data.enc --stdin \
  --metadata '{"type":"backup","created":"2026-04-16"}' \
  --chunk-size 4MB

# Decrypt
encfile decrypt output.enc restored.mp4 --stdin

# Inspect header info
encfile info output.enc
```

## 🐍 Python API
The library provides a unified, typed API for file, stream, and in-memory bytes operations.

### 🔹 In-Memory Bytes (Recommended for microservices & pipelines)
```python
import encfile

# Encrypt bytes directly
ciphertext = encfile.encrypt_bytes(b"Secret data", b"password", metadata={"type": "api"})

# Decrypt bytes (returns tuple: plaintext, metadata)
plaintext, meta = encfile.decrypt_bytes(ciphertext, b"password")
assert plaintext == b"Secret data"
assert meta == {"type": "api"}

### 🔹 File-Based (Disk I/O)
```python
from encfile.core import encrypt_file, decrypt_file

# Encrypt
encrypt_file("input.bin", "output.enc", b"password", kdf_profile=0x01, metadata={"note": "test"})

# Decrypt (returns metadata dict)
meta = decrypt_file("output.enc", "restored.bin", b"password")
print(meta)
```

### 🔹 Stream-Based (Pipes, Sockets, Memory)
Ideal for network transfers, async pipelines, or in-memory processing.
```python
import io
from encfile.core import encrypt_stream, decrypt_stream

# In-memory pipeline
src = io.BytesIO(b"Streaming test data " * 1000)
enc = io.BytesIO()

encrypt_stream(src, enc, b"password", chunk_size=4096)
enc.seek(0)

dec = io.BytesIO()
metadata = decrypt_stream(enc, dec, b"password")

assert src.getvalue() == dec.getvalue()
print("✅ Stream round-trip successful")
```

### 🔹 Custom Stream Usage (Stdout / Network)
```python
import sys
from encfile.core import encrypt_stream

with open("large_video.mp4", "rb") as f:
    # Encrypt and pipe directly to stdout (e.g., for curl, s3, etc.)
    encrypt_stream(f, sys.stdout.buffer, b"password", chunk_size=4_194_304)
```

## 🛡️ Security & Validation Rules
| Rule | Enforcement |
|------|-------------|
| **Auth-Before-Output** | Decrypted chunks are written **only** after successful GCM tag verification |
| **Strict Flag Validation** | Unused flag bits (`3-7`) MUST be zero. Files with unknown flags are rejected |
| **Metadata Limits** | Max 64 KB, valid UTF-8 JSON, nesting depth ≤ 10 |
| **Nonce Safety** | Chunk nonces are derived deterministically to guarantee uniqueness per chunk |
| **Failure Handling** | On auth failure: abort immediately, zero buffers, return hard error |
| **KDF Output** | Always exactly 32 bytes for AES-256 |

## 🔮 Future Enhancements (v2+)
- 🌐 File-level chained MAC / HMAC for cross-chunk tamper evidence
- 🖼️ Preview thumbnails (Flag bit 2)
- 📉 Optional compression (applied **before** encryption)
- 🔑 Multi-key / key rotation support
- ⚡ Crypto agility (plug-and-play cipher/KDF modules)

## 📄 License
`MIT` — See `LICENSE` for details.

---
*Designed for security, built for streaming. Version `v1.0.0`* 🔒