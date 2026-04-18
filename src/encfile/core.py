import struct
import json
import os
import io
from typing import Dict, BinaryIO, Tuple, Optional
from . import crypto

MAGIC = b"ENCFILE1"
HEADER_SIZE = 20
CRYPTO_SIZE = 29

def validate_metadata_json(data: bytes) -> dict:
    """Validate metadata JSON against spec constraints."""
    if len(data) > 65536:
        raise ValueError("Metadata exceeds 64 KB limit")
    try:
        obj = json.loads(data)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON metadata: {e}")
    
    def check_depth(o, d=0):
        if d > 10: raise ValueError("Metadata nesting depth exceeds 10")
        if isinstance(o, dict):
            for v in o.values(): check_depth(v, d+1)
        elif isinstance(o, list):
            for i in o: check_depth(i, d+1)
    check_depth(obj)
    return obj

def pack_header(version: int, flags: int, payload_offset: int, mode: int) -> bytes:
    """Pack the 20-byte fixed header."""
    if flags & 0xF8:
        raise ValueError("Unused flag bits (3-7) must be zero")
    return struct.pack(">8s B B I B 5s", MAGIC, version, flags, payload_offset, mode, b"\x00" * 5)

def unpack_header(data: bytes) -> Dict:
    """Unpack and validate the fixed header."""
    if len(data) != HEADER_SIZE:
        raise ValueError("Invalid fixed header size")
    magic, version, flags, payload_offset, mode, reserved = struct.unpack(">8s B B I B 5s", data)
    if magic != MAGIC:
        raise ValueError("Invalid magic string")
    if version != 0x01:
        raise ValueError(f"Unsupported version: 0x{version:02x}")
    if flags & 0xF8:
        raise ValueError("Unknown flags set; rejecting per spec")
    if reserved != b"\x00" * 5:
        raise ValueError("Reserved header bytes must be zero")
    return {"version": version, "flags": flags, "payload_offset": payload_offset, "mode": mode}

def pack_crypto_params(salt: bytes, base_nonce: bytes, kdf_profile: int) -> bytes:
    """Pack the 29-byte crypto parameters block."""
    return struct.pack(">16s 12s B", salt, base_nonce, kdf_profile)

def unpack_crypto_params(data: bytes) -> Dict:
    """Unpack crypto parameters."""
    salt, base_nonce, kdf_profile = struct.unpack(">16s 12s B", data)
    return {"salt": salt, "base_nonce": base_nonce, "kdf_profile": kdf_profile}

def encrypt_stream(input_stream: BinaryIO, output_stream: BinaryIO, password: bytes,
                   kdf_profile: int = 0x01, chunk_size: int = 1_048_576, metadata: Optional[Dict] = None):
    """Encrypt data from input_stream to output_stream in a single forward pass."""
    metadata = metadata or {}
    has_meta = bool(metadata)
    flags = 0x01 if has_meta else 0x00
    mode = 1  # Chunked streaming (Mode 0 deprecated)

    meta_bytes = json.dumps(metadata, ensure_ascii=False).encode("utf-8") if has_meta else b""
    salt = os.urandom(16)
    base_nonce = os.urandom(12)
    key = crypto.derive_key(password, salt, kdf_profile)

    meta_section_size = (4 + len(meta_bytes)) if has_meta else 0
    payload_offset = HEADER_SIZE + CRYPTO_SIZE + meta_section_size

    output_stream.write(pack_header(0x01, flags, payload_offset, mode))
    output_stream.write(pack_crypto_params(salt, base_nonce, kdf_profile))
    if has_meta:
        output_stream.write(struct.pack(">I", len(meta_bytes)))
        output_stream.write(meta_bytes)

    chunk_idx = 0
    while True:
        plaintext = input_stream.read(chunk_size)
        if not plaintext:
            break
        nonce = crypto.derive_nonce(base_nonce, chunk_idx)
        ct, tag = crypto.encrypt_chunk(key, nonce, plaintext)
        output_stream.write(struct.pack(">I", len(ct)))
        output_stream.write(ct)
        output_stream.write(tag)
        chunk_idx += 1

def decrypt_stream(input_stream: BinaryIO, output_stream: BinaryIO, password: bytes) -> Dict:
    """Decrypt data from input_stream to output_stream. Returns metadata dict."""
    header = unpack_header(input_stream.read(HEADER_SIZE))
    crypto_params = unpack_crypto_params(input_stream.read(CRYPTO_SIZE))
    key = crypto.derive_key(password, crypto_params["salt"], crypto_params["kdf_profile"])
    base_nonce = crypto_params["base_nonce"]

    has_meta = bool(header["flags"] & 0x01)
    metadata = {}
    consumed = HEADER_SIZE + CRYPTO_SIZE

    if has_meta:
        meta_len = struct.unpack(">I", input_stream.read(4))[0]
        if meta_len > 65536:
            raise ValueError("MetadataLen exceeds 64 KB limit")
        meta_data = input_stream.read(meta_len)
        if len(meta_data) != meta_len:
            raise ValueError("Truncated metadata section")
        metadata = validate_metadata_json(meta_data)
        consumed += 4 + meta_len

    # Advance to payload offset (supports pipes & files)
    target = header["payload_offset"]
    if target > consumed:
        skip = target - consumed
        while skip > 0:
            buf = input_stream.read(min(skip, 8192))
            if not buf: raise ValueError("Unexpected EOF while advancing to payload")
            skip -= len(buf)
    elif target < consumed:
        raise ValueError("Invalid PayloadOffset in header")

    if header["mode"] != 1:
        raise ValueError("Streaming decryption only supports Mode 1 (Chunked)")

    chunk_idx = 0
    while True:
        len_bytes = input_stream.read(4)
        if not len_bytes: break
        if len(len_bytes) < 4: raise ValueError("Truncated chunk length")
        ct_len = struct.unpack(">I", len_bytes)[0]
        ct = input_stream.read(ct_len)
        if len(ct) != ct_len: raise ValueError("Truncated ciphertext")
        tag = input_stream.read(16)
        if len(tag) != 16: raise ValueError("Truncated authentication tag")

        nonce = crypto.derive_nonce(base_nonce, chunk_idx)
        try:
            plaintext = crypto.decrypt_chunk(key, nonce, ct, tag)
            output_stream.write(plaintext)
        except Exception as e:
            raise RuntimeError(f"Authentication failed at chunk {chunk_idx}") from e
        chunk_idx += 1
    return metadata

def encrypt_file(input_path: str, output_path: str, password: bytes,
                 kdf_profile: int = 0x01, chunk_size: int = 1_048_576, metadata: Optional[Dict] = None):
    """Encrypt a file to an ENCFILE container."""
    metadata = metadata or {}
    with open(input_path, "rb") as inp, open(output_path, "wb") as out:
        encrypt_stream(inp, out, password, kdf_profile, chunk_size, metadata)

def decrypt_file(input_path: str, output_path: str, password: bytes) -> Dict:
    """Decrypt an ENCFILE container to a file. Returns metadata dict."""
    with open(input_path, "rb") as inp, open(output_path, "wb") as out:
        return decrypt_stream(inp, out, password)

def encrypt_bytes(data: bytes, password: bytes, kdf_profile: int = 0x01, 
                  chunk_size: int = 1_048_576, metadata: Optional[Dict] = None) -> bytes:
    """Encrypt raw bytes into an ENCFILE container."""
    metadata = metadata or {}
    inp = io.BytesIO(data)
    out = io.BytesIO()
    encrypt_stream(inp, out, password, kdf_profile, chunk_size, metadata)
    return out.getvalue()

def decrypt_bytes(data: bytes, password: bytes) -> Tuple[bytes, Dict]:
    """Decrypt an ENCFILE container from raw bytes. Returns (plaintext, metadata)."""
    inp = io.BytesIO(data)
    out = io.BytesIO()
    metadata = decrypt_stream(inp, out, password)
    return out.getvalue(), metadata