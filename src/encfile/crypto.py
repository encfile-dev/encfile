import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import argon2.low_level
from typing import Tuple, Generator

KDF_PROFILES = {
    0x00: {"name": "pbkdf2", "iterations": 600_000},
    0x01: {"name": "argon2id", "memory_cost": 65536, "time_cost": 3, "parallelism": 4},
}

def derive_key(password: bytes, salt: bytes, profile_id: int) -> bytes:
    if profile_id not in KDF_PROFILES:
        raise ValueError(f"Unsupported KDF profile: 0x{profile_id:02x}")
    
    prof = KDF_PROFILES[profile_id]
    if prof["name"] == "pbkdf2":
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=prof["iterations"]
        )
        return kdf.derive(password)
    else:
        return argon2.low_level.hash_secret_raw(
            secret=password, salt=salt,
            time_cost=prof["time_cost"], memory_cost=prof["memory_cost"],
            parallelism=prof["parallelism"], hash_len=32, type=argon2.low_level.Type.ID
        )

def derive_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    # Spec v1-2: RandomPrefix[0:4] || ChunkIndex[8 bytes BE]
    if len(base_nonce) != 12:
        raise ValueError("BaseNonce must be exactly 12 bytes")
    return base_nonce[:4] + chunk_index.to_bytes(8, "big")

def encrypt_chunk(key: bytes, nonce: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    # ct = ciphertext (16 bytes shorter than full output) + 16-byte tag
    return ct[:-16], ct[-16:]

def decrypt_chunk(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, None)