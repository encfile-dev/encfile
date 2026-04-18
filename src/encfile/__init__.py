"""ENCFILE v1 - Secure streaming encrypted container library."""
__version__ = "1.0.1"

from .core import (
    encrypt_file, decrypt_file,
    encrypt_stream, decrypt_stream,
    encrypt_bytes, decrypt_bytes,
    MAGIC, HEADER_SIZE, CRYPTO_SIZE,
)
from .keyring import (
    save_password, get_password, delete_password, list_slots, is_keyring_available
)

__all__ = [
    "__version__",
    "encrypt_file", "decrypt_file",
    "encrypt_stream", "decrypt_stream",
    "encrypt_bytes", "decrypt_bytes",
    "save_password", "get_password", "delete_password", "list_slots",
    "is_keyring_available",
    "MAGIC", "HEADER_SIZE", "CRYPTO_SIZE",
]