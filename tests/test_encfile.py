import os
import io
import json
import struct
import pytest
from pathlib import Path
from click.testing import CliRunner
from unittest.mock import patch

from encfile.crypto import derive_nonce, derive_key, encrypt_chunk, decrypt_chunk, KDF_PROFILES
from encfile.core import (
    pack_header, unpack_header, pack_crypto_params, unpack_crypto_params,
    validate_metadata_json, encrypt_file, decrypt_file, 
    encrypt_stream, decrypt_stream, encrypt_bytes, decrypt_bytes,
    MAGIC, HEADER_SIZE, CRYPTO_SIZE
)
from encfile import keyring as ek
from encfile.cli import main

# --- Fixtures ---
@pytest.fixture
def password():
    return b"TestPassword123!"

@pytest.fixture
def sample_data():
    return b"Hello, Encrypted World! " * 1000  # ~24KB

@pytest.fixture
def tmp_dir(tmp_path):
    return tmp_path

# --- Keyring Mocking Setup (Safe for CI/All Platforms) ---
@pytest.fixture(autouse=True)
def mock_keyring_for_tests(tmp_path, monkeypatch):
    """Override OS keyring with a secure in-memory dict + temp slots file."""
    monkeypatch.setattr(ek, "CONFIG_DIR", tmp_path)
    ek.SLOTS_FILE = tmp_path / "slots.json"
    
    mock_backend = {}
    def mock_set(svc, user, pwd): mock_backend[(svc, user)] = pwd
    def mock_get(svc, user): return mock_backend.get((svc, user))
    def mock_del(svc, user):
        # Simulate real keyring behavior: raise error if key doesn't exist
        if (svc, user) in mock_backend:
            return mock_backend.pop((svc, user))
        raise Exception("Password not found")
    
    monkeypatch.setattr(ek.keyring, "set_password", mock_set)
    monkeypatch.setattr(ek.keyring, "get_password", mock_get)
    monkeypatch.setattr(ek.keyring, "delete_password", mock_del)
    monkeypatch.setattr(ek.keyring.errors, "PasswordDeleteError", Exception)
    monkeypatch.setattr(ek.keyring.errors, "KeyringError", Exception)
    yield mock_backend

# ================= CRYPTO TESTS =================
class TestCrypto:
    def test_nonce_derivation_uniqueness(self):
        base = b"\x01" * 12
        n1 = derive_nonce(base, 0)
        n2 = derive_nonce(base, 1)
        n3 = derive_nonce(base, 100000)
        
        assert n1[:4] == base[:4]
        assert n2[:4] == base[:4]
        assert n1 != n2
        assert n1 != n3
        assert len(n1) == 12
        assert len(n2) == 12

    def test_kdf_output_length(self):
        salt = b"\x00" * 16
        for pid in KDF_PROFILES:
            key = derive_key(b"password", salt, pid)
            assert len(key) == 32

    def test_chunk_round_trip(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        plain = b"Sensitive data here."
        ct, tag = encrypt_chunk(key, nonce, plain)
        recovered = decrypt_chunk(key, nonce, ct, tag)
        assert recovered == plain

    def test_tampered_chunk_fails(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        plain = b"Tamper test"
        ct, tag = encrypt_chunk(key, nonce, plain)
        
        tampered_ct = bytearray(ct)
        tampered_ct[0] ^= 0xFF
        
        with pytest.raises(Exception):
            decrypt_chunk(key, nonce, bytes(tampered_ct), tag)

# ================= HEADER & CORE TESTS =================
class TestCoreHeader:
    def test_magic_string_length(self):
        assert len(MAGIC) == 8
        assert MAGIC == b"ENCFILE1"

    def test_header_round_trip(self):
        flags = 0x01
        h = pack_header(0x01, flags, 1024, 1)
        parsed = unpack_header(h)
        assert parsed["version"] == 0x01
        assert parsed["flags"] == 0x01
        assert parsed["payload_offset"] == 1024
        assert parsed["mode"] == 1

    def test_reject_invalid_flags(self):
        with pytest.raises(ValueError, match="Unused flag bits"):
            pack_header(0x01, 0x80, 0, 1)

    def test_metadata_validation(self):
        valid = json.dumps({"a": "b"}).encode()
        assert validate_metadata_json(valid) == {"a": "b"}

    def test_metadata_too_large(self):
        huge = json.dumps({"x": "y" * 70000}).encode()
        with pytest.raises(ValueError, match="exceeds 64 KB"):
            validate_metadata_json(huge)

# ================= FILE OPERATIONS =================
class TestFileOperations:
    def test_round_trip_no_metadata(self, password, sample_data, tmp_dir):
        enc = tmp_dir / "test.enc"
        dec = tmp_dir / "restored.txt"
        src = tmp_dir / "src.txt"
        src.write_bytes(sample_data)
        
        encrypt_file(str(src), str(enc), password, kdf_profile=0x00)
        meta = decrypt_file(str(enc), str(dec), password)
        
        assert dec.read_bytes() == sample_data
        assert meta == {}

    def test_round_trip_with_metadata(self, password, sample_data, tmp_dir):
        enc = tmp_dir / "meta.enc"
        dec = tmp_dir / "meta_restored.txt"
        src = tmp_dir / "src.txt"
        src.write_bytes(sample_data)
        
        meta_in = {"filename": "test.txt", "secure": True}
        encrypt_file(str(src), str(enc), password, kdf_profile=0x01, metadata=meta_in)
        meta_out = decrypt_file(str(enc), str(dec), password)
        
        assert meta_out == meta_in

    def test_wrong_password_fails(self, password, sample_data, tmp_dir):
        enc = tmp_dir / "bad_pass.enc"
        src = tmp_dir / "src.txt"
        src.write_bytes(sample_data)
        encrypt_file(str(src), str(enc), password)
        
        with pytest.raises(Exception):
            decrypt_file(str(enc), tmp_dir / "fail.txt", password=b"WrongPassword")

    def test_tampered_file_fails(self, password, sample_data, tmp_dir):
        enc = tmp_dir / "tampered.enc"
        src = tmp_dir / "src.txt"
        src.write_bytes(sample_data)
        encrypt_file(str(src), str(enc), password)
        
        with open(enc, "r+b") as f:
            f.seek(100)
            data = f.read(1)
            f.seek(100)
            f.write(bytes([data[0] ^ 0xFF]))
            
        with pytest.raises(RuntimeError, match="Authentication failed"):
            decrypt_file(str(enc), tmp_dir / "fail.txt", password)

# ================= BYTES API =================
class TestBytesAPI:
    def test_roundtrip(self, password):
        data = b"Test bytes data " * 100
        enc = encrypt_bytes(data, password)
        dec, meta = decrypt_bytes(enc, password)
        assert dec == data
        assert meta == {}

    def test_with_metadata(self, password):
        data = b"Metadata test"
        meta_in = {"type": "image", "size": 1024}
        enc = encrypt_bytes(data, password, metadata=meta_in)
        dec, meta_out = decrypt_bytes(enc, password)
        assert dec == data
        assert meta_out == meta_in

    def test_wrong_password_raises(self, password):
        data = b"Secret"
        enc = encrypt_bytes(data, password)
        with pytest.raises(RuntimeError):
            decrypt_bytes(enc, b"wrong")

    def test_tampered_data_raises(self, password):
        data = b"Tamper"
        enc = encrypt_bytes(data, password)
        tampered = bytearray(enc)
        # Fix: Use dynamic index to avoid IndexError on small payloads
        tampered[len(tampered) // 2] ^= 0xFF
        with pytest.raises(RuntimeError, match="Authentication failed"):
            decrypt_bytes(bytes(tampered), password)

# ================= STREAM API =================
class TestStreamAPI:
    def test_bytesio_roundtrip(self, password):
        src = io.BytesIO(b"Stream test " * 500)
        enc = io.BytesIO()
        encrypt_stream(src, enc, password, chunk_size=256)
        
        enc.seek(0)
        dec = io.BytesIO()
        meta = decrypt_stream(enc, dec, password)
        
        assert src.getvalue() == dec.getvalue()
        assert meta == {}

    def test_stream_metadata(self, password):
        src = io.BytesIO(b"Data")
        enc = io.BytesIO()
        encrypt_stream(src, enc, password, metadata={"k": "v"})
        
        enc.seek(0)
        dec = io.BytesIO()
        meta = decrypt_stream(enc, dec, password)
        assert meta == {"k": "v"}

# ================= KEYRING API =================
class TestKeyringAPI:
    def test_save_and_get(self):
        ek.save_password("test_slot", "secret123")
        assert ek.get_password("test_slot") == "secret123"
        assert ek.list_slots() == ["test_slot"]

    def test_delete_slot(self):
        ek.save_password("del_slot", "pass")
        assert ek.delete_password("del_slot") is True
        assert ek.get_password("del_slot") is None
        assert "del_slot" not in ek.list_slots()

    def test_delete_nonexistent(self):
        assert ek.delete_password("ghost") is False

    def test_is_available(self):
        assert ek.is_keyring_available() is True

# ================= CLI TESTS =================
class TestCLI:
    def test_encrypt_decrypt_round_trip(self, tmp_dir):
        runner = CliRunner()
        src = tmp_dir / "cli_test.txt"
        src.write_text("CLI round trip test")
        
        enc = tmp_dir / "out.enc"
        dec = tmp_dir / "restored.txt"
        
        result = runner.invoke(main, ["encrypt", str(src), str(enc), "--kdf-profile", "0", "--stdin", "--metadata", '{"tool":"pytest"}'], input="TestPass123")
        assert result.exit_code == 0
        assert "✅ Encrypted" in result.output
        
        result = runner.invoke(main, ["decrypt", str(enc), str(dec), "--stdin"], input="TestPass123")
        assert result.exit_code == 0
        assert "✅ Decrypted" in result.output
        
        assert dec.read_text() == "CLI round trip test"

    def test_info_command(self, tmp_dir):
        runner = CliRunner()
        src = tmp_dir / "info.txt"
        src.write_text("Info test")
        enc = tmp_dir / "info.enc"
        
        runner.invoke(main, ["encrypt", str(src), str(enc), "--stdin"], input="Pass")
        result = runner.invoke(main, ["info", str(enc)])
        assert result.exit_code == 0
        assert "Version:" in result.output

# ================= CLI KEYRING TESTS =================
class TestCLIKeyring:
    def test_key_crud_workflow(self, mock_keyring_for_tests):
        runner = CliRunner()
        
        res = runner.invoke(main, ["key", "save", "comfyui_vault", "--stdin"], input="MyS3cret!")
        assert res.exit_code == 0
        assert "saved" in res.output.lower()
        
        res = runner.invoke(main, ["key", "list"])
        assert res.exit_code == 0
        assert "comfyui_vault" in res.output
        
        res = runner.invoke(main, ["key", "get", "comfyui_vault"])
        assert res.exit_code == 0
        assert "MyS3cret!" in res.output
        
        res = runner.invoke(main, ["key", "delete", "comfyui_vault"])
        assert res.exit_code == 0
        assert "deleted" in res.output.lower()
        
        res = runner.invoke(main, ["key", "list"])
        assert "comfyui_vault" not in res.output