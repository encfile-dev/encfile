import keyring
import json
import os
from pathlib import Path
from typing import List, Optional

SERVICE_NAME = "encfile"

# Cross-platform config directory for slot enumeration index
if os.name == "nt":
    CONFIG_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "encfile"
else:
    CONFIG_DIR = Path.home() / ".config" / "encfile"

SLOTS_FILE = CONFIG_DIR / "slots.json"

def _ensure_config_dir() -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)

def _load_slots() -> List[str]:
    if SLOTS_FILE.exists():
        with open(SLOTS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return []

def _save_slots(slots: List[str]) -> None:
    _ensure_config_dir()
    with open(SLOTS_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(list(set(slots))), f, indent=2)

def is_keyring_available() -> bool:
    """Check if a working keyring backend is configured."""
    try:
        # Attempt a no-op get to trigger backend initialization
        keyring.get_password(SERVICE_NAME, "__test__")
        return True
    except Exception:
        return False

def save_password(slot: str, password: str) -> None:
    """Store password in OS keyring under a given slot name."""
    slot = slot.strip()
    if not slot:
        raise ValueError("Slot name cannot be empty")
    if not is_keyring_available():
        raise RuntimeError("OS keyring backend not available. Please configure a supported keyring (e.g., macOS Keychain, Windows Credential Manager, or SecretService on Linux).")
    
    keyring.set_password(SERVICE_NAME, slot, password)
    slots = _load_slots()
    if slot not in slots:
        slots.append(slot)
        _save_slots(slots)

def get_password(slot: str) -> Optional[str]:
    """Retrieve password from OS keyring. Returns None if slot doesn't exist."""
    slot = slot.strip()
    if not slot:
        return None
    try:
        return keyring.get_password(SERVICE_NAME, slot)
    except keyring.errors.KeyringError:
        return None

def delete_password(slot: str) -> bool:
    """Remove password from OS keyring. Returns True if deleted, False if not found."""
    slot = slot.strip()
    if not slot:
        return False
    try:
        keyring.delete_password(SERVICE_NAME, slot)
        slots = _load_slots()
        if slot in slots:
            slots.remove(slot)
            _save_slots(slots)
        return True
    except keyring.errors.PasswordDeleteError:
        return False
    except Exception:
        return False

def list_slots() -> List[str]:
    """List all registered slot names (passwords remain in OS keyring)."""
    return _load_slots()