import os
import sys
import json
import click
from . import core
from . import keyring as ek

@click.group()
def main():
    """ENCFILE v1 streaming encrypted container CLI"""
    pass

@main.group()
def key():
    """Manage passwords in OS keyring"""
    pass

@key.command(name="save")
@click.argument("slot")
@click.option("--stdin", is_flag=True, help="Read password from stdin")
def key_save(slot: str, stdin: bool):
    """Save a password to the OS keyring under SLOT"""
    if stdin:
        pwd = sys.stdin.buffer.read().rstrip(b"\n\r").decode("utf-8")
    else:
        pwd = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    try:
        ek.save_password(slot, pwd)
        click.echo(f"✅ Password saved to keyring slot: '{slot}'")
    except Exception as e:
        raise click.ClickException(str(e))

@key.command(name="get")
@click.argument("slot")
def key_get(slot: str):
    """Retrieve & print a password from the OS keyring"""
    pwd = ek.get_password(slot)
    if pwd is None:
        raise click.ClickException(f"Slot '{slot}' not found in keyring")
    click.echo(pwd)

@key.command(name="delete")
@click.argument("slot")
def key_delete(slot: str):
    """Delete a password from the OS keyring"""
    if ek.delete_password(slot):
        click.echo(f"🗑️ Deleted slot: '{slot}'")
    else:
        raise click.ClickException(f"Slot '{slot}' not found")

@key.command(name="list")
def key_list():
    """List all saved keyring slots"""
    slots = ek.list_slots()
    if not slots:
        click.echo("No slots saved.")
        return
    click.echo("🔑 Saved slots:")
    for s in slots:
        click.echo(f"  - {s}")

def read_password(pass_fd: int | None, stdin: bool, prompt: str = "Password") -> bytes:
    """Secure password reader with fallback chain: pass-fd > stdin > interactive prompt"""
    if pass_fd is not None:
        try:
            with os.fdopen(pass_fd, 'rb') as f:
                pwd = f.read()
            return pwd.rstrip(b'\n\r')
        except OSError as e:
            raise click.ClickException(f"Failed to read password from fd {pass_fd}: {e}")
        except Exception as e:
            raise click.ClickException(f"Unexpected error reading fd {pass_fd}: {e}")
    if stdin:
        return sys.stdin.buffer.read().rstrip(b'\n\r')
    return click.prompt(prompt, hide_input=True, confirmation_prompt=True).encode('utf-8')

@main.command()
@click.argument("input_file")
@click.argument("output_file")
@click.option("--kdf-profile", type=click.IntRange(0, 1), default=1, help="0=PBKDF2, 1=Argon2id")
@click.option("--chunk-size", default="1MB", help="Chunk size (e.g., 256KB, 1MB, 4MB)")
@click.option("--stdin", is_flag=True, help="Read password from stdin")
@click.option("--pass-fd", type=int, default=None, help="Read password from file descriptor N")
@click.option("--metadata", default=None, help="JSON metadata string or @file.json")
def encrypt(input_file, output_file, kdf_profile, chunk_size, stdin, pass_fd, metadata):
    password = read_password(pass_fd, stdin)
    size_map = {"256KB": 262144, "1MB": 1048576, "4MB": 4194304}
    cs = size_map.get(chunk_size.upper(), 1048576)

    meta_obj = {}
    if metadata:
        try:
            if metadata.startswith("@"):
                with open(metadata[1:], "r", encoding="utf-8") as f:
                    meta_obj = json.load(f)
            else:
                meta_obj = json.loads(metadata)
        except Exception as e:
            raise click.ClickException(f"Invalid metadata: {e}")
            
    try:
        core.encrypt_file(input_file, output_file, password, kdf_profile, cs, meta_obj)
        click.echo(f"✅ Encrypted to {output_file}")
    except Exception as e:
        raise click.ClickException(str(e))

@main.command()
@click.argument("input_file")
@click.argument("output_file")
@click.option("--stdin", is_flag=True, help="Read password from stdin")
@click.option("--pass-fd", type=int, default=None, help="Read password from file descriptor N")
def decrypt(input_file, output_file, stdin, pass_fd):
    password = read_password(pass_fd, stdin)
    try:
        meta = core.decrypt_file(input_file, output_file, password)
        if meta:
            click.echo(f"📄 Metadata: {json.dumps(meta, indent=2)}")
        click.echo(f"✅ Decrypted to {output_file}")
    except Exception as e:
        raise click.ClickException(str(e))

@main.command()
@click.argument("file")
def info(file):
    try:
        with open(file, "rb") as f:
            header = core.unpack_header(f.read(20))
            crypto = core.unpack_crypto_params(f.read(29))
            click.echo(f"Version: 0x{header['version']:02x}")
            click.echo(f"Mode: {header['mode']}")
            click.echo(f"KDF Profile: 0x{crypto['kdf_profile']:02x}")
            click.echo(f"Payload Offset: {header['payload_offset']}")
    except Exception as e:
        raise click.ClickException(str(e))

if __name__ == "__main__":
    main()