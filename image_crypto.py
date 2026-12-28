"""Single-file, password-based authenticated image protection for local use."""
import argparse
import getpass
import os
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"IMGVAULT1"
SALT_SIZE = 16
NONCE_SIZE = 12
MAX_SIZE = 32 * 1024 * 1024
ALLOWED = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff"}

def derive(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password must not be empty.")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))

def encrypt_bytes(data: bytes, password: str) -> bytes:
    if not data or len(data) > MAX_SIZE:
        raise ValueError("Input must be 1 byte to 32 MiB.")
    salt, nonce = os.urandom(SALT_SIZE), os.urandom(NONCE_SIZE)
    header = MAGIC + salt + nonce
    return header + AESGCM(derive(password, salt)).encrypt(nonce, data, header)

def decrypt_bytes(data: bytes, password: str) -> bytes:
    head_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if not data.startswith(MAGIC) or not head_len + 16 < len(data) <= MAX_SIZE + head_len + 16:
        raise ValueError("Invalid image vault format.")
    salt = data[len(MAGIC):len(MAGIC)+SALT_SIZE]
    nonce = data[len(MAGIC)+SALT_SIZE:head_len]
    try:
        return AESGCM(derive(password, salt)).decrypt(nonce, data[head_len:], data[:head_len])
    except InvalidTag as exc:
        raise ValueError("Incorrect password or modified file.") from exc

def run_file(mode: str, source: Path, target: Path, password: str):
    if source.resolve() == target.resolve():
        raise ValueError("Choose a separate output file.")
    if target.exists():
        raise FileExistsError("Output exists; choose a new filename.")
    if mode == "encrypt":
        if source.suffix.lower() not in ALLOWED or target.suffix.lower() != ".imgvault":
            raise ValueError("Choose an image input and .imgvault output.")
    elif source.suffix.lower() != ".imgvault" or target.suffix.lower() not in ALLOWED:
        raise ValueError("Choose a .imgvault input and image output.")
    with source.open("rb") as handle:
        content = handle.read(MAX_SIZE + 64)
        if handle.read(1):
            raise ValueError("File exceeds size limit.")
    result = encrypt_bytes(content, password) if mode == "encrypt" else decrypt_bytes(content, password)
    with target.open("xb") as handle:
        handle.write(result)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    password = getpass.getpass("Password: ")
    if args.mode == "encrypt" and password != getpass.getpass("Confirm password: "):
        parser.error("Passwords differ.")
    try:
        run_file(args.mode, args.source, args.target, password)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Created {args.target.name}; original file is unchanged.")

if __name__ == "__main__":
    main()
