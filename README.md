# Image Encryption & Decryption System

Rebuilt educational portfolio implementation for protecting a single local image with password-based authenticated encryption. It uses AES-256-GCM and a scrypt-derived key with a fresh random salt and nonce. The original file is never overwritten or deleted; there is no batch encryption, background process, network transmission, or automatic scanning.

## Design
```mermaid
flowchart LR
  A[Selected image] --> B[Read bounded bytes]
  P[Password] --> K[scrypt key derivation]
  S[Random salt] --> K
  B --> C[AES-256-GCM]
  K --> C
  N[Random nonce] --> C
  C --> D[Authenticated .imgvault output]
  D --> E[Authenticated decrypt]
  E --> F[Restored image]
```

## Setup
Python 3.11+.
```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Usage
```bash
python image_crypto.py encrypt photo.png protected.imgvault
python image_crypto.py decrypt protected.imgvault restored.png
```
The prompt reads a password without echoing or putting it in shell history. Choose a strong unique password; losing it prevents decryption. Restore using the original image extension. For a successful decrypt, compare original and restored files using `shasum -a 256 photo.png restored.png` on macOS. Only files you are authorized to protect should be used. Keep a separate backup.

## Format and security
The versioned header stores a magic identifier, a random salt and a nonce; it is authenticated as associated data. AES-GCM rejects an incorrect key or changed ciphertext. The output contains ciphertext and authentication tag, not a plaintext image. The key is derived from the password using scrypt; it is not saved. Password strength remains important. This small local lab is not a formal security audit or production key-management solution.

## Verification
```bash
python -m unittest discover -s tests -v
```
Tests cover round trips, randomization, wrong passwords, tampering, invalid formats and non-overwriting behavior. CI runs these tests via GitHub Actions.
