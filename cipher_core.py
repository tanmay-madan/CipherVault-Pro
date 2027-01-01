"""CipherVault core: key derivation, encryption and integrity checks.

This module has no Streamlit code, so it can be tested on its own.

Encrypted file layout (format v2):

    MAGIC "CVP2" | version (1 byte) | kdf id (1 byte) | iterations (4 bytes)
    | salt (16 bytes) | nonce (12 bytes) | AES-256-GCM ciphertext

The whole header is passed to AES-GCM as associated data, so changing any
header byte makes decryption fail. Inside the ciphertext we store a small JSON
block (original name, size, SHA-256, kind) followed by the file bytes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import struct
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"CVP2"
VERSION = 2
KDF_PBKDF2_SHA256 = 1
DEFAULT_ITERATIONS = 600_000  # OWASP recommendation for PBKDF2-HMAC-SHA256
SALT_LEN = 16
NONCE_LEN = 12
HEADER_FMT = ">4sBBI"  # magic, version, kdf id, iterations
HEADER_LEN = struct.calcsize(HEADER_FMT) + SALT_LEN + NONCE_LEN
MAX_FILE_MB = 50
MAX_FILE_BYTES = MAX_FILE_MB * 1024 * 1024


class CipherVaultError(Exception):
    """Base error for this module."""


class NotCipherVaultFile(CipherVaultError):
    """The data is not a CipherVault file (or is badly damaged)."""


class WrongPasswordOrTampered(CipherVaultError):
    """The password is wrong, or the file was changed after encryption."""


class FileTooLarge(CipherVaultError):
    """The file is bigger than MAX_FILE_MB."""


@dataclass
class DecryptResult:
    data: bytes
    name: str | None
    kind: str
    stored_hash: str | None
    actual_hash: str
    legacy: bool = False
    meta: dict = field(default_factory=dict)

    @property
    def hash_ok(self) -> bool | None:
        """True/False when a stored hash exists, None for legacy files."""
        if self.stored_hash is None:
            return None
        return hmac.compare_digest(self.stored_hash, self.actual_hash)


# ---------- hashing ----------

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_hash(data: bytes, expected: str) -> bool:
    """Compare a file's SHA-256 with a hash the user pasted."""
    cleaned = re.sub(r"\s+", "", expected or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", cleaned):
        raise ValueError("A SHA-256 hash is 64 hex characters (0-9, a-f).")
    return hmac.compare_digest(sha256_hex(data), cleaned)


# ---------- key derivation ----------

def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Turn a password into a 256-bit key with salted PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password must not be empty.")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


# ---------- encrypt / decrypt ----------

def _check_size(data: bytes) -> None:
    if len(data) > MAX_FILE_BYTES:
        raise FileTooLarge(f"File is larger than {MAX_FILE_MB} MB.")


def encrypt(
    data: bytes,
    password: str,
    name: str = "file",
    kind: str = "file",
    iterations: int = DEFAULT_ITERATIONS,
) -> bytes:
    """Encrypt bytes with AES-256-GCM and return a CipherVault v2 blob."""
    _check_size(data)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = struct.pack(HEADER_FMT, MAGIC, VERSION, KDF_PBKDF2_SHA256, iterations) + salt + nonce
    meta = {
        "name": name,
        "size": len(data),
        "sha256": sha256_hex(data),
        "kind": kind,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    meta_bytes = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    plaintext = struct.pack(">I", len(meta_bytes)) + meta_bytes + data
    key = derive_key(password, salt, iterations)
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def _legacy_key(password: str) -> bytes:
    """Key used by CipherVault v1 (unsalted SHA-256). Only for reading old files."""
    return base64.urlsafe_b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def _decrypt_legacy(blob: bytes, password: str) -> DecryptResult:
    try:
        data = Fernet(_legacy_key(password)).decrypt(blob)
    except InvalidToken as exc:
        raise WrongPasswordOrTampered("Wrong password, or the file was changed.") from exc
    return DecryptResult(
        data=data, name=None, kind="file", stored_hash=None, actual_hash=sha256_hex(data), legacy=True
    )


def decrypt(blob: bytes, password: str) -> DecryptResult:
    """Decrypt a CipherVault blob (v2, or a legacy v1 Fernet file)."""
    if not password:
        raise ValueError("Password must not be empty.")
    if not blob.startswith(MAGIC):
        if blob.startswith(b"gAAAAA"):  # Fernet token = CipherVault v1 file
            return _decrypt_legacy(blob, password)
        raise NotCipherVaultFile("This is not a CipherVault file.")
    if len(blob) < HEADER_LEN + 16:
        raise NotCipherVaultFile("File is too short to be a CipherVault file.")

    magic, version, kdf_id, iterations = struct.unpack_from(HEADER_FMT, blob)
    if version != VERSION or kdf_id != KDF_PBKDF2_SHA256 or not 1_000 <= iterations <= 10_000_000:
        raise NotCipherVaultFile("Unsupported CipherVault format.")
    off = struct.calcsize(HEADER_FMT)
    salt = blob[off:off + SALT_LEN]
    nonce = blob[off + SALT_LEN:HEADER_LEN]
    header = blob[:HEADER_LEN]

    key = derive_key(password, salt, iterations)
    try:
        plaintext = AESGCM(key).decrypt(nonce, blob[HEADER_LEN:], header)
    except InvalidTag as exc:
        raise WrongPasswordOrTampered("Wrong password, or the file was changed.") from exc

    (meta_len,) = struct.unpack_from(">I", plaintext)
    meta = json.loads(plaintext[4:4 + meta_len].decode("utf-8"))
    data = plaintext[4 + meta_len:]
    return DecryptResult(
        data=data,
        name=meta.get("name"),
        kind=meta.get("kind", "file"),
        stored_hash=meta.get("sha256"),
        actual_hash=sha256_hex(data),
        meta=meta,
    )
# ---------- password strength ----------

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "abc123", "111111", "iloveyou", "admin", "welcome",
    "letmein", "monkey", "dragon", "football", "india123", "passw0rd",
}

STRENGTH_LEVELS = [
    ("Very weak", "#d32f2f"),
    ("Weak", "#f57c00"),
    ("Fair", "#fbc02d"),
    ("Strong", "#388e3c"),
    ("Very strong", "#1b5e20"),
]


def password_strength(pwd: str) -> tuple[int, str, str, list[str]]:
    """Score a password from 0 (very weak) to 4 (very strong).

    Returns (score, label, colour, tips).
    """
    tips: list[str] = []
    if not pwd:
        return 0, *STRENGTH_LEVELS[0], ["Enter a password."]
    if pwd.lower() in COMMON_PASSWORDS:
        return 0, *STRENGTH_LEVELS[0], ["This is a very common password. Pick something unique."]

    classes = [
        (r"[a-z]", "Add lowercase letters."),
        (r"[A-Z]", "Add uppercase letters."),
        (r"[0-9]", "Add numbers."),
        (r"[^A-Za-z0-9]", "Add symbols (like ! @ # ?)."),
    ]
    variety = 0
    for pattern, tip in classes:
        if re.search(pattern, pwd):
            variety += 1
        else:
            tips.append(tip)

    if len(pwd) < 8:
        tips.insert(0, "Use at least 8 characters (12+ is better).")
        score = 0
    else:
        score = 1
        if len(pwd) >= 12:
            score += 1
        if len(pwd) >= 16:
            score += 1
        if variety >= 3:
            score += 1
        if variety == 4:
            score += 1
        if len(pwd) < 12:
            tips.insert(0, "Use 12 or more characters.")
    if re.search(r"(.)\1{2,}", pwd):
        score -= 1
        tips.append("Avoid repeating the same character.")

    score = max(0, min(4, score))
    return score, *STRENGTH_LEVELS[score], tips


# ---------- text messages ----------

TEXT_PREFIX = "CVT2."


def encrypt_text(text: str, password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    """Encrypt a message and return copy-paste friendly text."""
    blob = encrypt(text.encode("utf-8"), password, name="message.txt", kind="text", iterations=iterations)
    return TEXT_PREFIX + base64.urlsafe_b64encode(blob).decode("ascii")


def decrypt_text(token: str, password: str) -> str:
    """Decrypt text made by encrypt_text."""
    token = re.sub(r"\s+", "", token or "")
    if not token.startswith(TEXT_PREFIX):
        raise NotCipherVaultFile("This is not CipherVault encrypted text (it should start with CVT2.).")
    try:
        blob = base64.urlsafe_b64decode(token[len(TEXT_PREFIX):])
    except (ValueError, TypeError) as exc:
        raise NotCipherVaultFile("The encrypted text is damaged or incomplete.") from exc
    return decrypt(blob, password).data.decode("utf-8")


# ---------- multiple files ----------

def zip_files(files: list[tuple[str, bytes]]) -> bytes:
    """Pack several (name, data) files into one zip, renaming duplicates."""
    buf = io.BytesIO()
    used: set[str] = set()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files:
            base = os.path.basename(name) or "file"
            stem, dot, ext = base.rpartition(".")
            if not dot:
                stem, ext = base, ""
            candidate, n = base, 1
            while candidate in used:
                candidate = f"{stem} ({n}).{ext}" if ext else f"{stem} ({n})"
                n += 1
            used.add(candidate)
            zf.writestr(candidate, data)
    return buf.getvalue()


def list_zip(data: bytes) -> list[tuple[str, int]]:
    """Return (name, size) for each file in a zip, without extracting it."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return [(info.filename, info.file_size) for info in zf.infolist() if not info.is_dir()]


# ---------- password generator ----------

# No look-alike characters (0/O, 1/l/I) so a generated password can be typed from paper.
GEN_LETTERS = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"
GEN_DIGITS = "23456789"
GEN_SYMBOLS = "!@#$%^&*-_=+?"


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Return a random password from the OS's secure random source.

    It always contains a lowercase letter, an uppercase letter and a digit
    (and a symbol when symbols=True), so strict websites accept it.
    """
    if not 12 <= length <= 128:
        raise ValueError("Length must be between 12 and 128.")
    groups = [GEN_LETTERS[:25], GEN_LETTERS[25:], GEN_DIGITS] + ([GEN_SYMBOLS] if symbols else [])
    alphabet = "".join(groups)
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(ch in g for ch in pwd) for g in groups):
            return pwd


# ---------- inspect without a password ----------

def inspect(blob: bytes) -> dict:
    """Describe an encrypted file using only its public header.

    Needs no password and reveals nothing secret: the original name, size and
    hash are inside the encrypted part.
    """
    if blob.startswith(b"gAAAAA"):
        return {
            "format": "CipherVault v1 (legacy)",
            "cipher": "Fernet (AES-128-CBC + HMAC-SHA256)",
            "kdf": "unsalted SHA-256 (weak - re-encrypt to upgrade)",
            "encrypted_size": len(blob),
            "legacy": True,
        }
    if not blob.startswith(MAGIC) or len(blob) < HEADER_LEN + 16:
        raise NotCipherVaultFile("This is not a CipherVault file.")
    _, version, kdf_id, iterations = struct.unpack_from(HEADER_FMT, blob)
    off = struct.calcsize(HEADER_FMT)
    return {
        "format": f"CipherVault v{version}",
        "cipher": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256" if kdf_id == KDF_PBKDF2_SHA256 else f"unknown ({kdf_id})",
        "iterations": iterations,
        "salt": blob[off:off + SALT_LEN].hex(),
        "nonce": blob[off + SALT_LEN:HEADER_LEN].hex(),
        "encrypted_size": len(blob),
        "legacy": False,
    }
