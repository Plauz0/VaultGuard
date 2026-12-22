"""Cryptographic primitives for VaultGuard.

Container format (vault.vg):
    - 4 bytes:  Magic b"VGRD"
    - 2 bytes:  Big-endian uint16 format version (1)
    - 4 bytes:  Big-endian uint32 header JSON length
    - N bytes:  UTF-8 JSON header (kdf, memory_kib, iterations, lanes, salt, nonce, cipher)
    - M bytes:  AES-256-GCM ciphertext + 16-byte authentication tag

The entire prefix (magic + version + header_len + header_bytes) is bound as
Additional Authenticated Data (AAD), preventing any tampering with KDF
parameters, salt, nonce, or format version.
"""

from __future__ import annotations

import base64
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

MAGIC = b"VGRD"
FORMAT_VERSION = 1
HEADER_PREFIX_FMT = "!4sHI"
HEADER_PREFIX_SIZE = struct.calcsize(HEADER_PREFIX_FMT)

# OWASP-aligned Argon2id defaults for interactive desktop unlock (~150-300 ms)
DEFAULT_ARGON2_MEMORY_KIB = 65536  # 64 MiB
DEFAULT_ARGON2_ITERATIONS = 3
DEFAULT_ARGON2_LANES = 4
SALT_LEN = 32
NONCE_LEN = 12
KEY_LEN = 32


class CryptoError(Exception):
    """Base error for vault encryption/decryption failures."""


class InvalidPasswordError(CryptoError):
    """Raised when the master password is incorrect or data was tampered with."""


class InvalidVaultFormatError(CryptoError):
    """Raised when the vault file header or magic bytes are invalid."""


@dataclass(frozen=True)
class KdfParams:
    memory_kib: int = DEFAULT_ARGON2_MEMORY_KIB
    iterations: int = DEFAULT_ARGON2_ITERATIONS
    lanes: int = DEFAULT_ARGON2_LANES


def zero_bytearray(buf: bytearray | None) -> None:
    """Best-effort overwrite of mutable key material in memory."""
    if buf is None:
        return
    for idx in range(len(buf)):
        buf[idx] = 0


def derive_key(
    master_password: str,
    salt: bytes,
    params: KdfParams = KdfParams(),
) -> bytearray:
    """Derive a 256-bit encryption key from master password using Argon2id."""
    if not master_password:
        raise ValueError("Master password must not be empty.")
    kdf = Argon2id(
        salt=salt,
        length=KEY_LEN,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_kib,
    )
    raw_key = kdf.derive(master_password.encode("utf-8"))
    return bytearray(raw_key)


def encrypt_vault_payload(
    payload: dict[str, Any],
    key: bytes | bytearray,
    salt: bytes,
    params: KdfParams = KdfParams(),
) -> bytes:
    """Encrypt a JSON-serializable vault dict into the authenticated VGRD container."""
    if len(key) != KEY_LEN:
        raise CryptoError("Invalid encryption key length.")

    nonce = secrets.token_bytes(NONCE_LEN)
    header = {
        "cipher": "aes-256-gcm",
        "kdf": "argon2id",
        "memory_kib": params.memory_kib,
        "iterations": params.iterations,
        "lanes": params.lanes,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    aad = struct.pack(HEADER_PREFIX_FMT, MAGIC, FORMAT_VERSION, len(header_bytes)) + header_bytes

    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return aad + ciphertext


def parse_container_header(blob: bytes) -> tuple[dict[str, Any], bytes, bytes]:
    """Parse VGRD container into (header_dict, aad_bytes, ciphertext_bytes)."""
    if len(blob) < HEADER_PREFIX_SIZE + 16:
        raise InvalidVaultFormatError("Файл хранилища слишком мал или повреждён.")

    magic, version, header_len = struct.unpack(HEADER_PREFIX_FMT, blob[:HEADER_PREFIX_SIZE])
    if magic != MAGIC:
        raise InvalidVaultFormatError("Неверная сигнатура файла хранилища (ожидается формат VaultGuard).")
    if version != FORMAT_VERSION:
        raise InvalidVaultFormatError(f"Неподдерживаемая версия формата хранилища: {version}.")

    header_end = HEADER_PREFIX_SIZE + header_len
    if header_end >= len(blob):
        raise InvalidVaultFormatError("Повреждён заголовок файла хранилища.")

    aad = blob[:header_end]
    header_raw = blob[HEADER_PREFIX_SIZE:header_end]
    ciphertext = blob[header_end:]

    try:
        header = json.loads(header_raw.decode("utf-8"))
    except Exception as exc:
        raise InvalidVaultFormatError("Не удалось прочитать JSON-заголовок хранилища.") from exc

    required = {"cipher", "kdf", "memory_kib", "iterations", "lanes", "salt", "nonce"}
    if not isinstance(header, dict) or not required.issubset(header.keys()):
        raise InvalidVaultFormatError("В заголовке хранилища отсутствуют обязательные параметры.")
    if header.get("cipher") != "aes-256-gcm" or header.get("kdf") != "argon2id":
        raise InvalidVaultFormatError("Неподдерживаемый алгоритм шифрования в хранилище.")

    return header, aad, ciphertext


def decrypt_vault_container(
    blob: bytes,
    master_password: str,
) -> tuple[dict[str, Any], bytearray, bytes, KdfParams]:
    """Decrypt a VGRD container with master_password.

    Returns (payload_dict, derived_key_bytearray, salt_bytes, kdf_params).
    """
    header, aad, ciphertext = parse_container_header(blob)

    try:
        salt = base64.b64decode(header["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
        params = KdfParams(
            memory_kib=int(header["memory_kib"]),
            iterations=int(header["iterations"]),
            lanes=int(header["lanes"]),
        )
    except Exception as exc:
        raise InvalidVaultFormatError("Некорректные криптографические параметры в заголовке.") from exc

    key = derive_key(master_password, salt, params)
    try:
        aesgcm = AESGCM(bytes(key))
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        zero_bytearray(key)
        raise InvalidPasswordError("Неверный мастер-пароль или файл хранилища был изменён.") from exc
    except Exception as exc:
        zero_bytearray(key)
        raise CryptoError(f"Ошибка расшифровки хранилища: {exc}") from exc

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        zero_bytearray(key)
        raise InvalidVaultFormatError("Расшифрованные данные хранилища повреждены.") from exc

    if not isinstance(payload, dict):
        zero_bytearray(key)
        raise InvalidVaultFormatError("Некорректная структура данных хранилища.")

    return payload, key, salt, params


def decrypt_with_key(blob: bytes, key: bytes | bytearray) -> dict[str, Any]:
    """Verify and decrypt a VGRD container using an already-derived key."""
    header, aad, ciphertext = parse_container_header(blob)
    nonce = base64.b64decode(header["nonce"], validate=True)
    try:
        plaintext = AESGCM(bytes(key)).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise InvalidPasswordError("Проверка целостности не пройдена.") from exc
    return json.loads(plaintext.decode("utf-8"))
