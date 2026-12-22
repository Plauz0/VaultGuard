"""Lossless migration from legacy Fernet vault.json + secret.key and CSV helpers."""

from __future__ import annotations

import csv
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from vaultguard.crypto import decrypt_vault_container, zero_bytearray
from vaultguard.storage import CATEGORIES, VaultEntry

LEGACY_DB_FILENAME = "vault.json"
LEGACY_KEY_FILENAME = "secret.key"


class LegacyMigrationError(Exception):
    """Raised when legacy vault files cannot be read or verified cleanly."""


@dataclass(frozen=True)
class LegacyDetection:
    found: bool
    vault_json_path: Path
    secret_key_path: Path
    entry_count: int = 0
    error: str | None = None


@dataclass(frozen=True)
class LegacyReadResult:
    entries: list[VaultEntry]
    total_raw: int
    failed_indices: list[int]


def detect_legacy_files(directory: Path) -> LegacyDetection:
    """Check whether legacy vault.json and secret.key exist in directory."""
    directory = Path(directory).resolve()
    vault_json = directory / LEGACY_DB_FILENAME
    secret_key = directory / LEGACY_KEY_FILENAME

    if not (vault_json.is_file() and secret_key.is_file()):
        return LegacyDetection(
            found=False,
            vault_json_path=vault_json,
            secret_key_path=secret_key,
        )

    try:
        raw = json.loads(vault_json.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return LegacyDetection(
                found=True,
                vault_json_path=vault_json,
                secret_key_path=secret_key,
                error="Файл vault.json имеет неожиданный формат (ожидается список).",
            )
        return LegacyDetection(
            found=True,
            vault_json_path=vault_json,
            secret_key_path=secret_key,
            entry_count=len(raw),
        )
    except Exception as exc:
        return LegacyDetection(
            found=True,
            vault_json_path=vault_json,
            secret_key_path=secret_key,
            error=f"Не удалось прочитать vault.json: {exc}",
        )


def read_legacy_vault(
    vault_json_path: Path,
    secret_key_path: Path,
) -> LegacyReadResult:
    """Decrypt all entries from legacy vault.json + secret.key without modifying them."""
    if not vault_json_path.is_file():
        raise LegacyMigrationError(f"Файл не найден: {vault_json_path}")
    if not secret_key_path.is_file():
        raise LegacyMigrationError(f"Файл ключа не найден: {secret_key_path}")

    try:
        raw_key = secret_key_path.read_bytes().strip()
        cipher = Fernet(raw_key)
    except Exception as exc:
        raise LegacyMigrationError(
            f"Файл secret.key повреждён или не является ключом Fernet: {exc}"
        ) from exc

    try:
        raw_items = json.loads(vault_json_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise LegacyMigrationError(f"Не удалось прочитать JSON из vault.json: {exc}") from exc

    if not isinstance(raw_items, list):
        raise LegacyMigrationError("Неверный формат vault.json: ожидается JSON-массив записей.")

    entries: list[VaultEntry] = []
    failed_indices: list[int] = []

    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            failed_indices.append(idx)
            continue
        site = str(item.get("site", "")).strip()
        login = str(item.get("login", "")).strip()
        enc_password = str(item.get("password", ""))

        if enc_password:
            try:
                plain_password = cipher.decrypt(enc_password.encode("utf-8")).decode("utf-8")
            except (InvalidToken, Exception):
                failed_indices.append(idx)
                continue
        else:
            plain_password = ""

        entries.append(
            VaultEntry(
                site=site or f"Запись #{idx + 1}",
                login=login,
                password=plain_password,
                category="Общие",
                notes="Перенесено из старого менеджера паролей",
            )
        )

    if failed_indices:
        raise LegacyMigrationError(
            f"Не удалось расшифровать {len(failed_indices)} из {len(raw_items)} записей. "
            "Проверьте, что secret.key соответствует этому vault.json."
        )

    return LegacyReadResult(
        entries=entries,
        total_raw=len(raw_items),
        failed_indices=failed_indices,
    )


def verify_migrated_vault(
    vault_path: Path,
    master_password: str,
    expected_entries: list[VaultEntry],
) -> None:
    """Re-read and decrypt the newly created vault.vg to guarantee 100% lossless migration."""
    blob = vault_path.read_bytes()
    payload, key, _, _ = decrypt_vault_container(blob, master_password)
    zero_bytearray(key)

    stored = payload.get("entries", [])
    if len(stored) != len(expected_entries):
        raise LegacyMigrationError(
            f"Ошибка проверки миграции: ожидалось {len(expected_entries)} записей, "
            f"в новом файле найдено {len(stored)}."
        )

    for idx, (exp, got) in enumerate(zip(expected_entries, stored)):
        if (
            got.get("site") != exp.site
            or got.get("login") != exp.login
            or got.get("password") != exp.password
        ):
            raise LegacyMigrationError(
                f"Ошибка проверки миграции: расхождение данных в записи #{idx + 1}."
            )


def secure_delete_file(path: Path) -> bool:
    """Overwrite file with random bytes and zeros before unlinking it."""
    path = Path(path)
    if not path.is_file():
        return False
    size = max(path.stat().st_size, 64)
    try:
        with open(path, "r+b") as f:
            f.seek(0)
            f.write(secrets.token_bytes(size))
            f.flush()
            os.fsync(f.fileno())
            f.seek(0)
            f.write(b"\x00" * size)
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    path.unlink()
    return True


def export_entries_to_csv(entries: list[VaultEntry], csv_path: Path) -> int:
    """Export entries to UTF-8-SIG CSV (compatible with Excel and KeePassXC)."""
    fieldnames = ["site", "login", "password", "url", "category", "notes", "favorite"]
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for entry in entries:
            writer.writerow(
                {
                    "site": entry.site,
                    "login": entry.login,
                    "password": entry.password,
                    "url": entry.url,
                    "category": entry.category,
                    "notes": entry.notes,
                    "favorite": "1" if entry.favorite else "0",
                }
            )
    return len(entries)


def import_entries_from_csv(csv_path: Path) -> list[VaultEntry]:
    """Import entries from legacy 3-column or extended VaultGuard CSV."""
    imported: list[VaultEntry] = []
    with open(csv_path, "r", newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if not isinstance(row, dict):
                continue
            site = (row.get("site") or row.get("Title") or row.get("name") or "").strip()
            login = (row.get("login") or row.get("Username") or row.get("username") or "").strip()
            password = row.get("password") or row.get("Password") or ""
            if not (site or login or password):
                continue
            url = (row.get("url") or row.get("URL") or "").strip()
            cat = (row.get("category") or row.get("Group") or "Общие").strip()
            if cat not in CATEGORIES:
                cat = "Общие"
            notes = (row.get("notes") or row.get("Notes") or "").strip()
            fav_raw = str(row.get("favorite", "")).strip().lower()
            favorite = fav_raw in ("1", "true", "yes", "да")
            imported.append(
                VaultEntry(
                    site=site or "Без названия",
                    login=login,
                    password=password,
                    url=url,
                    category=cat,
                    notes=notes,
                    favorite=favorite,
                )
            )
    return imported
