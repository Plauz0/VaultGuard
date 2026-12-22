"""USB-safe atomic vault storage, data models, and encrypted backup management."""

from __future__ import annotations

import os
import secrets
import shutil
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vaultguard.crypto import (
    SALT_LEN,
    CryptoError,
    InvalidPasswordError,
    KdfParams,
    decrypt_vault_container,
    decrypt_with_key,
    derive_key,
    encrypt_vault_payload,
    zero_bytearray,
)
from vaultguard.security import evaluate_password_strength

VAULT_FILENAME = "vault.vg"
BACKUPS_DIRNAME = "backups"
MAX_BACKUPS = 10
MAX_PASSWORD_HISTORY = 10

CATEGORIES: tuple[str, ...] = (
    "Общие",
    "Почта",
    "Финансы",
    "Соцсети",
    "Работа",
    "Игры",
    "Другое",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def format_timestamp(iso_str: str) -> str:
    if not iso_str:
        return "—"
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.strftime("%d.%m.%Y %H:%M")
    except Exception:
        return iso_str


def resolve_app_dir(explicit_dir: str | Path | None = None) -> Path:
    """Resolve portable data directory anchored to executable location when frozen."""
    if explicit_dir is not None:
        return Path(explicit_dir).resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd().resolve()


@dataclass
class VaultSettings:
    auto_lock_minutes: int = 5
    lock_on_minimize: bool = False
    clipboard_clear_seconds: int = 25
    theme: str = "dark"

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> VaultSettings:
        if not isinstance(data, dict):
            return cls()
        return cls(
            auto_lock_minutes=max(0, int(data.get("auto_lock_minutes", 5))),
            lock_on_minimize=bool(data.get("lock_on_minimize", False)),
            clipboard_clear_seconds=max(5, int(data.get("clipboard_clear_seconds", 25))),
            theme=data.get("theme", "dark") if data.get("theme") in ("dark", "light") else "dark",
        )


@dataclass
class VaultEntry:
    site: str
    login: str
    password: str
    url: str = ""
    category: str = "Общие"
    notes: str = ""
    favorite: bool = False
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    password_history: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultEntry:
        cat = str(data.get("category", "Общие") or "Общие")
        if cat not in CATEGORIES:
            cat = "Другое"
        raw_hist = data.get("password_history", [])
        hist: list[dict[str, str]] = []
        if isinstance(raw_hist, list):
            for item in raw_hist[-MAX_PASSWORD_HISTORY:]:
                if isinstance(item, dict) and "password" in item:
                    hist.append(
                        {
                            "password": str(item.get("password", "")),
                            "changed_at": str(item.get("changed_at", "")),
                        }
                    )
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex),
            site=str(data.get("site", "")),
            login=str(data.get("login", "")),
            password=str(data.get("password", "")),
            url=str(data.get("url", "")),
            category=cat,
            notes=str(data.get("notes", "")),
            favorite=bool(data.get("favorite", False)),
            created_at=str(data.get("created_at") or utc_now_iso()),
            updated_at=str(data.get("updated_at") or utc_now_iso()),
            password_history=hist,
        )


class VaultStore:
    """Encrypted vault repository with atomic writes and rolling encrypted backups."""

    def __init__(self, base_dir: Path, kdf_params: KdfParams = KdfParams()) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.vault_path = self.base_dir / VAULT_FILENAME
        self.backup_dir = self.base_dir / BACKUPS_DIRNAME
        self._default_kdf_params = kdf_params

        self.entries: list[VaultEntry] = []
        self.settings: VaultSettings = VaultSettings()
        self._key: bytearray | None = None
        self._salt: bytes | None = None
        self._kdf_params: KdfParams = kdf_params

    @property
    def exists(self) -> bool:
        return self.vault_path.is_file()

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None and self._salt is not None

    def _build_payload(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "updated_at": utc_now_iso(),
            "settings": asdict(self.settings),
            "entries": [entry.to_dict() for entry in self.entries],
        }

    def create_new(
        self,
        master_password: str,
        initial_entries: list[VaultEntry] | None = None,
        settings: VaultSettings | None = None,
    ) -> None:
        """Initialize a brand new encrypted vault and write it atomically."""
        self.base_dir.mkdir(parents=True, exist_ok=True)
        salt = secrets.token_bytes(SALT_LEN)
        key = derive_key(master_password, salt, self._default_kdf_params)

        zero_bytearray(self._key)
        self._key = key
        self._salt = salt
        self._kdf_params = self._default_kdf_params
        self.entries = list(initial_entries) if initial_entries else []
        self.settings = settings if settings is not None else VaultSettings()
        self.save(create_backup=False)

    def unlock(self, master_password: str) -> None:
        """Decrypt vault.vg into memory using master_password."""
        if not self.exists:
            raise FileNotFoundError(f"Файл хранилища не найден: {self.vault_path}")

        blob = self.vault_path.read_bytes()
        payload, key, salt, params = decrypt_vault_container(blob, master_password)

        zero_bytearray(self._key)
        self._key = key
        self._salt = salt
        self._kdf_params = params

        raw_entries = payload.get("entries", [])
        self.entries = [VaultEntry.from_dict(item) for item in raw_entries if isinstance(item, dict)]
        self.settings = VaultSettings.from_dict(payload.get("settings"))

    def lock(self) -> None:
        """Wipe derived key and decrypted entries from memory."""
        zero_bytearray(self._key)
        self._key = None
        self._salt = None
        for entry in self.entries:
            entry.password = ""
            entry.password_history.clear()
        self.entries.clear()

    def save(self, *, create_backup: bool = True) -> None:
        """Atomically encrypt, verify, and flush vault.vg to disk."""
        if not self.is_unlocked or self._key is None or self._salt is None:
            raise CryptoError("Хранилище заблокировано — сохранение невозможно.")

        self.base_dir.mkdir(parents=True, exist_ok=True)
        payload = self._build_payload()
        blob = encrypt_vault_payload(payload, self._key, self._salt, self._kdf_params)

        tmp_path = self.base_dir / f"{VAULT_FILENAME}.tmp.{os.getpid()}"
        try:
            with open(tmp_path, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())

            # Read-back verification before touching the live vault file
            written_blob = tmp_path.read_bytes()
            verified = decrypt_with_key(written_blob, self._key)
            if len(verified.get("entries", [])) != len(self.entries):
                raise CryptoError("Проверка целостности после записи не совпала по числу записей.")

            if create_backup and self.vault_path.is_file():
                self.create_backup()

            os.replace(tmp_path, self.vault_path)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    def create_backup(self, prefix: str = "vault") -> Path | None:
        """Copy current encrypted vault.vg into backups/ and prune old snapshots."""
        if not self.vault_path.is_file():
            return None
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:19]
        backup_path = self.backup_dir / f"{prefix}_{stamp}.vg"
        shutil.copy2(self.vault_path, backup_path)
        self._prune_backups()
        return backup_path

    def _prune_backups(self) -> None:
        backups = self.list_backups()
        for old in backups[MAX_BACKUPS:]:
            try:
                old.unlink()
            except OSError:
                pass

    def list_backups(self) -> list[Path]:
        if not self.backup_dir.is_dir():
            return []
        files = [p for p in self.backup_dir.glob("*.vg") if p.is_file()]
        return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)

    def restore_backup(self, backup_path: Path, master_password: str) -> None:
        """Validate a backup file with master_password and atomically restore it."""
        blob = backup_path.read_bytes()
        # Verify backup decrypts cleanly before modifying current vault
        _, key, _, _ = decrypt_vault_container(blob, master_password)
        zero_bytearray(key)

        if self.vault_path.is_file():
            self.create_backup(prefix="pre_restore")

        tmp_path = self.base_dir / f"{VAULT_FILENAME}.restore.{os.getpid()}"
        try:
            with open(tmp_path, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.vault_path)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

        self.unlock(master_password)

    def change_master_password(self, current_password: str, new_password: str) -> None:
        """Verify current master password, re-key vault with new salt, and save atomically."""
        if not self.is_unlocked:
            raise CryptoError("Хранилище должно быть разблокировано.")
        if not new_password:
            raise ValueError("Новый мастер-пароль не может быть пустым.")

        # Verify current password against on-disk container
        if self.exists:
            blob = self.vault_path.read_bytes()
            _, check_key, _, _ = decrypt_vault_container(blob, current_password)
            zero_bytearray(check_key)

        old_key = self._key
        old_salt = self._salt
        new_salt = secrets.token_bytes(SALT_LEN)
        new_key = derive_key(new_password, new_salt, self._default_kdf_params)

        self._key = new_key
        self._salt = new_salt
        self._kdf_params = self._default_kdf_params
        try:
            self.save(create_backup=True)
            zero_bytearray(old_key)
        except Exception:
            zero_bytearray(new_key)
            self._key = old_key
            self._salt = old_salt
            raise

    # ------------------------------------------------------------------
    # Entry CRUD & security analytics
    # ------------------------------------------------------------------

    def add_entry(
        self,
        *,
        site: str,
        login: str,
        password: str,
        url: str = "",
        category: str = "Общие",
        notes: str = "",
        favorite: bool = False,
    ) -> VaultEntry:
        entry = VaultEntry(
            site=site.strip(),
            login=login.strip(),
            password=password,
            url=url.strip(),
            category=category if category in CATEGORIES else "Общие",
            notes=notes.strip(),
            favorite=favorite,
        )
        self.entries.append(entry)
        self.save(create_backup=True)
        return entry

    def update_entry(
        self,
        entry_id: str,
        *,
        site: str,
        login: str,
        password: str,
        url: str = "",
        category: str = "Общие",
        notes: str = "",
        favorite: bool = False,
    ) -> VaultEntry:
        entry = self.get_entry(entry_id)
        if entry is None:
            raise KeyError("Запись не найдена.")

        if entry.password and entry.password != password:
            entry.password_history.append(
                {"password": entry.password, "changed_at": utc_now_iso()}
            )
            if len(entry.password_history) > MAX_PASSWORD_HISTORY:
                entry.password_history = entry.password_history[-MAX_PASSWORD_HISTORY:]

        entry.site = site.strip()
        entry.login = login.strip()
        entry.password = password
        entry.url = url.strip()
        entry.category = category if category in CATEGORIES else "Общие"
        entry.notes = notes.strip()
        entry.favorite = favorite
        entry.updated_at = utc_now_iso()
        self.save(create_backup=True)
        return entry

    def toggle_favorite(self, entry_id: str) -> bool:
        entry = self.get_entry(entry_id)
        if entry is None:
            raise KeyError("Запись не найдена.")
        entry.favorite = not entry.favorite
        entry.updated_at = utc_now_iso()
        self.save(create_backup=False)
        return entry.favorite

    def delete_entry(self, entry_id: str) -> None:
        before = len(self.entries)
        self.entries = [e for e in self.entries if e.id != entry_id]
        if len(self.entries) == before:
            raise KeyError("Запись не найдена.")
        self.save(create_backup=True)

    def get_entry(self, entry_id: str) -> VaultEntry | None:
        for entry in self.entries:
            if entry.id == entry_id:
                return entry
        return None

    def duplicate_password_ids(self) -> set[str]:
        counts: dict[str, list[str]] = {}
        for entry in self.entries:
            if entry.password:
                counts.setdefault(entry.password, []).append(entry.id)
        dups: set[str] = set()
        for ids in counts.values():
            if len(ids) > 1:
                dups.update(ids)
        return dups

    def weak_password_ids(self) -> set[str]:
        return {
            entry.id
            for entry in self.entries
            if evaluate_password_strength(entry.password).score < 50
        }

    def audit_issue_ids(self) -> set[str]:
        return self.duplicate_password_ids() | self.weak_password_ids()
