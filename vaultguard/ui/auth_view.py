"""Lock, first-run setup, and opt-in legacy migration screen."""

from __future__ import annotations

import threading
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable

import customtkinter as ctk

from vaultguard import __app_name__, __version__
from vaultguard.crypto import CryptoError, InvalidPasswordError
from vaultguard.migration import (
    LEGACY_DB_FILENAME,
    LEGACY_KEY_FILENAME,
    LegacyDetection,
    LegacyMigrationError,
    detect_legacy_files,
    read_legacy_vault,
    verify_migrated_vault,
)
from vaultguard.security import evaluate_password_strength
from vaultguard.storage import VaultStore
from vaultguard.ui.theme import COLORS, FONT_MONO, FONT_UI


class AuthView(ctk.CTkFrame):
    """Centered authentication / setup / legacy-migration card."""

    def __init__(
        self,
        parent: ctk.CTk,
        store: VaultStore,
        *,
        on_unlocked: Callable[[str | None], None],
    ) -> None:
        super().__init__(parent, fg_color=COLORS["bg_main"], corner_radius=0)
        self.store = store
        self._on_unlocked = on_unlocked
        self._busy = False
        self._show_pwd = False
        self._custom_legacy_dir: Path | None = None

        self.legacy = LegacyDetection(False, self.store.base_dir / LEGACY_DB_FILENAME, self.store.base_dir / LEGACY_KEY_FILENAME)
        self._build()

    @property
    def _mode(self) -> str:
        if self.store.exists:
            return "unlock"
        if self._custom_legacy_dir is not None:
            return "migrate"
        if self.legacy.found and not self.legacy.error:
            return "migrate"
        return "create"

    def _active_legacy_detection(self) -> LegacyDetection:
        if self._custom_legacy_dir is not None:
            return detect_legacy_files(self._custom_legacy_dir)
        return self.legacy

    def _build(self) -> None:
        for w in self.winfo_children():
            w.destroy()

        # Center wrapper
        center = ctk.CTkFrame(self, fg_color="transparent")
        center.place(relx=0.5, rely=0.5, anchor="center")

        card = ctk.CTkFrame(
            center,
            width=460,
            fg_color=COLORS["bg_card"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=18,
        )
        card.pack(padx=20, pady=20)
        card.pack_propagate(False)

        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=32, pady=28)

        # Shield badge + Title
        badge_row = ctk.CTkFrame(inner, fg_color="transparent")
        badge_row.pack(fill="x")

        shield = ctk.CTkLabel(
            badge_row,
            text="🛡",
            width=48,
            height=48,
            corner_radius=14,
            fg_color=COLORS["accent_soft"],
            text_color=COLORS["accent"],
            font=(FONT_UI, 24),
        )
        shield.pack(side="left")

        title_col = ctk.CTkFrame(badge_row, fg_color="transparent")
        title_col.pack(side="left", padx=(14, 0))

        ctk.CTkLabel(
            title_col,
            text=__app_name__,
            font=(FONT_UI, 22, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            title_col,
            text=f"Портативное хранилище • AES-256-GCM + Argon2id • v{__version__}",
            font=(FONT_UI, 11),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w")

        # Mode-specific banner
        mode = self._mode
        if mode == "migrate":
            det = self._active_legacy_detection()
            card.configure(height=540)
            banner = ctk.CTkFrame(
                inner,
                fg_color=COLORS["success_soft"],
                border_width=1,
                border_color=COLORS["success"],
                corner_radius=12,
            )
            banner.pack(fill="x", pady=(18, 12))

            ctk.CTkLabel(
                banner,
                text=f"✨ Обнаружена старая база ({det.entry_count} записей)",
                font=(FONT_UI, 13, "bold"),
                text_color=COLORS["success"],
            ).pack(anchor="w", padx=14, pady=(10, 2))

            ctk.CTkLabel(
                banner,
                text="Задайте надёжный мастер-пароль — все записи будут перенесены\n"
                     "и полностью зашифрованы в vault.vg. Старые файлы останутся\n"
                     "нетронутыми, пока вы не проверите перенос.",
                font=(FONT_UI, 12),
                text_color=COLORS["text_primary"],
                justify="left",
            ).pack(anchor="w", padx=14, pady=(0, 10))
        elif mode == "create":
            card.configure(height=510)
            ctk.CTkLabel(
                inner,
                text="Создайте мастер-пароль для нового зашифрованного хранилища.\n"
                     "Ключ вычисляется из пароля и нигде не хранится на флешке.",
                font=(FONT_UI, 12),
                text_color=COLORS["text_secondary"],
                justify="left",
            ).pack(anchor="w", pady=(16, 12))
        else:
            card.configure(height=390)
            ctk.CTkLabel(
                inner,
                text="Введите мастер-пароль для расшифровки хранилища.",
                font=(FONT_UI, 13),
                text_color=COLORS["text_secondary"],
            ).pack(anchor="w", pady=(18, 12))

        # Password input row
        ctk.CTkLabel(
            inner,
            text="Мастер-пароль",
            font=(FONT_UI, 12, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 4))

        pwd_row = ctk.CTkFrame(inner, fg_color="transparent")
        pwd_row.pack(fill="x")

        self.pwd_entry = ctk.CTkEntry(
            pwd_row,
            placeholder_text="Введите мастер-пароль...",
            show="•",
            height=42,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            font=(FONT_UI, 14),
        )
        self.pwd_entry.pack(side="left", fill="x", expand=True)

        self.eye_btn = ctk.CTkButton(
            pwd_row,
            text="👁",
            width=42,
            height=42,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            command=self._toggle_show_password,
        )
        self.eye_btn.pack(side="right", padx=(8, 0))

        self.confirm_entry: ctk.CTkEntry | None = None
        self.strength_bar: ctk.CTkProgressBar | None = None
        self.strength_lbl: ctk.CTkLabel | None = None

        if mode in ("create", "migrate"):
            self.strength_bar = ctk.CTkProgressBar(inner, height=6, corner_radius=3)
            self.strength_bar.set(0)
            self.strength_bar.pack(fill="x", pady=(8, 2))

            self.strength_lbl = ctk.CTkLabel(
                inner,
                text="Рекомендуется не менее 10 символов (буквы, цифры, символы)",
                font=(FONT_UI, 11),
                text_color=COLORS["text_muted"],
            )
            self.strength_lbl.pack(anchor="w", pady=(0, 8))
            self.pwd_entry.bind("<KeyRelease>", self._on_password_typing)

            ctk.CTkLabel(
                inner,
                text="Подтверждение мастер-пароля",
                font=(FONT_UI, 12, "bold"),
                text_color=COLORS["text_secondary"],
            ).pack(anchor="w", pady=(2, 4))

            self.confirm_entry = ctk.CTkEntry(
                inner,
                placeholder_text="Повторите мастер-пароль...",
                show="•",
                height=42,
                corner_radius=10,
                fg_color=COLORS["bg_input"],
                border_color=COLORS["border"],
                font=(FONT_UI, 14),
            )
            self.confirm_entry.pack(fill="x")
            self.confirm_entry.bind("<Return>", lambda _e: self._submit())
            self.pwd_entry.bind("<Return>", lambda _e: self.confirm_entry.focus_set() if self.confirm_entry else None)
        else:
            self.pwd_entry.bind("<Return>", lambda _e: self._submit())

        # Error / status label
        self.error_lbl = ctk.CTkLabel(
            inner,
            text="",
            font=(FONT_UI, 12),
            text_color=COLORS["danger"],
            wraplength=390,
            justify="left",
        )
        self.error_lbl.pack(anchor="w", pady=(10, 6))

        # Primary CTA button
        if mode == "migrate":
            det = self._active_legacy_detection()
            btn_text = f"🔐 Перенести {det.entry_count} записей и зашифровать"
        elif mode == "create":
            btn_text = "🔐 Создать защищённое хранилище"
        else:
            btn_text = "🔓 Разблокировать хранилище"

        self.submit_btn = ctk.CTkButton(
            inner,
            text=btn_text,
            height=44,
            corner_radius=11,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 14, "bold"),
            command=self._submit,
        )
        self.submit_btn.pack(fill="x", pady=(4, 8))

        # Secondary utility link
        footer_row = ctk.CTkFrame(inner, fg_color="transparent")
        footer_row.pack(fill="x", side="bottom")

        if mode == "create":
            ctk.CTkButton(
                footer_row,
                text="📂 Перенести из папки со старой базой...",
                height=30,
                fg_color="transparent",
                hover_color=COLORS["bg_card_hover"],
                text_color=COLORS["accent"],
                font=(FONT_UI, 12),
                command=self._choose_legacy_folder,
            ).pack(side="left")
        elif mode == "unlock" and self.store.list_backups():
            ctk.CTkButton(
                footer_row,
                text="↺ Восстановить из резервной копии...",
                height=30,
                fg_color="transparent",
                hover_color=COLORS["bg_card_hover"],
                text_color=COLORS["text_secondary"],
                font=(FONT_UI, 12),
                command=self._restore_from_lock_screen,
            ).pack(side="left")
        elif mode == "migrate" and self._custom_legacy_dir is not None:
            ctk.CTkButton(
                footer_row,
                text="← Создать пустое хранилище вместо переноса",
                height=30,
                fg_color="transparent",
                hover_color=COLORS["bg_card_hover"],
                text_color=COLORS["text_secondary"],
                font=(FONT_UI, 12),
                command=self._reset_custom_legacy,
            ).pack(side="left")

        ctk.CTkLabel(
            footer_row,
            text=str(self.store.base_dir),
            font=(FONT_MONO, 10),
            text_color=COLORS["text_muted"],
        ).pack(side="right")

        self.after(80, self._safe_focus_pwd)

    def _safe_focus_pwd(self) -> None:
        try:
            if self.winfo_exists() and self.pwd_entry.winfo_exists():
                self.pwd_entry.focus_set()
        except Exception:
            pass

    def _toggle_show_password(self) -> None:
        self._show_pwd = not self._show_pwd
        char = "" if self._show_pwd else "•"
        self.pwd_entry.configure(show=char)
        if self.confirm_entry is not None:
            self.confirm_entry.configure(show=char)

    def _on_password_typing(self, _event: object = None) -> None:
        if self.strength_bar is None or self.strength_lbl is None:
            return
        pwd = self.pwd_entry.get()
        if not pwd:
            self.strength_bar.set(0)
            self.strength_lbl.configure(
                text="Рекомендуется не менее 10 символов (буквы, цифры, символы)",
                text_color=COLORS["text_muted"],
            )
            return
        st = evaluate_password_strength(pwd)
        self.strength_bar.set(st.score / 100.0)
        self.strength_bar.configure(progress_color=st.color)
        self.strength_lbl.configure(
            text=f"Надёжность мастер-пароля: {st.label} ({int(st.entropy_bits)} бит)",
            text_color=st.color,
        )

    def _choose_legacy_folder(self) -> None:
        folder = filedialog.askdirectory(title="Выберите папку с vault.json и secret.key")
        if not folder:
            return
        det = detect_legacy_files(Path(folder))
        if not det.found:
            messagebox.showwarning(
                "Файлы не найдены",
                f"В выбранной папке не найдены {LEGACY_DB_FILENAME} и {LEGACY_KEY_FILENAME}.",
            )
            return
        if det.error:
            messagebox.showerror("Ошибка чтения", det.error)
            return
        self._custom_legacy_dir = Path(folder)
        self._build()

    def _reset_custom_legacy(self) -> None:
        self._custom_legacy_dir = None
        self._build()

    def _restore_from_lock_screen(self) -> None:
        backups = self.store.list_backups()
        if not backups:
            return
        chosen = filedialog.askopenfilename(
            title="Выберите резервную копию vault (.vg)",
            initialdir=str(self.store.backup_dir),
            filetypes=[("Резервные копии VaultGuard", "*.vg")],
        )
        if not chosen:
            return
        pwd = self.pwd_entry.get()
        if not pwd:
            self.error_lbl.configure(text="Сначала введите мастер-пароль в поле выше, затем выберите копию.")
            return
        try:
            self.store.restore_backup(Path(chosen), pwd)
        except InvalidPasswordError:
            self.error_lbl.configure(text="Неверный мастер-пароль для выбранной резервной копии.")
            return
        except Exception as exc:
            self.error_lbl.configure(text=f"Ошибка восстановления: {exc}")
            return
        self._on_unlocked(f"Хранилище восстановлено из {Path(chosen).name}.")

    def _set_busy(self, busy: bool, label: str = "") -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.pwd_entry.configure(state=state)
        if self.confirm_entry is not None:
            self.confirm_entry.configure(state=state)
        self.submit_btn.configure(state=state)
        if label:
            self.submit_btn.configure(text=label)

    def _submit(self) -> None:
        if self._busy:
            return

        pwd = self.pwd_entry.get()
        self.error_lbl.configure(text="")
        mode = self._mode

        if not pwd:
            self.error_lbl.configure(text="Введите мастер-пароль.")
            return

        if mode in ("create", "migrate"):
            confirm = self.confirm_entry.get() if self.confirm_entry else ""
            if len(pwd) < 6:
                self.error_lbl.configure(text="Мастер-пароль должен содержать минимум 6 символов.")
                return
            if pwd != confirm:
                self.error_lbl.configure(text="Введённые мастер-пароли не совпадают.")
                return

        if mode == "unlock":
            self._set_busy(True, "⏳ Проверка ключа Argon2id...")
            threading.Thread(target=self._worker_unlock, args=(pwd,), daemon=True).start()
        elif mode == "migrate":
            self._set_busy(True, "⏳ Расшифровка и перенос базы...")
            det = self._active_legacy_detection()
            threading.Thread(target=self._worker_migrate, args=(pwd, det), daemon=True).start()
        else:
            self._set_busy(True, "⏳ Создание зашифрованного хранилища...")
            threading.Thread(target=self._worker_create, args=(pwd,), daemon=True).start()

    def _worker_unlock(self, pwd: str) -> None:
        try:
            self.store.unlock(pwd)
            self.after(0, lambda: self._on_unlocked(None))
        except InvalidPasswordError:
            self.after(0, lambda: self._on_auth_error("Неверный мастер-пароль. Попробуйте ещё раз.", "🔓 Разблокировать хранилище"))
        except (CryptoError, Exception) as exc:
            self.after(0, lambda e=str(exc): self._on_auth_error(e, "🔓 Разблокировать хранилище"))

    def _worker_create(self, pwd: str) -> None:
        try:
            self.store.create_new(pwd)
            self.after(0, lambda: self._on_unlocked("Создано новое зашифрованное хранилище vault.vg."))
        except Exception as exc:
            self.after(0, lambda e=str(exc): self._on_auth_error(f"Ошибка создания: {e}", "🔐 Создать защищённое хранилище"))

    def _worker_migrate(self, pwd: str, det: LegacyDetection) -> None:
        try:
            legacy_res = read_legacy_vault(det.vault_json_path, det.secret_key_path)
            self.store.create_new(pwd, initial_entries=legacy_res.entries)
            verify_migrated_vault(self.store.vault_path, pwd, legacy_res.entries)
            count = len(legacy_res.entries)
            self.after(
                0,
                lambda c=count: self._on_migration_success(c),
            )
        except (LegacyMigrationError, CryptoError, Exception) as exc:
            self.after(
                0,
                lambda e=str(exc): self._on_auth_error(
                    f"Миграция отменена (исходные файлы не изменены): {e}",
                    f"🔐 Перенести {det.entry_count} записей и зашифровать",
                ),
            )

    def _on_migration_success(self, count: int) -> None:
        messagebox.showinfo(
            "Перенос успешно завершён",
            f"Все {count} записей перенесены и проверены в новом хранилище vault.vg!\n\n"
            "Старые файлы vault.json и secret.key специально оставлены нетронутыми для подстраховки.\n"
            "Когда убедитесь, что все пароли на месте, удалите их через «Настройки → Импорт / Экспорт».",
        )
        self._on_unlocked(f"Перенесено и проверено записей: {count}.")

    def _on_auth_error(self, message: str, restore_btn_text: str) -> None:
        self._set_busy(False, restore_btn_text)
        self.error_lbl.configure(text=message)
        self.pwd_entry.focus_set()
        if self._mode == "unlock":
            self.pwd_entry.select_range(0, "end")
