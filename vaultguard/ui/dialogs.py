"""Modal dialogs: Password Generator, Password History, and Settings/Backups/Migration."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable

import customtkinter as ctk

from vaultguard.crypto import InvalidPasswordError
from vaultguard.migration import (
    LEGACY_DB_FILENAME,
    LEGACY_KEY_FILENAME,
    LegacyMigrationError,
    detect_legacy_files,
    export_entries_to_csv,
    import_entries_from_csv,
    read_legacy_vault,
    secure_delete_file,
)
from vaultguard.security import evaluate_password_strength, generate_password
from vaultguard.storage import VaultEntry, VaultStore, format_timestamp
from vaultguard.ui.theme import COLORS, FONT_MONO, FONT_UI


def _center_toplevel(win: ctk.CTkToplevel, parent: ctk.CTk, width: int, height: int) -> None:
    parent.update_idletasks()
    px = parent.winfo_rootx()
    py = parent.winfo_rooty()
    pw = parent.winfo_width()
    ph = parent.winfo_height()
    x = max(20, px + (pw - width) // 2)
    y = max(20, py + (ph - height) // 2)
    win.geometry(f"{width}x{height}+{x}+{y}")


class PasswordGeneratorDialog(ctk.CTkToplevel):
    """Interactive cryptographic password generator modal."""

    def __init__(
        self,
        parent: ctk.CTk,
        *,
        on_copy: Callable[[str], None],
        on_use: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self.title("Генератор паролей — VaultGuard")
        self.configure(fg_color=COLORS["bg_main"])
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        _center_toplevel(self, parent, 480, 440)

        self._on_copy = on_copy
        self._on_use = on_use

        self.len_var = ctk.IntVar(value=20)
        self.upper_var = ctk.BooleanVar(value=True)
        self.lower_var = ctk.BooleanVar(value=True)
        self.digits_var = ctk.BooleanVar(value=True)
        self.symbols_var = ctk.BooleanVar(value=True)
        self.no_ambig_var = ctk.BooleanVar(value=False)
        self.current_password = ""

        self._build()
        self._regenerate()
        self.bind("<Escape>", lambda _e: self.destroy())

    def _build(self) -> None:
        container = ctk.CTkFrame(self, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=22, pady=20)

        ctk.CTkLabel(
            container,
            text="⚡ Генератор надёжных паролей",
            font=(FONT_UI, 18, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        # Preview card
        preview_card = ctk.CTkFrame(
            container,
            fg_color=COLORS["bg_card"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=12,
        )
        preview_card.pack(fill="x", pady=(14, 10))

        self.pwd_box = ctk.CTkEntry(
            preview_card,
            font=(FONT_MONO, 16, "bold"),
            fg_color="transparent",
            border_width=0,
            text_color=COLORS["text_primary"],
            height=42,
        )
        self.pwd_box.pack(fill="x", padx=14, pady=(10, 4))

        strength_row = ctk.CTkFrame(preview_card, fg_color="transparent")
        strength_row.pack(fill="x", padx=14, pady=(0, 12))

        self.strength_bar = ctk.CTkProgressBar(strength_row, height=7, corner_radius=4)
        self.strength_bar.pack(side="left", fill="x", expand=True, padx=(0, 12))

        self.strength_lbl = ctk.CTkLabel(
            strength_row,
            text="",
            font=(FONT_UI, 12, "bold"),
        )
        self.strength_lbl.pack(side="right")

        # Length slider
        len_row = ctk.CTkFrame(container, fg_color="transparent")
        len_row.pack(fill="x", pady=(8, 4))

        ctk.CTkLabel(
            len_row,
            text="Длина пароля",
            font=(FONT_UI, 13),
            text_color=COLORS["text_secondary"],
        ).pack(side="left")

        self.len_value_lbl = ctk.CTkLabel(
            len_row,
            text="20 символов",
            font=(FONT_UI, 13, "bold"),
            text_color=COLORS["accent"],
        )
        self.len_value_lbl.pack(side="right")

        self.slider = ctk.CTkSlider(
            container,
            from_=8,
            to=64,
            number_of_steps=56,
            variable=self.len_var,
            command=self._on_slider_change,
            button_color=COLORS["accent"],
            progress_color=COLORS["accent"],
        )
        self.slider.pack(fill="x", pady=(0, 14))

        # Character class switches
        opts_card = ctk.CTkFrame(
            container,
            fg_color=COLORS["bg_card"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=12,
        )
        opts_card.pack(fill="x", pady=(0, 16))

        opts_grid = ctk.CTkFrame(opts_card, fg_color="transparent")
        opts_grid.pack(fill="x", padx=14, pady=12)
        opts_grid.columnconfigure(0, weight=1)
        opts_grid.columnconfigure(1, weight=1)

        items = [
            ("Заглавные (A–Z)", self.upper_var, 0, 0),
            ("Строчные (a–z)", self.lower_var, 0, 1),
            ("Цифры (0–9)", self.digits_var, 1, 0),
            ("Спецсимволы (!@#$)", self.symbols_var, 1, 1),
            ("Исключить похожие (O0l1I)", self.no_ambig_var, 2, 0),
        ]
        for text, var, r, c in items:
            cb = ctk.CTkCheckBox(
                opts_grid,
                text=text,
                variable=var,
                command=self._regenerate,
                font=(FONT_UI, 13),
                text_color=COLORS["text_primary"],
                fg_color=COLORS["accent"],
                hover_color=COLORS["accent_hover"],
            )
            cb.grid(row=r, column=c, sticky="w", pady=5, padx=4, columnspan=2 if r == 2 else 1)

        # Action buttons
        btn_row = ctk.CTkFrame(container, fg_color="transparent")
        btn_row.pack(fill="x", side="bottom")

        ctk.CTkButton(
            btn_row,
            text="↻ Новый",
            width=105,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 13, "bold"),
            command=self._regenerate,
        ).pack(side="left")

        if self._on_use is not None:
            ctk.CTkButton(
                btn_row,
                text="Использовать",
                width=130,
                height=38,
                corner_radius=10,
                fg_color=COLORS["accent"],
                hover_color=COLORS["accent_hover"],
                font=(FONT_UI, 13, "bold"),
                command=self._handle_use,
            ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            btn_row,
            text="📋 Скопировать",
            width=135,
            height=38,
            corner_radius=10,
            fg_color=COLORS["accent"] if self._on_use is None else COLORS["bg_card"],
            hover_color=COLORS["accent_hover"] if self._on_use is None else COLORS["bg_card_hover"],
            border_width=0 if self._on_use is None else 1,
            border_color=COLORS["border"],
            text_color="#FFFFFF" if self._on_use is None else COLORS["text_primary"],
            font=(FONT_UI, 13, "bold"),
            command=self._handle_copy,
        ).pack(side="right")

    def _on_slider_change(self, val: float) -> None:
        self.len_value_lbl.configure(text=f"{int(round(val))} символов")
        self._regenerate()

    def _regenerate(self) -> None:
        pwd = generate_password(
            self.len_var.get(),
            use_upper=self.upper_var.get(),
            use_lower=self.lower_var.get(),
            use_digits=self.digits_var.get(),
            use_symbols=self.symbols_var.get(),
            exclude_ambiguous=self.no_ambig_var.get(),
        )
        self.current_password = pwd
        self.pwd_box.configure(state="normal")
        self.pwd_box.delete(0, "end")
        self.pwd_box.insert(0, pwd)
        self.pwd_box.configure(state="readonly")

        st = evaluate_password_strength(pwd)
        self.strength_bar.set(st.score / 100.0)
        self.strength_bar.configure(progress_color=st.color)
        self.strength_lbl.configure(
            text=f"{st.label} ({int(st.entropy_bits)} бит)",
            text_color=st.color,
        )

    def _handle_copy(self) -> None:
        self._on_copy(self.current_password)
        self.destroy()

    def _handle_use(self) -> None:
        if self._on_use is not None:
            self._on_use(self.current_password)
        self.destroy()


class PasswordHistoryDialog(ctk.CTkToplevel):
    """Displays previous passwords saved when an entry was edited."""

    def __init__(
        self,
        parent: ctk.CTk,
        entry: VaultEntry,
        *,
        on_copy: Callable[[str], None],
    ) -> None:
        super().__init__(parent)
        self.title(f"История паролей — {entry.site}")
        self.configure(fg_color=COLORS["bg_main"])
        self.resizable(False, True)
        self.transient(parent)
        self.grab_set()
        _center_toplevel(self, parent, 500, 380)

        self._on_copy = on_copy
        self._revealed: set[int] = set()

        ctk.CTkLabel(
            self,
            text=f"🕒 История паролей: {entry.site}",
            font=(FONT_UI, 16, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=20, pady=(18, 8))

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=16, pady=(0, 14))

        if not entry.password_history:
            ctk.CTkLabel(
                scroll,
                text="История изменений пока пуста.",
                font=(FONT_UI, 13),
                text_color=COLORS["text_secondary"],
            ).pack(pady=30)
        else:
            for idx, item in enumerate(reversed(entry.password_history)):
                pwd = item.get("password", "")
                changed_at = format_timestamp(item.get("changed_at", ""))
                card = ctk.CTkFrame(
                    scroll,
                    fg_color=COLORS["bg_card"],
                    border_width=1,
                    border_color=COLORS["border"],
                    corner_radius=10,
                )
                card.pack(fill="x", pady=5)

                left = ctk.CTkFrame(card, fg_color="transparent")
                left.pack(side="left", fill="x", expand=True, padx=12, pady=10)

                pwd_lbl = ctk.CTkLabel(
                    left,
                    text="••••••••••••",
                    font=(FONT_MONO, 13, "bold"),
                    text_color=COLORS["text_primary"],
                    anchor="w",
                )
                pwd_lbl.pack(anchor="w")

                ctk.CTkLabel(
                    left,
                    text=f"Заменён: {changed_at}",
                    font=(FONT_UI, 11),
                    text_color=COLORS["text_secondary"],
                    anchor="w",
                ).pack(anchor="w")

                btns = ctk.CTkFrame(card, fg_color="transparent")
                btns.pack(side="right", padx=10)

                def _make_toggle(i: int, lbl: ctk.CTkLabel, secret: str) -> Callable[[], None]:
                    def _toggle() -> None:
                        if i in self._revealed:
                            self._revealed.remove(i)
                            lbl.configure(text="••••••••••••")
                        else:
                            self._revealed.add(i)
                            lbl.configure(text=secret)
                    return _toggle

                ctk.CTkButton(
                    btns,
                    text="👁",
                    width=34,
                    height=30,
                    corner_radius=8,
                    fg_color=COLORS["bg_input"],
                    hover_color=COLORS["bg_card_hover"],
                    text_color=COLORS["text_primary"],
                    command=_make_toggle(idx, pwd_lbl, pwd),
                ).pack(side="left", padx=(0, 6))

                ctk.CTkButton(
                    btns,
                    text="Копировать",
                    width=95,
                    height=30,
                    corner_radius=8,
                    fg_color=COLORS["accent"],
                    hover_color=COLORS["accent_hover"],
                    font=(FONT_UI, 12, "bold"),
                    command=lambda s=pwd: self._on_copy(s),
                ).pack(side="left")

        self.bind("<Escape>", lambda _e: self.destroy())


class SettingsDialog(ctk.CTkToplevel):
    """Tabbed Settings dialog: Security & Master Password, Backups, Import/Export & Legacy Cleanup."""

    def __init__(
        self,
        parent: ctk.CTk,
        store: VaultStore,
        *,
        on_vault_changed: Callable[[str], None],
        on_settings_saved: Callable[[], None],
    ) -> None:
        super().__init__(parent)
        self.title("Настройки и безопасность — VaultGuard")
        self.configure(fg_color=COLORS["bg_main"])
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        _center_toplevel(self, parent, 620, 560)

        self.store = store
        self._on_vault_changed = on_vault_changed
        self._on_settings_saved = on_settings_saved

        self._build()
        self.bind("<Escape>", lambda _e: self.destroy())

    def _build(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=22, pady=(18, 6))

        ctk.CTkLabel(
            header,
            text="⚙ Настройки хранилища",
            font=(FONT_UI, 18, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        ctk.CTkLabel(
            header,
            text=str(self.store.base_dir),
            font=(FONT_UI, 11),
            text_color=COLORS["text_muted"],
        ).pack(side="right")

        self.tabs = ctk.CTkTabview(
            self,
            fg_color=COLORS["bg_card"],
            segmented_button_fg_color=COLORS["bg_input"],
            segmented_button_selected_color=COLORS["accent"],
            segmented_button_selected_hover_color=COLORS["accent_hover"],
            corner_radius=12,
        )
        self.tabs.pack(fill="both", expand=True, padx=20, pady=(6, 18))

        tab_sec = self.tabs.add("Безопасность")
        tab_bak = self.tabs.add("Резервные копии")
        tab_io = self.tabs.add("Импорт / Экспорт")

        self._build_security_tab(tab_sec)
        self._build_backups_tab(tab_bak)
        self._build_io_tab(tab_io)

    # ------------------------------------------------------------------
    # Tab 1: Security & Master Password
    # ------------------------------------------------------------------

    def _build_security_tab(self, tab: ctk.CTkFrame) -> None:
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=6, pady=6)

        ctk.CTkLabel(
            scroll,
            text="Автоблокировка и буфер обмена",
            font=(FONT_UI, 14, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(2, 10))

        row1 = ctk.CTkFrame(scroll, fg_color="transparent")
        row1.pack(fill="x", pady=4)
        ctk.CTkLabel(
            row1,
            text="Автоблокировка при бездействии:",
            font=(FONT_UI, 13),
            text_color=COLORS["text_secondary"],
        ).pack(side="left")

        lock_options = ["1 мин", "3 мин", "5 мин", "10 мин", "30 мин", "Выкл"]
        cur_min = self.store.settings.auto_lock_minutes
        cur_lock_str = "Выкл" if cur_min == 0 else f"{cur_min} мин"
        if cur_lock_str not in lock_options:
            cur_lock_str = "5 мин"
        self.auto_lock_var = ctk.StringVar(value=cur_lock_str)
        ctk.CTkOptionMenu(
            row1,
            values=lock_options,
            variable=self.auto_lock_var,
            width=120,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["accent"],
            text_color=COLORS["text_primary"],
        ).pack(side="right")

        row2 = ctk.CTkFrame(scroll, fg_color="transparent")
        row2.pack(fill="x", pady=4)
        ctk.CTkLabel(
            row2,
            text="Автоочистка буфера обмена:",
            font=(FONT_UI, 13),
            text_color=COLORS["text_secondary"],
        ).pack(side="left")

        clip_options = ["15 сек", "25 сек", "45 сек", "60 сек"]
        cur_clip = f"{self.store.settings.clipboard_clear_seconds} сек"
        if cur_clip not in clip_options:
            cur_clip = "25 сек"
        self.clip_var = ctk.StringVar(value=cur_clip)
        ctk.CTkOptionMenu(
            row2,
            values=clip_options,
            variable=self.clip_var,
            width=120,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["accent"],
            text_color=COLORS["text_primary"],
        ).pack(side="right")

        self.lock_min_var = ctk.BooleanVar(value=self.store.settings.lock_on_minimize)
        ctk.CTkSwitch(
            scroll,
            text="Блокировать хранилище при сворачивании окна",
            variable=self.lock_min_var,
            font=(FONT_UI, 13),
            text_color=COLORS["text_primary"],
            progress_color=COLORS["accent"],
        ).pack(anchor="w", pady=(10, 10))

        ctk.CTkButton(
            scroll,
            text="Сохранить параметры",
            width=180,
            height=34,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 13, "bold"),
            command=self._save_security_settings,
        ).pack(anchor="w", pady=(0, 14))

        # Divider
        ctk.CTkFrame(scroll, height=1, fg_color=COLORS["border"]).pack(fill="x", pady=10)

        # Change master password section
        ctk.CTkLabel(
            scroll,
            text="Смена мастер-пароля",
            font=(FONT_UI, 14, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(2, 8))

        self.cur_mp_entry = ctk.CTkEntry(
            scroll,
            placeholder_text="Текущий мастер-пароль",
            show="•",
            height=36,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
        )
        self.cur_mp_entry.pack(fill="x", pady=4)

        self.new_mp_entry = ctk.CTkEntry(
            scroll,
            placeholder_text="Новый мастер-пароль (рекомендуется от 10 символов)",
            show="•",
            height=36,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
        )
        self.new_mp_entry.pack(fill="x", pady=4)
        self.new_mp_entry.bind("<KeyRelease>", self._update_new_mp_strength)

        self.mp_strength_bar = ctk.CTkProgressBar(scroll, height=6, corner_radius=3)
        self.mp_strength_bar.set(0)
        self.mp_strength_bar.pack(fill="x", pady=(2, 2))
        self.mp_strength_lbl = ctk.CTkLabel(
            scroll,
            text="",
            font=(FONT_UI, 11),
            text_color=COLORS["text_secondary"],
        )
        self.mp_strength_lbl.pack(anchor="w")

        self.confirm_mp_entry = ctk.CTkEntry(
            scroll,
            placeholder_text="Повторите новый мастер-пароль",
            show="•",
            height=36,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
        )
        self.confirm_mp_entry.pack(fill="x", pady=4)

        ctk.CTkButton(
            scroll,
            text="🔐 Перешифровать базу новым паролем",
            height=36,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["accent"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 13, "bold"),
            command=self._change_master_password,
        ).pack(anchor="w", pady=(8, 4))

    def _update_new_mp_strength(self, _event: object = None) -> None:
        pwd = self.new_mp_entry.get()
        st = evaluate_password_strength(pwd)
        self.mp_strength_bar.set(st.score / 100.0 if pwd else 0)
        self.mp_strength_bar.configure(progress_color=st.color)
        self.mp_strength_lbl.configure(
            text=f"Надёжность: {st.label}" if pwd else "",
            text_color=st.color,
        )

    def _save_security_settings(self) -> None:
        raw_lock = self.auto_lock_var.get()
        self.store.settings.auto_lock_minutes = 0 if raw_lock == "Выкл" else int(raw_lock.split()[0])
        self.store.settings.clipboard_clear_seconds = int(self.clip_var.get().split()[0])
        self.store.settings.lock_on_minimize = self.lock_min_var.get()
        self.store.save(create_backup=False)
        self._on_settings_saved()
        messagebox.showinfo("Сохранено", "Настройки безопасности обновлены.", parent=self)

    def _change_master_password(self) -> None:
        cur = self.cur_mp_entry.get()
        new1 = self.new_mp_entry.get()
        new2 = self.confirm_mp_entry.get()

        if not cur or not new1:
            messagebox.showwarning("Внимание", "Заполните текущий и новый мастер-пароль.", parent=self)
            return
        if len(new1) < 6:
            messagebox.showwarning(
                "Слишком короткий пароль",
                "Задайте мастер-пароль длиной не менее 6 символов.",
                parent=self,
            )
            return
        if new1 != new2:
            messagebox.showwarning("Ошибка", "Новые пароли не совпадают.", parent=self)
            return

        try:
            self.store.change_master_password(cur, new1)
        except InvalidPasswordError:
            messagebox.showerror("Ошибка", "Текущий мастер-пароль указан неверно.", parent=self)
            return
        except Exception as exc:
            messagebox.showerror("Ошибка", f"Не удалось сменить мастер-пароль:\n{exc}", parent=self)
            return

        self.cur_mp_entry.delete(0, "end")
        self.new_mp_entry.delete(0, "end")
        self.confirm_mp_entry.delete(0, "end")
        self._refresh_backups_list()
        self._on_vault_changed("Мастер-пароль обновлён, база перешифрована.")
        messagebox.showinfo(
            "Готово",
            "Мастер-пароль успешно изменён. База перешифрована новым ключом (старая версия сохранена в резервных копиях).",
            parent=self,
        )

    # ------------------------------------------------------------------
    # Tab 2: Backups
    # ------------------------------------------------------------------

    def _build_backups_tab(self, tab: ctk.CTkFrame) -> None:
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.pack(fill="x", padx=8, pady=(8, 10))

        ctk.CTkLabel(
            top,
            text="Зашифрованные резервные копии создаются автоматически\nпри каждом изменении базы (хранятся до 10 последних).",
            font=(FONT_UI, 12),
            text_color=COLORS["text_secondary"],
            justify="left",
        ).pack(side="left")

        ctk.CTkButton(
            top,
            text="+ Создать сейчас",
            width=140,
            height=34,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 12, "bold"),
            command=self._create_backup_now,
        ).pack(side="right")

        self.backups_scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        self.backups_scroll.pack(fill="both", expand=True, padx=6, pady=(0, 8))
        self._refresh_backups_list()

    def _refresh_backups_list(self) -> None:
        for child in self.backups_scroll.winfo_children():
            child.destroy()

        backups = self.store.list_backups()
        if not backups:
            ctk.CTkLabel(
                self.backups_scroll,
                text="Резервных копий пока нет.",
                font=(FONT_UI, 13),
                text_color=COLORS["text_secondary"],
            ).pack(pady=30)
            return

        for bp in backups:
            stat = bp.stat()
            size_kb = max(1, round(stat.st_size / 1024, 1))
            row = ctk.CTkFrame(
                self.backups_scroll,
                fg_color=COLORS["bg_input"],
                border_width=1,
                border_color=COLORS["border"],
                corner_radius=10,
            )
            row.pack(fill="x", pady=4)

            info = ctk.CTkFrame(row, fg_color="transparent")
            info.pack(side="left", padx=12, pady=8)

            ctk.CTkLabel(
                info,
                text=bp.name,
                font=(FONT_MONO, 12, "bold"),
                text_color=COLORS["text_primary"],
            ).pack(anchor="w")
            ctk.CTkLabel(
                info,
                text=f"Размер: {size_kb} КБ",
                font=(FONT_UI, 11),
                text_color=COLORS["text_secondary"],
            ).pack(anchor="w")

            ctk.CTkButton(
                row,
                text="Восстановить",
                width=115,
                height=30,
                corner_radius=8,
                fg_color=COLORS["bg_card"],
                hover_color=COLORS["bg_card_hover"],
                border_width=1,
                border_color=COLORS["border"],
                text_color=COLORS["text_primary"],
                font=(FONT_UI, 12),
                command=lambda p=bp: self._restore_backup(p),
            ).pack(side="right", padx=10)

    def _create_backup_now(self) -> None:
        path = self.store.create_backup(prefix="manual")
        self._refresh_backups_list()
        if path:
            self._on_vault_changed(f"Создана резервная копия: {path.name}")

    def _restore_backup(self, backup_path: Path) -> None:
        if not messagebox.askyesno(
            "Восстановление из резервной копии",
            f"Заменить текущую базу копией {backup_path.name}?\n"
            "Текущая база предварительно сохранится с префиксом pre_restore_.",
            parent=self,
        ):
            return

        dialog = ctk.CTkInputDialog(
            text="Введите мастер-пароль от этой резервной копии:",
            title="Подтверждение восстановления",
        )
        pwd = dialog.get_input()
        if not pwd:
            return

        try:
            self.store.restore_backup(backup_path, pwd)
        except InvalidPasswordError:
            messagebox.showerror("Ошибка", "Неверный мастер-пароль для выбранной копии.", parent=self)
            return
        except Exception as exc:
            messagebox.showerror("Ошибка", f"Не удалось восстановить копию:\n{exc}", parent=self)
            return

        self._refresh_backups_list()
        self._on_vault_changed(f"База восстановлена из {backup_path.name}.")
        messagebox.showinfo("Готово", "Резервная копия успешно восстановлена.", parent=self)

    # ------------------------------------------------------------------
    # Tab 3: Import / Export & Legacy Cleanup
    # ------------------------------------------------------------------

    def _build_io_tab(self, tab: ctk.CTkFrame) -> None:
        self.io_scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        self.io_scroll.pack(fill="both", expand=True, padx=6, pady=6)
        self._render_io_tab()

    def _render_io_tab(self) -> None:
        for child in self.io_scroll.winfo_children():
            child.destroy()

        # Legacy import card
        legacy_card = ctk.CTkFrame(
            self.io_scroll,
            fg_color=COLORS["bg_input"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=12,
        )
        legacy_card.pack(fill="x", pady=(4, 10))

        ctk.CTkLabel(
            legacy_card,
            text="🔄 Импорт из старого менеджера (vault.json + secret.key)",
            font=(FONT_UI, 13, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=14, pady=(12, 4))

        ctk.CTkLabel(
            legacy_card,
            text="Выберите папку со старыми файлами — записи будут расшифрованы и добавлены\nв текущее защищённое хранилище без изменения исходных файлов.",
            font=(FONT_UI, 12),
            text_color=COLORS["text_secondary"],
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 10))

        ctk.CTkButton(
            legacy_card,
            text="Выбрать папку со старой базой...",
            width=240,
            height=34,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 12, "bold"),
            command=self._import_legacy_folder,
        ).pack(anchor="w", padx=14, pady=(0, 12))

        # CSV card
        csv_card = ctk.CTkFrame(
            self.io_scroll,
            fg_color=COLORS["bg_input"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=12,
        )
        csv_card.pack(fill="x", pady=(0, 10))

        ctk.CTkLabel(
            csv_card,
            text="📄 Импорт и экспорт CSV",
            font=(FONT_UI, 13, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=14, pady=(12, 4))

        ctk.CTkLabel(
            csv_card,
            text="Поддерживается перенос в KeePassXC и Excel. Помните: CSV-файл не зашифрован!",
            font=(FONT_UI, 12),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=14, pady=(0, 10))

        csv_btns = ctk.CTkFrame(csv_card, fg_color="transparent")
        csv_btns.pack(anchor="w", padx=14, pady=(0, 12))

        ctk.CTkButton(
            csv_btns,
            text="📥 Импорт CSV",
            width=140,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 12, "bold"),
            command=self._import_csv,
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            csv_btns,
            text="📤 Экспорт CSV",
            width=140,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["warning"],
            text_color=COLORS["warning"],
            font=(FONT_UI, 12, "bold"),
            command=self._export_csv,
        ).pack(side="left")

        # Legacy cleanup warning card if old files still exist next to vault.vg
        old_json = self.store.base_dir / LEGACY_DB_FILENAME
        old_key = self.store.base_dir / LEGACY_KEY_FILENAME
        if old_json.is_file() or old_key.is_file():
            warn_card = ctk.CTkFrame(
                self.io_scroll,
                fg_color=COLORS["danger_soft"],
                border_width=1,
                border_color=COLORS["danger"],
                corner_radius=12,
            )
            warn_card.pack(fill="x", pady=(4, 6))

            found_names = [p.name for p in (old_json, old_key) if p.is_file()]
            ctk.CTkLabel(
                warn_card,
                text="⚠ В папке остались старые незащищённые файлы: " + ", ".join(found_names),
                font=(FONT_UI, 13, "bold"),
                text_color=COLORS["danger"],
            ).pack(anchor="w", padx=14, pady=(12, 4))

            ctk.CTkLabel(
                warn_card,
                text="Если вы уже убедились, что все записи перенесены в VaultGuard,\nудалите старые файлы, чтобы ключ и логины не лежали в открытом виде.",
                font=(FONT_UI, 12),
                text_color=COLORS["text_primary"],
                justify="left",
            ).pack(anchor="w", padx=14, pady=(0, 10))

            ctk.CTkButton(
                warn_card,
                text="🗑 Безопасно затереть и удалить старые файлы",
                height=34,
                corner_radius=9,
                fg_color=COLORS["danger"],
                hover_color=COLORS["danger_hover"],
                font=(FONT_UI, 12, "bold"),
                command=self._shred_legacy_files,
            ).pack(anchor="w", padx=14, pady=(0, 12))

    def _import_legacy_folder(self) -> None:
        folder = filedialog.askdirectory(
            title="Выберите папку с vault.json и secret.key",
            parent=self,
        )
        if not folder:
            return
        folder_path = Path(folder)
        try:
            res = read_legacy_vault(
                folder_path / LEGACY_DB_FILENAME,
                folder_path / LEGACY_KEY_FILENAME,
            )
        except LegacyMigrationError as exc:
            messagebox.showerror("Ошибка миграции", str(exc), parent=self)
            return

        # Avoid adding exact duplicates already in the vault
        existing_triples = {(e.site, e.login, e.password) for e in self.store.entries}
        added = 0
        skipped = 0
        for entry in res.entries:
            triple = (entry.site, entry.login, entry.password)
            if triple in existing_triples:
                skipped += 1
                continue
            self.store.entries.append(entry)
            existing_triples.add(triple)
            added += 1

        if added > 0:
            self.store.save(create_backup=True)
            self._refresh_backups_list()
            self._on_vault_changed(f"Импортировано из старой базы: {added} записей.")

        msg = f"Прочитано записей из старой базы: {res.total_raw}\nДобавлено новых: {added}"
        if skipped:
            msg += f"\nПропущено дубликатов: {skipped}"
        messagebox.showinfo("Импорт завершён", msg, parent=self)

    def _import_csv(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Импорт паролей из CSV",
            filetypes=[("CSV файлы", "*.csv"), ("Все файлы", "*.*")],
            parent=self,
        )
        if not file_path:
            return
        try:
            entries = import_entries_from_csv(Path(file_path))
        except Exception as exc:
            messagebox.showerror("Ошибка", f"Не удалось прочитать CSV:\n{exc}", parent=self)
            return

        if not entries:
            messagebox.showinfo("Импорт CSV", "В выбранном файле не найдено записей.", parent=self)
            return

        self.store.entries.extend(entries)
        self.store.save(create_backup=True)
        self._refresh_backups_list()
        self._on_vault_changed(f"Импортировано из CSV: {len(entries)} записей.")
        messagebox.showinfo("Готово", f"Успешно импортировано записей: {len(entries)}", parent=self)

    def _export_csv(self) -> None:
        if not self.store.entries:
            messagebox.showinfo("Экспорт CSV", "Хранилище пусто.", parent=self)
            return
        if not messagebox.askyesno(
            "Предупреждение о безопасности",
            "Экспортированный CSV-файл НЕ зашифрован — все пароли будут записаны открытым текстом.\n\n"
            "Продолжить экспорт?",
            parent=self,
        ):
            return
        file_path = filedialog.asksaveasfilename(
            title="Сохранить CSV",
            defaultextension=".csv",
            filetypes=[("CSV файлы", "*.csv")],
            parent=self,
        )
        if not file_path:
            return
        try:
            count = export_entries_to_csv(self.store.entries, Path(file_path))
        except Exception as exc:
            messagebox.showerror("Ошибка", f"Не удалось экспортировать CSV:\n{exc}", parent=self)
            return
        messagebox.showinfo(
            "Экспорт завершён",
            f"Экспортировано записей: {count}\nНе забудьте удалить CSV после переноса!",
            parent=self,
        )

    def _shred_legacy_files(self) -> None:
        if not messagebox.askyesno(
            "Подтвердите удаление старых файлов",
            "Вы уверены, что все ваши записи успешно перенесены в VaultGuard и открываются?\n\n"
            "Файлы vault.json и secret.key в этой папке будут перезаписаны случайными данными и удалены без возможности восстановления.",
            parent=self,
        ):
            return

        removed: list[str] = []
        for name in (LEGACY_DB_FILENAME, LEGACY_KEY_FILENAME):
            p = self.store.base_dir / name
            if p.is_file():
                secure_delete_file(p)
                removed.append(name)

        self._render_io_tab()
        self._on_vault_changed("Старые незащищённые файлы безопасно удалены.")
        messagebox.showinfo(
            "Очистка выполнена",
            "Удалены файлы: " + ", ".join(removed)
            + "\n\nПримечание: на флеш-накопителях из-за wear-leveling старые блоки памяти могут очищаться контроллером не сразу, но доступ из файловой системы полностью закрыт.",
            parent=self,
        )
