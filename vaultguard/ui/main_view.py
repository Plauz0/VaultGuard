"""Main 3-pane workspace: Sidebar | Entry List | Detail & Editor."""

from __future__ import annotations

import webbrowser
from tkinter import messagebox
from typing import Callable

import customtkinter as ctk

from vaultguard import __app_name__
from vaultguard.migration import LEGACY_DB_FILENAME, LEGACY_KEY_FILENAME
from vaultguard.security import evaluate_password_strength, generate_password
from vaultguard.storage import CATEGORIES, VaultEntry, VaultStore, format_timestamp
from vaultguard.ui.dialogs import PasswordGeneratorDialog, PasswordHistoryDialog, SettingsDialog
from vaultguard.ui.theme import (
    CATEGORY_ICONS,
    COLORS,
    FONT_MONO,
    FONT_UI,
    avatar_color_for,
    avatar_initial,
)


class MainView(ctk.CTkFrame):
    """3-pane Bitwarden/1Password-inspired workspace."""

    def __init__(
        self,
        parent: ctk.CTk,
        store: VaultStore,
        *,
        on_lock: Callable[[], None],
        on_copy_secret: Callable[[str, str], None],
        on_copy_plain: Callable[[str, str], None],
        on_toggle_theme: Callable[[], None],
        on_settings_saved: Callable[[], None],
        on_clear_clipboard_now: Callable[[], None],
    ) -> None:
        super().__init__(parent, fg_color=COLORS["bg_main"], corner_radius=0)
        self.parent_app = parent
        self.store = store
        self._on_lock = on_lock
        self._on_copy_secret = on_copy_secret
        self._on_copy_plain = on_copy_plain
        self._on_toggle_theme = on_toggle_theme
        self._on_settings_saved = on_settings_saved
        self._on_clear_clipboard_now = on_clear_clipboard_now

        self.active_filter: str = "all"  # "all" | "favorites" | "audit" | category name
        self.selected_entry_id: str | None = None
        self.editing_mode: bool = False
        self.creating_new: bool = False
        self.detail_pwd_revealed: bool = False
        self.legacy_banner_dismissed: bool = False

        self.search_var = ctk.StringVar(value="")
        self.search_var.trace_add("write", lambda *_: self.refresh_entry_list())

        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._card_frames: dict[str, ctk.CTkFrame] = {}

        self._build_layout()
        self.refresh_all()

    # ------------------------------------------------------------------
    # Top-level 3-pane layout + Status bar
    # ------------------------------------------------------------------

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)
        self.grid_columnconfigure(0, weight=0, minsize=225)
        self.grid_columnconfigure(1, weight=0, minsize=315)
        self.grid_columnconfigure(2, weight=1, minsize=400)

        # 1) Left Sidebar
        self.sidebar = ctk.CTkFrame(
            self,
            width=225,
            fg_color=COLORS["bg_sidebar"],
            corner_radius=0,
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        self._build_sidebar()

        # 2) Middle Entry List Column
        self.list_col = ctk.CTkFrame(
            self,
            width=315,
            fg_color=COLORS["bg_list"],
            corner_radius=0,
        )
        self.list_col.grid(row=0, column=1, sticky="nsew")
        self.list_col.grid_propagate(False)
        self._build_list_column()

        # 3) Right Detail / Editor Area
        self.detail_col = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_main"],
            corner_radius=0,
        )
        self.detail_col.grid(row=0, column=2, sticky="nsew")

        # 4) Bottom Status Bar
        self.status_bar = ctk.CTkFrame(
            self,
            height=30,
            fg_color=COLORS["bg_sidebar"],
            corner_radius=0,
        )
        self.status_bar.grid(row=1, column=0, columnspan=3, sticky="ew")
        self.status_bar.grid_propagate(False)

        self.status_lbl = ctk.CTkLabel(
            self.status_bar,
            text="Хранилище разблокировано.",
            font=(FONT_UI, 11),
            text_color=COLORS["text_secondary"],
        )
        self.status_lbl.pack(side="left", padx=14)

        self.meta_status_lbl = ctk.CTkLabel(
            self.status_bar,
            text="",
            font=(FONT_UI, 11),
            text_color=COLORS["text_muted"],
        )
        self.meta_status_lbl.pack(side="right", padx=14)

        self.clip_status_btn = ctk.CTkButton(
            self.status_bar,
            text="",
            height=22,
            corner_radius=6,
            fg_color="transparent",
            hover_color=COLORS["bg_card_hover"],
            text_color=COLORS["warning"],
            font=(FONT_UI, 11, "bold"),
            command=self._on_clear_clipboard_now,
        )
        # Packed dynamically only when clipboard countdown is active

    def _build_sidebar(self) -> None:
        # Brand header
        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=16, pady=(18, 12))

        ctk.CTkLabel(
            brand,
            text=f"🛡 {__app_name__}",
            font=(FONT_UI, 18, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        ctk.CTkButton(
            self.sidebar,
            text="🔒 Заблокировать",
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["danger_soft"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 12, "bold"),
            command=self._on_lock,
        ).pack(fill="x", padx=14, pady=(0, 14))

        # Navigation scrollable container
        self.nav_scroll = ctk.CTkScrollableFrame(self.sidebar, fg_color="transparent")
        self.nav_scroll.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        # Bottom tools
        bottom = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        bottom.pack(fill="x", side="bottom", padx=12, pady=(4, 12))

        ctk.CTkFrame(bottom, height=1, fg_color=COLORS["border"]).pack(fill="x", pady=(0, 10))

        ctk.CTkButton(
            bottom,
            text="⚡ Генератор паролей",
            height=34,
            corner_radius=9,
            anchor="w",
            fg_color="transparent",
            hover_color=COLORS["bg_card_hover"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 13),
            command=self.open_generator_dialog,
        ).pack(fill="x", pady=2)

        ctk.CTkButton(
            bottom,
            text="⚙ Настройки и бэкапы",
            height=34,
            corner_radius=9,
            anchor="w",
            fg_color="transparent",
            hover_color=COLORS["bg_card_hover"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 13),
            command=self.open_settings_dialog,
        ).pack(fill="x", pady=2)

        self.theme_btn = ctk.CTkButton(
            bottom,
            text=self._theme_button_label(),
            height=34,
            corner_radius=9,
            anchor="w",
            fg_color="transparent",
            hover_color=COLORS["bg_card_hover"],
            text_color=COLORS["text_secondary"],
            font=(FONT_UI, 13),
            command=self._handle_toggle_theme,
        )
        self.theme_btn.pack(fill="x", pady=2)

    def _theme_button_label(self) -> str:
        return "☀ Светлая тема" if self.store.settings.theme == "dark" else "🌙 Тёмная тема"

    def _handle_toggle_theme(self) -> None:
        self._on_toggle_theme()
        self.theme_btn.configure(text=self._theme_button_label())

    def _build_list_column(self) -> None:
        top = ctk.CTkFrame(self.list_col, fg_color="transparent")
        top.pack(fill="x", padx=12, pady=(14, 10))

        search_row = ctk.CTkFrame(top, fg_color="transparent")
        search_row.pack(fill="x")

        self.search_entry = ctk.CTkEntry(
            search_row,
            textvariable=self.search_var,
            placeholder_text="🔍 Поиск...",
            height=36,
            corner_radius=10,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            font=(FONT_UI, 13),
        )
        self.search_entry.pack(side="left", fill="x", expand=True)

        ctk.CTkButton(
            search_row,
            text="+",
            width=36,
            height=36,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 18, "bold"),
            command=self.start_create_entry,
        ).pack(side="right", padx=(8, 0))

        self.list_count_lbl = ctk.CTkLabel(
            top,
            text="",
            font=(FONT_UI, 11),
            text_color=COLORS["text_muted"],
        )
        self.list_count_lbl.pack(anchor="w", pady=(8, 0), padx=2)

        self.entries_scroll = ctk.CTkScrollableFrame(self.list_col, fg_color="transparent")
        self.entries_scroll.pack(fill="both", expand=True, padx=6, pady=(0, 8))

    # ------------------------------------------------------------------
    # Refresh Sidebar / Entry List / Detail View
    # ------------------------------------------------------------------

    def refresh_all(self) -> None:
        self.refresh_sidebar()
        self.refresh_entry_list()
        self.refresh_detail()
        self.update_meta_status()

    def update_meta_status(self) -> None:
        lock_min = self.store.settings.auto_lock_minutes
        lock_txt = "Автоблокировка: выкл" if lock_min == 0 else f"Автоблокировка: {lock_min} мин"
        self.meta_status_lbl.configure(text=f"{lock_txt}  •  Записей: {len(self.store.entries)}")

    def set_status(self, message: str) -> None:
        self.status_lbl.configure(text=message)

    def set_clipboard_countdown(self, seconds_left: int | None) -> None:
        if seconds_left is None or seconds_left <= 0:
            self.clip_status_btn.pack_forget()
        else:
            self.clip_status_btn.configure(text=f"⏳ Буфер очистится: {seconds_left} с (очистить)")
            if not self.clip_status_btn.winfo_ismapped():
                self.clip_status_btn.pack(side="right", padx=(0, 10))

    def refresh_sidebar(self) -> None:
        for child in self.nav_scroll.winfo_children():
            child.destroy()
        self._nav_buttons.clear()

        total = len(self.store.entries)
        favs = sum(1 for e in self.store.entries if e.favorite)
        issues = len(self.store.audit_issue_ids())

        def _add_nav_btn(key: str, icon: str, label: str, count: int, warn: bool = False) -> None:
            is_active = self.active_filter == key
            text_color = COLORS["accent"] if is_active else (COLORS["warning"] if warn and count > 0 else COLORS["text_primary"])
            fg = COLORS["accent_soft"] if is_active else "transparent"
            btn = ctk.CTkButton(
                self.nav_scroll,
                text=f" {icon}  {label}   ({count})",
                height=34,
                corner_radius=9,
                anchor="w",
                fg_color=fg,
                hover_color=COLORS["bg_card_hover"],
                text_color=text_color,
                font=(FONT_UI, 13, "bold" if is_active else "normal"),
                command=lambda k=key: self._select_filter(k),
            )
            btn.pack(fill="x", pady=2)
            self._nav_buttons[key] = btn

        _add_nav_btn("all", "🗂", "Все записи", total)
        _add_nav_btn("favorites", "★", "Избранное", favs)
        _add_nav_btn("audit", "🛡", "Аудит паролей", issues, warn=True)

        ctk.CTkLabel(
            self.nav_scroll,
            text="КАТЕГОРИИ",
            font=(FONT_UI, 10.5, "bold"),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=8, pady=(14, 4))

        for cat in CATEGORIES:
            cnt = sum(1 for e in self.store.entries if e.category == cat)
            _add_nav_btn(cat, CATEGORY_ICONS.get(cat, "📁"), cat, cnt)

    def _select_filter(self, key: str) -> None:
        self.active_filter = key
        self.refresh_sidebar()
        self.refresh_entry_list()

    def _filtered_entries(self) -> list[VaultEntry]:
        q = self.search_var.get().strip().lower()
        audit_ids = self.store.audit_issue_ids() if self.active_filter == "audit" else set()

        result: list[VaultEntry] = []
        for entry in self.store.entries:
            if self.active_filter == "favorites" and not entry.favorite:
                continue
            if self.active_filter == "audit" and entry.id not in audit_ids:
                continue
            if self.active_filter in CATEGORIES and entry.category != self.active_filter:
                continue

            if q:
                haystack = f"{entry.site} {entry.login} {entry.url} {entry.notes} {entry.category}".lower()
                if q not in haystack:
                    continue
            result.append(entry)

        # Favorites first, then alphabetical by site
        result.sort(key=lambda e: (not e.favorite, e.site.lower()))
        return result

    def refresh_entry_list(self) -> None:
        for child in self.entries_scroll.winfo_children():
            child.destroy()
        self._card_frames.clear()

        items = self._filtered_entries()
        filter_titles = {
            "all": "Все записи",
            "favorites": "Избранное",
            "audit": "Слабые / повторяющиеся",
        }
        title = filter_titles.get(self.active_filter, self.active_filter)
        self.list_count_lbl.configure(text=f"{title}: {len(items)}")

        if not items:
            ctk.CTkLabel(
                self.entries_scroll,
                text="Ничего не найдено.\nНажмите «+», чтобы добавить запись.",
                font=(FONT_UI, 13),
                text_color=COLORS["text_muted"],
                justify="center",
            ).pack(pady=40)
            return

        issue_ids = self.store.audit_issue_ids()

        for entry in items:
            is_selected = entry.id == self.selected_entry_id and not self.creating_new
            card = ctk.CTkFrame(
                self.entries_scroll,
                fg_color=COLORS["bg_card_selected"] if is_selected else COLORS["bg_card"],
                border_width=1,
                border_color=COLORS["accent"] if is_selected else COLORS["border"],
                corner_radius=12,
                cursor="hand2",
            )
            card.pack(fill="x", pady=4, padx=2)
            self._card_frames[entry.id] = card

            avatar = ctk.CTkLabel(
                card,
                text=avatar_initial(entry.site),
                width=38,
                height=38,
                corner_radius=10,
                fg_color=avatar_color_for(entry.site),
                text_color="#FFFFFF",
                font=(FONT_UI, 15, "bold"),
            )
            avatar.pack(side="left", padx=(10, 10), pady=10)

            text_box = ctk.CTkFrame(card, fg_color="transparent")
            text_box.pack(side="left", fill="both", expand=True, pady=8)

            site_lbl = ctk.CTkLabel(
                text_box,
                text=entry.site,
                font=(FONT_UI, 13, "bold"),
                text_color=COLORS["text_primary"],
                anchor="w",
            )
            site_lbl.pack(fill="x")

            login_lbl = ctk.CTkLabel(
                text_box,
                text=entry.login or "—",
                font=(FONT_UI, 12),
                text_color=COLORS["text_secondary"],
                anchor="w",
            )
            login_lbl.pack(fill="x")

            right_badges = ctk.CTkFrame(card, fg_color="transparent")
            right_badges.pack(side="right", padx=(4, 10))

            if entry.favorite:
                star_lbl = ctk.CTkLabel(
                    right_badges,
                    text="★",
                    font=(FONT_UI, 14),
                    text_color=COLORS["star_active"],
                )
                star_lbl.pack(side="top")
                star_lbl.bind("<Button-1>", lambda _e, eid=entry.id: self.select_entry(eid))

            if entry.id in issue_ids:
                dot = ctk.CTkLabel(
                    right_badges,
                    text="●",
                    font=(FONT_UI, 10),
                    text_color=COLORS["warning"],
                )
                dot.pack(side="bottom")
                dot.bind("<Button-1>", lambda _e, eid=entry.id: self.select_entry(eid))

            # Bind click across card and children
            for w in (card, avatar, text_box, site_lbl, login_lbl, right_badges):
                w.bind("<Button-1>", lambda _e, eid=entry.id: self.select_entry(eid))

    def select_entry(self, entry_id: str) -> None:
        self.selected_entry_id = entry_id
        self.editing_mode = False
        self.creating_new = False
        self.detail_pwd_revealed = False
        self.refresh_entry_list()
        self.refresh_detail()

    def start_create_entry(self) -> None:
        self.creating_new = True
        self.editing_mode = True
        self.selected_entry_id = None
        self.refresh_entry_list()
        self.refresh_detail()

    def start_edit_entry(self) -> None:
        if self.selected_entry_id is None:
            return
        self.creating_new = False
        self.editing_mode = True
        self.refresh_detail()

    def cancel_edit(self) -> None:
        self.creating_new = False
        self.editing_mode = False
        self.refresh_entry_list()
        self.refresh_detail()

    # ------------------------------------------------------------------
    # Right Pane: Detail View / Editor / Dashboard Empty State
    # ------------------------------------------------------------------

    def refresh_detail(self) -> None:
        for child in self.detail_col.winfo_children():
            child.destroy()

        # Subtle top reminder if legacy plaintext files still exist in same folder
        legacy_present = (
            (self.store.base_dir / LEGACY_DB_FILENAME).is_file()
            or (self.store.base_dir / LEGACY_KEY_FILENAME).is_file()
        )
        if legacy_present and not self.legacy_banner_dismissed:
            self._build_legacy_reminder_banner()

        if self.editing_mode:
            entry = None if self.creating_new else self.store.get_entry(self.selected_entry_id or "")
            self._build_editor_pane(entry)
            return

        entry = self.store.get_entry(self.selected_entry_id or "") if self.selected_entry_id else None
        if entry is None:
            self._build_empty_dashboard()
        else:
            self._build_entry_detail_pane(entry)

    def _build_legacy_reminder_banner(self) -> None:
        banner = ctk.CTkFrame(
            self.detail_col,
            fg_color=COLORS["warning_soft"],
            border_width=1,
            border_color=COLORS["warning"],
            corner_radius=10,
        )
        banner.pack(fill="x", padx=20, pady=(14, 0))

        ctk.CTkLabel(
            banner,
            text="⚠ Рядом лежат старые незашифрованные файлы (vault.json / secret.key).",
            font=(FONT_UI, 12, "bold"),
            text_color=COLORS["warning"],
        ).pack(side="left", padx=12, pady=8)

        ctk.CTkButton(
            banner,
            text="✕",
            width=26,
            height=26,
            corner_radius=6,
            fg_color="transparent",
            hover_color=COLORS["bg_card_hover"],
            text_color=COLORS["text_secondary"],
            command=self._dismiss_legacy_banner,
        ).pack(side="right", padx=(4, 8))

        ctk.CTkButton(
            banner,
            text="Удалить в настройках",
            height=26,
            corner_radius=7,
            fg_color=COLORS["warning"],
            hover_color="#B45309",
            text_color="#FFFFFF",
            font=(FONT_UI, 12, "bold"),
            command=lambda: self.open_settings_dialog(initial_tab="Импорт / Экспорт"),
        ).pack(side="right", padx=4, pady=6)

    def _dismiss_legacy_banner(self) -> None:
        self.legacy_banner_dismissed = True
        self.refresh_detail()

    def _build_empty_dashboard(self) -> None:
        wrapper = ctk.CTkFrame(self.detail_col, fg_color="transparent")
        wrapper.place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(
            wrapper,
            text="🛡",
            width=68,
            height=68,
            corner_radius=20,
            fg_color=COLORS["accent_soft"],
            text_color=COLORS["accent"],
            font=(FONT_UI, 34),
        ).pack(pady=(0, 14))

        ctk.CTkLabel(
            wrapper,
            text="Выберите запись слева",
            font=(FONT_UI, 20, "bold"),
            text_color=COLORS["text_primary"],
        ).pack()

        total = len(self.store.entries)
        weak = len(self.store.weak_password_ids())
        dups = len(self.store.duplicate_password_ids())
        backups = len(self.store.list_backups())

        stats_card = ctk.CTkFrame(
            wrapper,
            fg_color=COLORS["bg_card"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=14,
        )
        stats_card.pack(pady=18, padx=10)

        grid = ctk.CTkFrame(stats_card, fg_color="transparent")
        grid.pack(padx=20, pady=14)

        stat_items = [
            (str(total), "Всего записей", COLORS["accent"]),
            (str(weak), "Слабых паролей", COLORS["danger"] if weak else COLORS["success"]),
            (str(dups), "Повторяющихся", COLORS["warning"] if dups else COLORS["success"]),
            (str(backups), "Бэкапов", COLORS["text_primary"]),
        ]
        for col_idx, (num, caption, col_color) in enumerate(stat_items):
            cell = ctk.CTkFrame(grid, fg_color="transparent")
            cell.grid(row=0, column=col_idx, padx=14)
            ctk.CTkLabel(
                cell,
                text=num,
                font=(FONT_UI, 22, "bold"),
                text_color=col_color,
            ).pack()
            ctk.CTkLabel(
                cell,
                text=caption,
                font=(FONT_UI, 11),
                text_color=COLORS["text_secondary"],
            ).pack()

        actions = ctk.CTkFrame(wrapper, fg_color="transparent")
        actions.pack(pady=(4, 0))

        ctk.CTkButton(
            actions,
            text="+ Добавить запись",
            height=38,
            width=165,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 13, "bold"),
            command=self.start_create_entry,
        ).pack(side="left", padx=6)

        ctk.CTkButton(
            actions,
            text="⚡ Генератор паролей",
            height=38,
            width=175,
            corner_radius=10,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 13, "bold"),
            command=self.open_generator_dialog,
        ).pack(side="left", padx=6)

    def _build_entry_detail_pane(self, entry: VaultEntry) -> None:
        scroll = ctk.CTkScrollableFrame(self.detail_col, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=22, pady=18)

        # Header
        header = ctk.CTkFrame(scroll, fg_color="transparent")
        header.pack(fill="x", pady=(0, 14))

        ctk.CTkLabel(
            header,
            text=avatar_initial(entry.site),
            width=54,
            height=54,
            corner_radius=14,
            fg_color=avatar_color_for(entry.site),
            text_color="#FFFFFF",
            font=(FONT_UI, 22, "bold"),
        ).pack(side="left")

        title_box = ctk.CTkFrame(header, fg_color="transparent")
        title_box.pack(side="left", padx=(14, 0), fill="x", expand=True)

        ctk.CTkLabel(
            title_box,
            text=entry.site,
            font=(FONT_UI, 22, "bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(anchor="w")

        cat_icon = CATEGORY_ICONS.get(entry.category, "📁")
        ctk.CTkLabel(
            title_box,
            text=f"{cat_icon} {entry.category}",
            font=(FONT_UI, 12),
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(anchor="w")

        # Top right action buttons
        act_box = ctk.CTkFrame(header, fg_color="transparent")
        act_box.pack(side="right")

        ctk.CTkButton(
            act_box,
            text="★" if entry.favorite else "☆",
            width=36,
            height=36,
            corner_radius=9,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["star_active"] if entry.favorite else COLORS["star_inactive"],
            font=(FONT_UI, 17),
            command=lambda eid=entry.id: self._toggle_favorite(eid),
        ).pack(side="left", padx=4)

        ctk.CTkButton(
            act_box,
            text="✏ Изменить",
            width=105,
            height=36,
            corner_radius=9,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 13, "bold"),
            command=self.start_edit_entry,
        ).pack(side="left", padx=4)

        ctk.CTkButton(
            act_box,
            text="🗑",
            width=36,
            height=36,
            corner_radius=9,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["danger_soft"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["danger"],
            font=(FONT_UI, 15),
            command=lambda eid=entry.id: self._delete_entry(eid),
        ).pack(side="left", padx=(4, 0))

        # Security alert if weak or duplicate
        st = evaluate_password_strength(entry.password)
        is_dup = entry.id in self.store.duplicate_password_ids()
        warnings: list[str] = []
        if st.score < 50:
            warnings.append(f"Слабый пароль ({st.label})")
        if is_dup:
            warnings.append("Этот пароль используется в нескольких записях")

        if warnings:
            warn_box = ctk.CTkFrame(
                scroll,
                fg_color=COLORS["danger_soft"] if st.score < 35 else COLORS["warning_soft"],
                border_width=1,
                border_color=COLORS["danger"] if st.score < 35 else COLORS["warning"],
                corner_radius=10,
            )
            warn_box.pack(fill="x", pady=(0, 12))
            ctk.CTkLabel(
                warn_box,
                text="⚠ Рекомендация безопасности: " + " • ".join(warnings),
                font=(FONT_UI, 12, "bold"),
                text_color=COLORS["danger"] if st.score < 35 else COLORS["warning"],
            ).pack(anchor="w", padx=14, pady=9)

        # Credentials card
        card = ctk.CTkFrame(
            scroll,
            fg_color=COLORS["bg_card"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=14,
        )
        card.pack(fill="x", pady=(0, 14))

        # Login field row
        self._build_detail_row(
            card,
            label="Логин / Email",
            value=entry.login or "—",
            mono=False,
            buttons=[
                ("📋 Копировать", COLORS["bg_input"], COLORS["text_primary"], lambda v=entry.login: self._copy_login(v)),
            ],
        )

        ctk.CTkFrame(card, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=16)

        # Password field row
        pwd_block = ctk.CTkFrame(card, fg_color="transparent")
        pwd_block.pack(fill="x", padx=16, pady=14)

        pwd_top = ctk.CTkFrame(pwd_block, fg_color="transparent")
        pwd_top.pack(fill="x")

        left_pwd = ctk.CTkFrame(pwd_top, fg_color="transparent")
        left_pwd.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            left_pwd,
            text="Пароль",
            font=(FONT_UI, 12, "bold"),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w")

        shown_pwd = entry.password if self.detail_pwd_revealed else "•" * max(10, min(18, len(entry.password)))
        self.detail_pwd_lbl = ctk.CTkLabel(
            left_pwd,
            text=shown_pwd if entry.password else "—",
            font=(FONT_MONO, 15, "bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        )
        self.detail_pwd_lbl.pack(anchor="w", pady=(3, 0))

        pwd_btns = ctk.CTkFrame(pwd_top, fg_color="transparent")
        pwd_btns.pack(side="right")

        ctk.CTkButton(
            pwd_btns,
            text="🙈 Скрыть" if self.detail_pwd_revealed else "👁 Показать",
            width=95,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 12),
            command=self._toggle_detail_password,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            pwd_btns,
            text="📋 Копировать",
            width=115,
            height=34,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 12, "bold"),
            command=lambda p=entry.password, s=entry.site: self._on_copy_secret(p, s),
        ).pack(side="left")

        # Strength meter under password
        st_row = ctk.CTkFrame(pwd_block, fg_color="transparent")
        st_row.pack(fill="x", pady=(10, 0))

        bar = ctk.CTkProgressBar(st_row, height=6, corner_radius=3, progress_color=st.color)
        bar.set(st.score / 100.0)
        bar.pack(side="left", fill="x", expand=True, padx=(0, 12))

        ctk.CTkLabel(
            st_row,
            text=f"{st.label} ({int(st.entropy_bits)} бит)",
            font=(FONT_UI, 12, "bold"),
            text_color=st.color,
        ).pack(side="right")

        # URL row (if present)
        if entry.url:
            ctk.CTkFrame(card, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=16)
            self._build_detail_row(
                card,
                label="Веб-сайт (URL)",
                value=entry.url,
                mono=False,
                buttons=[
                    ("🌐 Открыть", COLORS["bg_input"], COLORS["accent"], lambda u=entry.url: self._open_url(u)),
                    ("📋", COLORS["bg_input"], COLORS["text_primary"], lambda u=entry.url: self._on_copy_plain(u, "URL скопирован.")),
                ],
            )

        # Notes card (if present)
        if entry.notes:
            notes_card = ctk.CTkFrame(
                scroll,
                fg_color=COLORS["bg_card"],
                border_width=1,
                border_color=COLORS["border"],
                corner_radius=14,
            )
            notes_card.pack(fill="x", pady=(0, 14))

            ctk.CTkLabel(
                notes_card,
                text="Заметки",
                font=(FONT_UI, 12, "bold"),
                text_color=COLORS["text_muted"],
            ).pack(anchor="w", padx=16, pady=(12, 4))

            ctk.CTkLabel(
                notes_card,
                text=entry.notes,
                font=(FONT_UI, 13),
                text_color=COLORS["text_primary"],
                justify="left",
                wraplength=520,
            ).pack(anchor="w", padx=16, pady=(0, 14))

        # Metadata footer
        meta_row = ctk.CTkFrame(scroll, fg_color="transparent")
        meta_row.pack(fill="x", pady=(4, 0))

        ctk.CTkLabel(
            meta_row,
            text=f"Создано: {format_timestamp(entry.created_at)}   •   Обновлено: {format_timestamp(entry.updated_at)}",
            font=(FONT_UI, 11.5),
            text_color=COLORS["text_muted"],
        ).pack(side="left")

        if entry.password_history:
            ctk.CTkButton(
                meta_row,
                text=f"🕒 История паролей ({len(entry.password_history)})",
                height=30,
                corner_radius=8,
                fg_color=COLORS["bg_card"],
                hover_color=COLORS["bg_card_hover"],
                border_width=1,
                border_color=COLORS["border"],
                text_color=COLORS["text_secondary"],
                font=(FONT_UI, 12),
                command=lambda e=entry: PasswordHistoryDialog(
                    self.parent_app,
                    e,
                    on_copy=lambda p: self._on_copy_secret(p, f"{e.site} (из истории)"),
                ),
            ).pack(side="right")

    def _build_detail_row(
        self,
        parent: ctk.CTkFrame,
        *,
        label: str,
        value: str,
        mono: bool,
        buttons: list[tuple[str, object, object, Callable[[], None]]],
    ) -> None:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=14)

        left = ctk.CTkFrame(row, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            left,
            text=label,
            font=(FONT_UI, 12, "bold"),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            left,
            text=value,
            font=(FONT_MONO if mono else FONT_UI, 14),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(anchor="w", pady=(3, 0))

        btn_box = ctk.CTkFrame(row, fg_color="transparent")
        btn_box.pack(side="right")

        for text, bg, fg, cmd in buttons:
            ctk.CTkButton(
                btn_box,
                text=text,
                width=40 if len(text) <= 2 else 108,
                height=34,
                corner_radius=9,
                fg_color=bg,
                hover_color=COLORS["bg_card_hover"],
                border_width=1,
                border_color=COLORS["border"],
                text_color=fg,
                font=(FONT_UI, 12),
                command=cmd,
            ).pack(side="left", padx=(6, 0))

    def _toggle_detail_password(self) -> None:
        self.detail_pwd_revealed = not self.detail_pwd_revealed
        self.refresh_detail()

    def _copy_login(self, login: str) -> None:
        if not login:
            return
        self._on_copy_plain(login, "Логин скопирован в буфер обмена.")

    def _open_url(self, raw_url: str) -> None:
        url = raw_url.strip()
        if not url:
            return
        if "://" not in url:
            url = "https://" + url
        lower = url.lower()
        if not (lower.startswith("https://") or lower.startswith("http://")):
            messagebox.showwarning("Небезопасная ссылка", "Разрешено открывать только http:// и https:// ссылки.")
            return
        webbrowser.open(url)

    # ------------------------------------------------------------------
    # Create / Edit Form
    # ------------------------------------------------------------------

    def _build_editor_pane(self, entry: VaultEntry | None) -> None:
        scroll = ctk.CTkScrollableFrame(self.detail_col, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=24, pady=18)

        heading = "Новая запись" if entry is None else f"Редактирование: {entry.site}"
        ctk.CTkLabel(
            scroll,
            text=heading,
            font=(FONT_UI, 20, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 14))

        form = ctk.CTkFrame(
            scroll,
            fg_color=COLORS["bg_card"],
            border_width=1,
            border_color=COLORS["border"],
            corner_radius=14,
        )
        form.pack(fill="x")

        inner = ctk.CTkFrame(form, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=18, pady=16)

        # Site
        ctk.CTkLabel(inner, text="Сайт / Сервис *", font=(FONT_UI, 12, "bold"), text_color=COLORS["text_secondary"]).pack(anchor="w")
        self.ed_site = ctk.CTkEntry(inner, height=38, corner_radius=9, fg_color=COLORS["bg_input"], border_color=COLORS["border"], placeholder_text="Например: Google, GitHub, Госуслуги")
        self.ed_site.pack(fill="x", pady=(4, 12))

        # Category + Favorite row
        row_meta = ctk.CTkFrame(inner, fg_color="transparent")
        row_meta.pack(fill="x", pady=(0, 12))

        cat_col = ctk.CTkFrame(row_meta, fg_color="transparent")
        cat_col.pack(side="left", fill="x", expand=True, padx=(0, 12))
        ctk.CTkLabel(cat_col, text="Категория", font=(FONT_UI, 12, "bold"), text_color=COLORS["text_secondary"]).pack(anchor="w")
        default_cat = entry.category if entry else (self.active_filter if self.active_filter in CATEGORIES else "Общие")
        self.ed_category = ctk.StringVar(value=default_cat)
        ctk.CTkOptionMenu(
            cat_col,
            values=list(CATEGORIES),
            variable=self.ed_category,
            height=38,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["accent"],
            text_color=COLORS["text_primary"],
        ).pack(fill="x", pady=(4, 0))

        self.ed_fav = ctk.BooleanVar(value=entry.favorite if entry else False)
        ctk.CTkSwitch(
            row_meta,
            text="★ Избранное",
            variable=self.ed_fav,
            font=(FONT_UI, 13),
            text_color=COLORS["text_primary"],
            progress_color=COLORS["star_active"],
        ).pack(side="right", pady=(20, 0))

        # URL
        ctk.CTkLabel(inner, text="Веб-сайт / URL (необязательно)", font=(FONT_UI, 12, "bold"), text_color=COLORS["text_secondary"]).pack(anchor="w")
        self.ed_url = ctk.CTkEntry(inner, height=38, corner_radius=9, fg_color=COLORS["bg_input"], border_color=COLORS["border"], placeholder_text="https://example.com")
        self.ed_url.pack(fill="x", pady=(4, 12))

        # Login
        ctk.CTkLabel(inner, text="Логин / Email *", font=(FONT_UI, 12, "bold"), text_color=COLORS["text_secondary"]).pack(anchor="w")
        self.ed_login = ctk.CTkEntry(inner, height=38, corner_radius=9, fg_color=COLORS["bg_input"], border_color=COLORS["border"], placeholder_text="name@example.invalid")
        self.ed_login.pack(fill="x", pady=(4, 12))

        # Password + quick generate + dialog
        ctk.CTkLabel(inner, text="Пароль *", font=(FONT_UI, 12, "bold"), text_color=COLORS["text_secondary"]).pack(anchor="w")
        pwd_row = ctk.CTkFrame(inner, fg_color="transparent")
        pwd_row.pack(fill="x", pady=(4, 4))

        self._ed_show_pwd = False
        self.ed_password = ctk.CTkEntry(
            pwd_row,
            height=38,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            font=(FONT_MONO, 13),
            show="•",
            placeholder_text="Введите или сгенерируйте пароль...",
        )
        self.ed_password.pack(side="left", fill="x", expand=True)
        self.ed_password.bind("<KeyRelease>", self._update_editor_strength)

        ctk.CTkButton(
            pwd_row,
            text="👁",
            width=38,
            height=38,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            command=self._toggle_editor_pwd,
        ).pack(side="left", padx=(6, 0))

        ctk.CTkButton(
            pwd_row,
            text="⚡ Случайный",
            width=110,
            height=38,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 12, "bold"),
            command=self._quick_generate_into_editor,
        ).pack(side="left", padx=(6, 0))

        ctk.CTkButton(
            pwd_row,
            text="⚙",
            width=38,
            height=38,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            command=self._open_generator_for_editor,
        ).pack(side="left", padx=(6, 0))

        st_row = ctk.CTkFrame(inner, fg_color="transparent")
        st_row.pack(fill="x", pady=(4, 12))
        self.ed_strength_bar = ctk.CTkProgressBar(st_row, height=6, corner_radius=3)
        self.ed_strength_bar.set(0)
        self.ed_strength_bar.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.ed_strength_lbl = ctk.CTkLabel(st_row, text="", font=(FONT_UI, 11.5, "bold"))
        self.ed_strength_lbl.pack(side="right")

        # Notes
        ctk.CTkLabel(inner, text="Заметки (резервные коды, подсказки и т.д.)", font=(FONT_UI, 12, "bold"), text_color=COLORS["text_secondary"]).pack(anchor="w")
        self.ed_notes = ctk.CTkTextbox(
            inner,
            height=90,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            border_width=1,
            border_color=COLORS["border"],
            font=(FONT_UI, 13),
        )
        self.ed_notes.pack(fill="x", pady=(4, 4))

        # Populate existing fields if editing
        if entry is not None:
            self.ed_site.insert(0, entry.site)
            self.ed_url.insert(0, entry.url)
            self.ed_login.insert(0, entry.login)
            self.ed_password.insert(0, entry.password)
            if entry.notes:
                self.ed_notes.insert("1.0", entry.notes)
            self._update_editor_strength()

        # Bottom Save / Cancel bar
        btns = ctk.CTkFrame(scroll, fg_color="transparent")
        btns.pack(fill="x", pady=(14, 0))

        ctk.CTkButton(
            btns,
            text="Отмена",
            width=110,
            height=40,
            corner_radius=10,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=(FONT_UI, 13),
            command=self.cancel_edit,
        ).pack(side="left")

        ctk.CTkButton(
            btns,
            text="💾 Сохранить запись",
            width=185,
            height=40,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=(FONT_UI, 14, "bold"),
            command=lambda existing=entry: self._save_editor_form(existing),
        ).pack(side="right")

        self.after(60, self._safe_focus_editor)

    def _safe_focus_editor(self) -> None:
        try:
            if self.winfo_exists() and hasattr(self, "ed_site") and self.ed_site.winfo_exists():
                self.ed_site.focus_set()
        except Exception:
            pass

    def _toggle_editor_pwd(self) -> None:
        self._ed_show_pwd = not self._ed_show_pwd
        self.ed_password.configure(show="" if self._ed_show_pwd else "•")

    def _update_editor_strength(self, _event: object = None) -> None:
        pwd = self.ed_password.get()
        if not pwd:
            self.ed_strength_bar.set(0)
            self.ed_strength_lbl.configure(text="")
            return
        st = evaluate_password_strength(pwd)
        self.ed_strength_bar.set(st.score / 100.0)
        self.ed_strength_bar.configure(progress_color=st.color)
        self.ed_strength_lbl.configure(text=f"{st.label} ({int(st.entropy_bits)} бит)", text_color=st.color)

    def _quick_generate_into_editor(self) -> None:
        pwd = generate_password(20)
        self.ed_password.delete(0, "end")
        self.ed_password.insert(0, pwd)
        self._ed_show_pwd = True
        self.ed_password.configure(show="")
        self._update_editor_strength()
        self.set_status("Сгенерирован новый 20-символьный пароль.")

    def _open_generator_for_editor(self) -> None:
        def _apply(pwd: str) -> None:
            self.ed_password.delete(0, "end")
            self.ed_password.insert(0, pwd)
            self._ed_show_pwd = True
            self.ed_password.configure(show="")
            self._update_editor_strength()

        PasswordGeneratorDialog(
            self.parent_app,
            on_copy=lambda p: self._on_copy_secret(p, "Сгенерированный пароль"),
            on_use=_apply,
        )

    def _save_editor_form(self, existing: VaultEntry | None) -> None:
        site = self.ed_site.get().strip()
        login = self.ed_login.get().strip()
        password = self.ed_password.get()
        url = self.ed_url.get().strip()
        category = self.ed_category.get()
        favorite = self.ed_fav.get()
        notes = self.ed_notes.get("1.0", "end").strip()

        if not site or not login or not password:
            messagebox.showwarning(
                "Заполните обязательные поля",
                "Поля «Сайт / Сервис», «Логин» и «Пароль» не могут быть пустыми.",
            )
            return

        try:
            if existing is None:
                created = self.store.add_entry(
                    site=site,
                    login=login,
                    password=password,
                    url=url,
                    category=category,
                    notes=notes,
                    favorite=favorite,
                )
                self.selected_entry_id = created.id
                status_msg = f"Запись «{site}» сохранена и зашифрована."
            else:
                self.store.update_entry(
                    existing.id,
                    site=site,
                    login=login,
                    password=password,
                    url=url,
                    category=category,
                    notes=notes,
                    favorite=favorite,
                )
                self.selected_entry_id = existing.id
                status_msg = f"Запись «{site}» обновлена (бэкап создан)."
        except Exception as exc:
            messagebox.showerror("Ошибка сохранения", f"Не удалось сохранить хранилище:\n{exc}")
            return

        self.editing_mode = False
        self.creating_new = False
        self.detail_pwd_revealed = False
        self.refresh_all()
        self.set_status(status_msg)

    # ------------------------------------------------------------------
    # Actions & Dialogs
    # ------------------------------------------------------------------

    def _toggle_favorite(self, entry_id: str) -> None:
        try:
            fav = self.store.toggle_favorite(entry_id)
            self.refresh_all()
            self.set_status("Добавлено в избранное." if fav else "Убрано из избранного.")
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))

    def _delete_entry(self, entry_id: str) -> None:
        entry = self.store.get_entry(entry_id)
        if entry is None:
            return
        if not messagebox.askyesno(
            "Удалить запись?",
            f"Удалить запись «{entry.site}» ({entry.login})?\n\n"
            "Перед удалением автоматически создастся зашифрованная резервная копия.",
        ):
            return
        try:
            self.store.delete_entry(entry_id)
        except Exception as exc:
            messagebox.showerror("Ошибка", f"Не удалось удалить запись:\n{exc}")
            return
        self.selected_entry_id = None
        self.editing_mode = False
        self.refresh_all()
        self.set_status(f"Запись «{entry.site}» удалена.")

    def open_generator_dialog(self) -> None:
        PasswordGeneratorDialog(
            self.parent_app,
            on_copy=lambda p: self._on_copy_secret(p, "Сгенерированный пароль"),
        )

    def open_settings_dialog(self, initial_tab: str | None = None) -> None:
        dlg = SettingsDialog(
            self.parent_app,
            self.store,
            on_vault_changed=self._handle_vault_changed_from_settings,
            on_settings_saved=self._handle_settings_saved,
        )
        if initial_tab:
            try:
                dlg.tabs.set(initial_tab)
            except Exception:
                pass

    def _handle_vault_changed_from_settings(self, message: str) -> None:
        if self.selected_entry_id and self.store.get_entry(self.selected_entry_id) is None:
            self.selected_entry_id = None
        self.refresh_all()
        self.set_status(message)

    def _handle_settings_saved(self) -> None:
        self._on_settings_saved()
        self.update_meta_status()
        self.set_status("Параметры безопасности сохранены.")

    def focus_search(self) -> None:
        self.search_entry.focus_set()
        self.search_entry.select_range(0, "end")
