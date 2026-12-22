"""Main CustomTkinter application window with auto-lock, clipboard guard, and RU/EN hotkeys."""

from __future__ import annotations

import sys
import time
import tkinter as tk
from pathlib import Path

import customtkinter as ctk

from vaultguard import __app_name__
from vaultguard.security import clear_clipboard_if_matches, copy_secret_to_clipboard
from vaultguard.storage import VaultStore
from vaultguard.ui.auth_view import AuthView
from vaultguard.ui.main_view import MainView
from vaultguard.ui.theme import COLORS


def _find_icon_path() -> Path | None:
    candidates: list[Path] = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "assets" / "vaultguard.ico")  # type: ignore[attr-defined]
    candidates.append(Path(__file__).resolve().parents[2] / "assets" / "vaultguard.ico")
    for p in candidates:
        if p.is_file():
            return p
    return None


class VaultGuardApp(ctk.CTk):
    """Top-level portable password manager window."""

    def __init__(self, data_dir: Path) -> None:
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__()

        self.store = VaultStore(data_dir)

        self.title(f"{__app_name__} — Защищённый менеджер паролей")
        self.geometry("1120x700")
        self.minsize(920, 580)
        self.configure(fg_color=COLORS["bg_main"])

        icon_path = _find_icon_path()
        if icon_path is not None:
            try:
                self.iconbitmap(str(icon_path))
            except Exception:
                pass

        self._active_view: ctk.CTkFrame | None = None
        self._main_view: MainView | None = None

        # Inactivity & clipboard state
        self._last_activity = time.monotonic()
        self._clipboard_secret: str | None = None
        self._clipboard_deadline: float | None = None
        self._timer_id: str | None = None

        self._bind_global_events()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self.show_auth_view()
        self._tick_timers()

    # ------------------------------------------------------------------
    # View Switching
    # ------------------------------------------------------------------

    def _swap_view(self, widget: ctk.CTkFrame) -> None:
        if self._active_view is not None:
            self._active_view.destroy()
        self._active_view = widget
        widget.pack(fill="both", expand=True)

    def show_auth_view(self) -> None:
        self._main_view = None
        view = AuthView(self, self.store, on_unlocked=self._on_unlocked)
        self._swap_view(view)

    def _on_unlocked(self, status_message: str | None) -> None:
        ctk.set_appearance_mode(self.store.settings.theme)
        self._last_activity = time.monotonic()
        mv = MainView(
            self,
            self.store,
            on_lock=self.lock_vault,
            on_copy_secret=self.copy_secret,
            on_copy_plain=self.copy_plain,
            on_toggle_theme=self.toggle_theme,
            on_settings_saved=self._touch_activity,
            on_clear_clipboard_now=self.clear_secret_clipboard_now,
        )
        self._main_view = mv
        self._swap_view(mv)
        if status_message:
            mv.set_status(status_message)

    def lock_vault(self, reason: str | None = None) -> None:
        self.clear_secret_clipboard_now()
        self.store.lock()
        self.show_auth_view()
        if reason and isinstance(self._active_view, AuthView):
            self._active_view.error_lbl.configure(text=reason, text_color=COLORS["warning"])

    def toggle_theme(self) -> None:
        new_theme = "light" if self.store.settings.theme == "dark" else "dark"
        self.store.settings.theme = new_theme
        ctk.set_appearance_mode(new_theme)
        if self.store.is_unlocked:
            try:
                self.store.save(create_backup=False)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Hardened Clipboard Management
    # ------------------------------------------------------------------

    def copy_secret(self, secret: str, label: str = "Пароль") -> None:
        if not secret:
            return
        ok = copy_secret_to_clipboard(secret, tk_root=self)
        if not ok:
            return
        timeout = max(5, self.store.settings.clipboard_clear_seconds)
        self._clipboard_secret = secret
        self._clipboard_deadline = time.monotonic() + timeout
        if self._main_view is not None:
            self._main_view.set_status(
                f"📋 {label}: скопирован (скрыт из истории Win+V, очистка через {timeout} с)."
            )
            self._main_view.set_clipboard_countdown(timeout)

    def copy_plain(self, text: str, status_message: str) -> None:
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        # User replaced clipboard with non-secret; stop secret countdown
        self._clipboard_secret = None
        self._clipboard_deadline = None
        if self._main_view is not None:
            self._main_view.set_clipboard_countdown(None)
            self._main_view.set_status(status_message)

    def clear_secret_clipboard_now(self) -> None:
        if self._clipboard_secret is not None:
            clear_clipboard_if_matches(self._clipboard_secret, tk_root=self)
            self._clipboard_secret = None
            self._clipboard_deadline = None
            if self._main_view is not None:
                self._main_view.set_clipboard_countdown(None)
                self._main_view.set_status("🔒 Буфер обмена очищен.")

    # ------------------------------------------------------------------
    # Timers & Global Event Bindings (incl. RU/EN Ctrl+C/V/X/A)
    # ------------------------------------------------------------------

    def _bind_global_events(self) -> None:
        self.bind_all("<KeyPress>", self._on_global_keypress, add="+")
        self.bind_all("<ButtonPress>", lambda _e: self._touch_activity(), add="+")
        self.bind("<Unmap>", self._on_window_unmap)

    def _touch_activity(self) -> None:
        self._last_activity = time.monotonic()

    def _on_window_unmap(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        if event.widget is not self:
            return
        if self.store.is_unlocked and self.store.settings.lock_on_minimize:
            try:
                if self.state() == "iconic":
                    self.lock_vault("Хранилище заблокировано при сворачивании окна.")
            except Exception:
                pass

    def _on_global_keypress(self, event: tk.Event) -> str | None:  # type: ignore[type-arg]
        self._touch_activity()
        ctrl = bool(event.state & 0x4)
        if not ctrl:
            if event.keysym == "Escape" and self._main_view and self._main_view.editing_mode:
                self._main_view.cancel_edit()
                return "break"
            return None

        # Layout-independent Windows virtual keycodes: A=65, C=67, F=70, L=76, N=78, V=86, X=88
        kc = event.keycode
        widget = event.widget

        if kc in (65, 67, 86, 88) and isinstance(widget, (tk.Entry, tk.Text)):
            if kc == 65:  # Ctrl+A
                if isinstance(widget, tk.Entry):
                    widget.select_range(0, "end")
                    widget.icursor("end")
                else:
                    widget.tag_add("sel", "1.0", "end-1c")
                return "break"
            if kc == 67:  # Ctrl+C
                widget.event_generate("<<Copy>>")
                return "break"
            if kc == 88:  # Ctrl+X
                widget.event_generate("<<Cut>>")
                return "break"
            if kc == 86:  # Ctrl+V
                widget.event_generate("<<Paste>>")
                return "break"

        if self._main_view is not None:
            if kc == 70:  # Ctrl+F
                self._main_view.focus_search()
                return "break"
            if kc == 78:  # Ctrl+N
                self._main_view.start_create_entry()
                return "break"
            if kc == 76:  # Ctrl+L
                self.lock_vault("Хранилище заблокировано вручную.")
                return "break"
        return None

    def _tick_timers(self) -> None:
        now = time.monotonic()

        # Clipboard countdown
        if self._clipboard_deadline is not None:
            remaining = int(round(self._clipboard_deadline - now))
            if remaining <= 0:
                self.clear_secret_clipboard_now()
            elif self._main_view is not None:
                self._main_view.set_clipboard_countdown(remaining)

        # Inactivity auto-lock
        if self.store.is_unlocked and self.store.settings.auto_lock_minutes > 0:
            idle_sec = now - self._last_activity
            if idle_sec >= self.store.settings.auto_lock_minutes * 60:
                self.lock_vault("Хранилище автоматически заблокировано из-за бездействия.")

        self._timer_id = self.after(1000, self._tick_timers)

    def _on_close(self) -> None:
        if self._timer_id is not None:
            try:
                self.after_cancel(self._timer_id)
            except Exception:
                pass
            self._timer_id = None
        self.clear_secret_clipboard_now()
        self.store.lock()
        self.destroy()
