"""Password generation, strength analysis, and Windows-hardened clipboard."""

from __future__ import annotations

import ctypes
import math
import re
import secrets
import string
from dataclasses import dataclass

AMBIGUOUS_CHARS = set("O0oIl1|")
DEFAULT_SYMBOLS = "!@#$%^&*()-_=+[]{}?"

COMMON_PATTERNS = (
    "1234",
    "12345",
    "123456",
    "qwerty",
    "password",
    "admin",
    "parol",
    "пароль",
    "1111",
    "0000",
    "abcd",
    "zxcv",
)


@dataclass(frozen=True)
class PasswordStrength:
    score: int  # 0..100
    entropy_bits: float
    label: str
    color: str


def generate_password(
    length: int = 20,
    *,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure password guaranteeing every enabled class."""
    length = max(6, min(128, int(length)))

    pools: list[str] = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(DEFAULT_SYMBOLS)

    if not pools:
        pools = [string.ascii_letters, string.digits]

    if exclude_ambiguous:
        filtered = ["".join(ch for ch in pool if ch not in AMBIGUOUS_CHARS) for pool in pools]
        pools = [p for p in filtered if p]

    all_chars = "".join(pools)
    chars: list[str] = []

    # Guarantee at least one character from each active pool if length allows
    for pool in pools[:length]:
        chars.append(secrets.choice(pool))

    while len(chars) < length:
        chars.append(secrets.choice(all_chars))

    # Cryptographic Fisher-Yates shuffle
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def evaluate_password_strength(password: str) -> PasswordStrength:
    """Estimate password strength in bits and 0..100 score."""
    if not password:
        return PasswordStrength(0, 0.0, "Пустой", "#64748B")

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    charset = 0
    if has_lower:
        charset += 26
    if has_upper:
        charset += 26
    if has_digit:
        charset += 10
    if has_symbol:
        charset += 32
    if any(ord(c) > 127 for c in password):
        charset += 33

    charset = max(charset, 1)
    entropy = len(password) * math.log2(charset)

    # Penalize low character diversity and common patterns
    unique_ratio = len(set(password)) / len(password)
    if unique_ratio < 0.5:
        entropy *= 0.65

    lowered = password.lower()
    if any(pat in lowered for pat in COMMON_PATTERNS):
        entropy *= 0.6

    if re.search(r"(.)\1{2,}", password):
        entropy *= 0.8

    score = int(max(5, min(100, (entropy / 85.0) * 100)))

    if score < 30 or len(password) < 8:
        return PasswordStrength(min(score, 29), entropy, "Очень слабый", "#EF4444")
    if score < 50:
        return PasswordStrength(score, entropy, "Слабый", "#F97316")
    if score < 70:
        return PasswordStrength(score, entropy, "Средний", "#EAB308")
    if score < 88:
        return PasswordStrength(score, entropy, "Надёжный", "#22C55E")
    return PasswordStrength(score, entropy, "Отличный", "#10B981")


# ---------------------------------------------------------------------------
# Windows-hardened clipboard helpers (excludes passwords from Win+V history)
# ---------------------------------------------------------------------------

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def _win32_set_clipboard_secret(text: str) -> bool:
    """Put UTF-16 text on Windows clipboard with Win+V / Cloud History exclusion flags."""
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
    except AttributeError:
        return False

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_bool
    user32.EmptyClipboard.restype = ctypes.c_bool
    user32.CloseClipboard.restype = ctypes.c_bool
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.RegisterClipboardFormatW.argtypes = [ctypes.c_wchar_p]
    user32.RegisterClipboardFormatW.restype = ctypes.c_uint

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_bool

    def _alloc_bytes(data: bytes) -> ctypes.c_void_p | None:
        hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not hmem:
            return None
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            return None
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            kernel32.GlobalUnlock(hmem)
        return hmem

    if not user32.OpenClipboard(None):
        return False

    try:
        user32.EmptyClipboard()

        encoded = (text + "\x00").encode("utf-16-le")
        h_text = _alloc_bytes(encoded)
        if not h_text:
            return False
        user32.SetClipboardData(CF_UNICODETEXT, h_text)

        # Prevent Windows 10/11 Clipboard History (Win+V) and Cloud Sync from capturing secrets
        for fmt_name in (
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanIncludeInClipboardHistory",
            "CanUploadToCloudClipboard",
        ):
            fmt_id = user32.RegisterClipboardFormatW(fmt_name)
            if fmt_id:
                h_flag = _alloc_bytes(b"\x00\x00\x00\x00")
                if h_flag:
                    user32.SetClipboardData(fmt_id, h_flag)
        return True
    finally:
        user32.CloseClipboard()


def _win32_get_clipboard_text() -> str | None:
    """Read UTF-16 text from Windows clipboard safely."""
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
    except AttributeError:
        return None

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_bool
    user32.IsClipboardFormatAvailable.argtypes = [ctypes.c_uint]
    user32.IsClipboardFormatAvailable.restype = ctypes.c_bool
    user32.GetClipboardData.argtypes = [ctypes.c_uint]
    user32.GetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.restype = ctypes.c_bool
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_bool

    if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return None
    if not user32.OpenClipboard(None):
        return None
    try:
        h_data = user32.GetClipboardData(CF_UNICODETEXT)
        if not h_data:
            return None
        ptr = kernel32.GlobalLock(h_data)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(h_data)
    finally:
        user32.CloseClipboard()


def _win32_clear_clipboard() -> bool:
    try:
        user32 = ctypes.windll.user32
    except AttributeError:
        return False
    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_bool
    user32.EmptyClipboard.restype = ctypes.c_bool
    user32.CloseClipboard.restype = ctypes.c_bool
    if not user32.OpenClipboard(None):
        return False
    try:
        return bool(user32.EmptyClipboard())
    finally:
        user32.CloseClipboard()


def copy_secret_to_clipboard(text: str, tk_root: object | None = None) -> bool:
    """Copy a secret to clipboard while hiding it from Windows Clipboard History."""
    if _win32_set_clipboard_secret(text):
        return True
    if tk_root is not None:
        try:
            tk_root.clipboard_clear()  # type: ignore[attr-defined]
            tk_root.clipboard_append(text)  # type: ignore[attr-defined]
            return True
        except Exception:
            return False
    return False


def clear_clipboard_if_matches(expected_secret: str | None, tk_root: object | None = None) -> bool:
    """Clear clipboard only if it still contains expected_secret (or always if None)."""
    current = _win32_get_clipboard_text()
    if current is None and tk_root is not None:
        try:
            current = tk_root.clipboard_get()  # type: ignore[attr-defined]
        except Exception:
            current = None

    if expected_secret is not None and current != expected_secret:
        return False

    if _win32_clear_clipboard():
        return True
    if tk_root is not None:
        try:
            tk_root.clipboard_clear()  # type: ignore[attr-defined]
            return True
        except Exception:
            return False
    return False
