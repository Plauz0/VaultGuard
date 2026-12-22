"""Design tokens, dual-mode color palette, and font helpers for VaultGuard."""

from __future__ import annotations

import hashlib

# Dual-mode (light, dark) color tuples for CustomTkinter widgets
COLORS = {
    "bg_sidebar": ("#EFF3F8", "#0F1420"),
    "bg_main": ("#F8FAFC", "#151B2B"),
    "bg_list": ("#F1F5F9", "#121826"),
    "bg_card": ("#FFFFFF", "#1C2438"),
    "bg_card_hover": ("#E8F0FE", "#232D46"),
    "bg_card_selected": ("#DBEAFE", "#263659"),
    "bg_input": ("#F8FAFC", "#121826"),
    "border": ("#CBD5E1", "#2A354F"),
    "border_strong": ("#94A3B8", "#3B4B70"),
    "text_primary": ("#0F172A", "#F1F5F9"),
    "text_secondary": ("#475569", "#94A3B8"),
    "text_muted": ("#64748B", "#64748B"),
    "accent": ("#2563EB", "#4F8BFF"),
    "accent_hover": ("#1D4ED8", "#3B76E8"),
    "accent_soft": ("#DBEAFE", "#1D2F52"),
    "success": ("#16A34A", "#22C55E"),
    "success_soft": ("#DCFCE7", "#143527"),
    "warning": ("#D97706", "#F59E0B"),
    "warning_soft": ("#FEF3C7", "#3A2C14"),
    "danger": ("#DC2626", "#EF4444"),
    "danger_hover": ("#B91C1C", "#DC2626"),
    "danger_soft": ("#FEE2E2", "#3B1A22"),
    "star_active": ("#EAB308", "#FACC15"),
    "star_inactive": ("#94A3B8", "#475569"),
}

AVATAR_PALETTE = (
    "#3B82F6",
    "#8B5CF6",
    "#EC4899",
    "#10B981",
    "#F59E0B",
    "#06B6D4",
    "#6366F1",
    "#14B8A6",
    "#F97316",
    "#0EA5E9",
)

CATEGORY_ICONS: dict[str, str] = {
    "Общие": "📁",
    "Почта": "✉",
    "Финансы": "💳",
    "Соцсети": "💬",
    "Работа": "💼",
    "Игры": "🎮",
    "Другое": "🏷",
}

FONT_UI = "Segoe UI"
FONT_MONO = "Consolas"


def avatar_color_for(name: str) -> str:
    """Return a consistent vibrant badge color for an entry site name."""
    digest = hashlib.sha256((name or "?").strip().lower().encode("utf-8")).digest()
    return AVATAR_PALETTE[digest[0] % len(AVATAR_PALETTE)]


def avatar_initial(name: str) -> str:
    cleaned = (name or "?").strip()
    return cleaned[0].upper() if cleaned else "?"
