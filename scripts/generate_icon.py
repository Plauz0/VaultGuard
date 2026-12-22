"""Generate a crisp multi-resolution shield .ico for VaultGuard using Pillow."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw


def generate_icon(output_path: Path) -> None:
    size = 512
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded dark navy squircle background
    draw.rounded_rectangle(
        (24, 24, size - 24, size - 24),
        radius=110,
        fill=(18, 28, 48, 255),
        outline=(79, 139, 255, 255),
        width=14,
    )

    # Shield outer polygon
    shield = [
        (256, 86),
        (398, 142),
        (398, 266),
        (376, 336),
        (328, 392),
        (256, 434),
        (184, 392),
        (136, 336),
        (114, 266),
        (114, 142),
    ]
    draw.polygon(shield, fill=(37, 99, 235, 255), outline=(147, 197, 253, 255))

    # Inner shield highlight
    inner_shield = [
        (256, 114),
        (372, 160),
        (372, 262),
        (354, 322),
        (314, 370),
        (256, 404),
        (198, 370),
        (158, 322),
        (140, 262),
        (140, 160),
    ]
    draw.polygon(inner_shield, fill=(59, 130, 246, 255))

    # Keyhole circle + stem
    draw.ellipse((220, 200, 292, 272), fill=(241, 245, 249, 255))
    draw.polygon(
        [(236, 252), (276, 252), (286, 342), (226, 342)],
        fill=(241, 245, 249, 255),
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(
        output_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"Generated icon: {output_path}")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    generate_icon(root / "assets" / "vaultguard.ico")
