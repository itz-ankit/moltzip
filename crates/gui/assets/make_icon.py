"""Draws the MoltZip icon: an archive box shedding its corner as small
squares, on a teal-to-blue tile. Writes moltzip.ico, icon.png and the
64x64 RGBA window icon. Run: python make_icon.py (needs Pillow)."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageChops

HERE = Path(__file__).parent
S = 1024  # drawn at 4x, scaled down per size


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def draw():
    # Tile: diagonal gradient, rounded corners.
    top, bottom = (22, 190, 170), (37, 78, 214)
    grad = Image.new("RGB", (S, S))
    px = grad.load()
    for y in range(S):
        for x in range(S):
            px[x, y] = lerp(top, bottom, (x + y) / (2 * S))
    tile_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(tile_mask).rounded_rectangle((24, 24, S - 24, S - 24), radius=210, fill=255)
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    img.paste(grad, (0, 0), tile_mask)

    # The archive box, its top-right corner cut away (the shed part).
    box = Image.new("L", (S, S), 0)
    d = ImageDraw.Draw(box)
    x0, y0, x1, y1 = 232, 352, 752, 872
    d.rounded_rectangle((x0, y0, x1, y1), radius=70, fill=255)
    cut = Image.new("L", (S, S), 0)
    ImageDraw.Draw(cut).polygon([(x1 - 230, y0 - 10), (x1 + 10, y0 - 10), (x1 + 10, y0 + 230)], fill=255)
    box = ImageChops.subtract(box, cut)
    img.paste((255, 255, 255, 255), (0, 0), box)

    # Zipper down the middle, then its pull tab.
    d = ImageDraw.Draw(img)
    cx, tooth, gap = (x0 + x1) // 2 - 40, 44, 22
    y = y0 + 30
    i = 0
    while y + tooth < y0 + 300:
        left = cx - tooth if i % 2 == 0 else cx
        d.rectangle((left, y, left + tooth, y + tooth - gap // 2), fill=(32, 120, 200, 255))
        y += tooth
        i += 1
    d.rounded_rectangle((cx - 46, y + 10, cx + 46, y + 150), radius=30, fill=(32, 120, 200, 255))
    d.rounded_rectangle((cx - 18, y + 70, cx + 18, y + 120), radius=12, fill=(255, 255, 255, 255))

    # Shed pieces drifting off the cut corner.
    for (x, y, s, a) in [(628, 236, 112, 255), (770, 148, 80, 215), (866, 96, 52, 160)]:
        piece = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        ImageDraw.Draw(piece).rounded_rectangle((x, y, x + s, y + s), radius=s // 5, fill=(255, 255, 255, a))
        img = Image.alpha_composite(img, piece)
    return img


def main():
    big = draw()
    sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
    imgs = [big.resize((n, n), Image.LANCZOS) for n in sizes]
    imgs[-1].save(HERE / "moltzip.ico", sizes=[(n, n) for n in sizes], append_images=imgs[:-1])
    big.resize((256, 256), Image.LANCZOS).save(HERE / "icon.png")
    (HERE / "icon64.rgba").write_bytes(big.resize((64, 64), Image.LANCZOS).tobytes())


if __name__ == "__main__":
    main()
