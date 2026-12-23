"""Draws every image of StrongWall from the SVG files in this folder.

    python3 render.py

Needs Pillow and Chromium (its path in CHROME, or found by Playwright's usual folder). Writes to the folder above, MsiSetup and Docs.
"""
import base64, glob, io, os, struct, subprocess, sys, tempfile
from pathlib import Path
from PIL import Image

HERE = Path(__file__).resolve().parent
IMG = HERE.parent
ROOT = HERE.parents[3]
CHROME = os.environ.get("CHROME") or next(iter(glob.glob("/opt/pw-browsers/chromium-*/chrome-linux*/chrome")), "chromium")

GLYPH = 64      # masters of the 16 x 16 icons; the program scales them down to the screen's resolution
SMALL = (16, 20, 24, 32)        # drawn without details
LARGE = (40, 48, 64, 128, 256)


def draw(jobs):
    """[(svg name or HTML, width, height)] -> transparent images, all drawn in one page."""
    html, places, y, width = [], [], 0, max(w for _, w, _ in jobs)
    for source, w, h in jobs:
        if not source.startswith("<"):
            data = base64.b64encode((HERE / f"{source}.svg").read_bytes()).decode()
            source = f'<img src="data:image/svg+xml;base64,{data}" style="width:{w}px;height:{h}px;display:block">'
        html.append(f'<div style="position:absolute;left:0;top:{y}px;width:{w}px;height:{h}px;overflow:hidden">{source}</div>')
        places.append((0, y, w, y + h))
        y += h + 2
    with tempfile.TemporaryDirectory() as tmp:
        page, shot = Path(tmp, "page.html"), Path(tmp, "shot.png")
        page.write_text('<!DOCTYPE html><meta charset="utf-8"><body style="margin:0">' + "".join(html), encoding="utf-8")
        subprocess.run([CHROME, "--headless", "--no-sandbox", "--hide-scrollbars", "--force-device-scale-factor=1",
                        "--default-background-color=00000000", f"--window-size={max(width, 500)},{y}", f"--screenshot={shot}",
                        page.as_uri()], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sheet = Image.open(shot).convert("RGBA")
        sheet.load()
    return [sheet.crop(p) for p in places]


def write_ico(path, images):
    """Bitmaps, which every reader understands, and PNG for 256 pixels, as Windows' own icons do."""
    entries, blobs, offset = [], [], 6 + 16 * len(images)
    for im in images:
        w, h = im.size
        if w > 128:
            buffer = io.BytesIO()
            im.save(buffer, "PNG", optimize=True)
            blob = buffer.getvalue()
        else:
            mask_row = ((w + 31) // 32) * 4
            alpha = im.getchannel("A").load()
            mask = b"".join(
                bytes(sum((alpha[x + b, y] == 0) << (7 - b) for b in range(8) if x + b < w) for x in range(0, w, 8)).ljust(mask_row, b"\0")
                for y in range(h - 1, -1, -1))
            pixels = im.transpose(Image.FLIP_TOP_BOTTOM).tobytes("raw", "BGRA")
            blob = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, len(pixels) + len(mask), 0, 0, 0, 0) + pixels + mask
        entries.append(struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, 1, 32, len(blob), offset))
        blobs.append(blob)
        offset += len(blob)
    path.write_bytes(struct.pack("<HHH", 0, 1, len(images)) + b"".join(entries) + b"".join(blobs))


def main():
    special = {"StrongWall", "StrongWall-small", "lock", "donate"}
    names = sorted(p.stem for p in HERE.glob("*.svg"))
    shields = [n for n in names if n.startswith("shield_")]
    banners = [n for n in names if n.endswith("_banner")]
    glyphs = [n for n in names if n not in special and n not in shields and n not in banners]

    jobs = {IMG / f"{n}.png": (n, GLYPH, GLYPH) for n in glyphs}
    jobs |= {IMG / f"{n}.png": (n, 540 * 2, 48 * 2) for n in banners}
    jobs[IMG / "lock.png"] = ("lock", 192, 192)
    jobs[IMG / "donate.png"] = ("donate", 92 * 2, 26 * 2)
    jobs[ROOT / "Docs" / "strongwall_icon.png"] = ("StrongWall", 128, 128)
    for path, image in zip(jobs, draw(list(jobs.values()))):
        image.save(path, optimize=True)

    write_ico(IMG / "StrongWall.ico", draw([("StrongWall-small", s, s) for s in SMALL] + [("StrongWall", s, s) for s in LARGE]))
    for n in shields:
        write_ico(IMG / f"{n}.ico", draw([(n, s, s) for s in SMALL + (48,)]))

    # The installer's pictures: MSI wants them opaque and at these sizes.
    logo = base64.b64encode((HERE / "StrongWall.svg").read_bytes()).decode()
    icon = lambda x, y, s: f'<img src="data:image/svg+xml;base64,{logo}" style="position:absolute;left:{x}px;top:{y}px;width:{s}px;height:{s}px">'
    gates = "".join(f'<path d="M-40 {y}l122-118 122 118"/>' for y in range(150, 520, 44))
    side = ('<svg xmlns="http://www.w3.org/2000/svg" width="164" height="312" style="position:absolute;left:0;top:0"><defs>'
            '<linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#0b3f94"/><stop offset=".55" stop-color="#0f6cbd"/>'
            '<stop offset="1" stop-color="#19b5cf"/></linearGradient></defs><path fill="url(#g)" d="M0 0h164v312H0z"/>'
            f'<g fill="none" stroke="#fff" stroke-opacity=".09" stroke-width="13" stroke-linejoin="round">{gates}</g></svg>')
    plate = '<div style="position:absolute;left:50px;top:28px;width:64px;height:64px;border-radius:14px;background:#fff"></div>'
    banner, dialog = draw([
        (f'<div style="width:493px;height:58px;background:#fff">{icon(443, 9, 40)}</div>', 493, 58),
        (f'<div style="width:493px;height:312px;background:#fff">{side}{plate}{icon(58, 36, 48)}</div>', 493, 312)])
    banner.convert("RGB").save(ROOT / "MsiSetup" / "banner.bmp")
    dialog.convert("RGB").save(ROOT / "MsiSetup" / "background.bmp")


if __name__ == "__main__":
    sys.exit(main())
