"""Rasterize JetBrains Mono into a Rust source file with 8-bit alpha bitmaps."""
import sys
from PIL import Image, ImageDraw, ImageFont

FONT_PATH = r"C:\Users\ASUS\jbmono.ttf"
OUT_PATH = r"E:\mophere\mophere-l1\src\font_data.rs"
FONT_SIZE = 20  # pixels tall (renders ~10x20 cell)
FIRST_CHAR = 32
LAST_CHAR = 126

def main():
    font = ImageFont.truetype(FONT_PATH, FONT_SIZE)

    # Monospace: use advance width (same for all chars)
    import math
    cell_w = math.ceil(font.getlength("M"))
    # Use ascent + descent for full vertical extent
    ascent, descent = font.getmetrics()
    cell_h = ascent + descent

    # Render each glyph at (0, 0) — Pillow positions relative to text origin
    glyphs = []
    for code in range(FIRST_CHAR, LAST_CHAR + 1):
        img = Image.new("L", (cell_w, cell_h), 0)
        draw = ImageDraw.Draw(img)
        draw.text((0, 0), chr(code), fill=255, font=font)
        glyphs.append(list(img.getdata()))

    # Write Rust source
    with open(OUT_PATH, "w") as f:
        f.write(f"//! Auto-generated JetBrains Mono font data ({FONT_SIZE}px)\n")
        f.write(f"//! {LAST_CHAR - FIRST_CHAR + 1} glyphs, {cell_w}x{cell_h} cells, 8-bit alpha\n\n")
        f.write(f"pub const CHAR_WIDTH: usize = {cell_w};\n")
        f.write(f"pub const CHAR_HEIGHT: usize = {cell_h};\n")
        f.write(f"pub const FIRST_CHAR: u8 = {FIRST_CHAR};\n")
        f.write(f"pub const LAST_CHAR: u8 = {LAST_CHAR};\n\n")

        total = len(glyphs) * cell_w * cell_h
        f.write(f"/// {total} bytes: {len(glyphs)} glyphs x {cell_w} x {cell_h}\n")
        f.write(f"pub static FONT_ATLAS: [u8; {total}] = [\n")

        for i, glyph in enumerate(glyphs):
            ch = chr(FIRST_CHAR + i)
            if ch == '\\':
                ch = '\\\\'
            elif ch == "'":
                ch = "\\'"
            f.write(f"    // '{ch}' (0x{FIRST_CHAR+i:02x})\n")
            for row in range(cell_h):
                row_data = glyph[row * cell_w:(row + 1) * cell_w]
                f.write("    " + ",".join(f"{b:3}" for b in row_data) + ",\n")

        f.write("];\n")

    print(f"Generated {OUT_PATH}: {cell_w}x{cell_h} cells, {len(glyphs)} glyphs, {total} bytes")

if __name__ == "__main__":
    main()
