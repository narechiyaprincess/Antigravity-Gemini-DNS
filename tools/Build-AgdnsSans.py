#!/usr/bin/env python3
"""
Reproducible builder for the AGDNS Sans typeface family.

Source: Official Google Sans variable TrueType fonts (SIL Open Font License 1.1)
from https://github.com/google/fonts/tree/main/ofl/googlesans

Generates four crisp static TrueType fonts tailored for Windows WinForms / GDI+ / ClearType:
  - AGDNSSans-Regular.ttf  (family "AGDNS Sans",          Regular, wght=400, opsz=17.0, xHeight=526)
  - AGDNSSans-Medium.ttf   (family "AGDNS Sans Medium",   Regular, wght=500, opsz=17.3, xHeight=526)
  - AGDNSSans-SemiBold.ttf (family "AGDNS Sans SemiBold", Regular, wght=600, opsz=18.0, xHeight=510)
  - AGDNSSans-Italic.ttf   (family "AGDNS Sans",          Italic,  wght=400, opsz=17.0, xHeight=526)

Note: Medium and SemiBold intentionally use separate GDI family names with
subfamily "Regular" (is_bold=False) so Windows GDI/TextRenderer selects the exact
static weight with zero faux-bolding; typographic family/subfamily (name IDs 16/17)
stay "AGDNS Sans" / "Medium" and "SemiBold".

Key desktop-UI adaptations:
  1. Subsetted to Latin, Latin-1, Latin Extended-A, full Cyrillic (RU/UK/BE),
     UI punctuation, currency, arrows, math operators, and checkmarks.
  2. Static variable-font instantiation so Windows GDI/TextRenderer uses exact
     weights (400 / 500 / 600) with zero faux-bolding.
  3. Vertical metrics recalculated for Latin+Cyrillic (1026 / -290 on UPM 1000,
     line-height ratio 1.316 matching native Windows UI rhythm without clipping).
  4. Preserves native Google Sans proportional digits (1:1 with Antigravity; `tnum`
     remains available in GSUB) so compact numbers like `1.2.4` and `119 мс` keep
     natural spacing and fit cleanly in narrow benchmark columns.
  5. Synthesizes clean matching geometric glyphs for UI symbols absent in upstream
     Google Sans (U+2500 '─', U+2502 '│', U+25B8 '▸', U+25BE '▾').
  6. ClearType symmetric smoothing `gasp` table (0x000F across all sizes).
"""

import argparse
import hashlib
import os
import sys
from fontTools.ttLib import TTFont, newTable
from fontTools.subset import Subsetter, Options
from fontTools.varLib.instancer import instantiateVariableFont
from fontTools.pens.ttGlyphPen import TTGlyphPen


TARGET_UNICODE_RANGES = [
    (0x0020, 0x007E),  # Basic Latin
    (0x00A0, 0x00FF),  # Latin-1 Supplement (« » · × ± ° etc.)
    (0x0100, 0x017F),  # Latin Extended-A
    (0x0400, 0x04FF),  # Cyrillic (full RU/UK/BE + Ё/ё)
    (0x2000, 0x206F),  # General Punctuation (– — • … “ ” ‘ ’ ‹ ›)
    (0x20A0, 0x20CF),  # Currency Symbols (₽ € etc.)
    (0x2100, 0x214F),  # Letterlike Symbols (№ ™)
    (0x2190, 0x21FF),  # Arrows (← ↑ → ↓ ↗ etc.)
    (0x2200, 0x22FF),  # Mathematical Operators (− ≤ ≥ ≠ ≈ ∞)
    (0x25A0, 0x25FF),  # Geometric Shapes
    (0x2713, 0x2718),  # Checkmarks & crosses (✓ ✔ ✕ ✗)
]

KEEP_LAYOUT_FEATURES = [
    "kern", "liga", "clig", "calt", "ccmp", "locl", "mark", "mkmk", "tnum"
]

# Recalculated Latin+Cyrillic vertical metrics on UPM=1000 (1.316 line ratio, zero clipping)
ASCENT = 1026
DESCENT = -290
LINE_GAP = 0


def build_unicode_set():
    cps = set()
    for lo, hi in TARGET_UNICODE_RANGES:
        cps.update(range(lo, hi + 1))
    return cps


def subset_vf(vf_path):
    font = TTFont(vf_path)
    opts = Options()
    opts.layout_features = list(KEEP_LAYOUT_FEATURES)
    opts.hinting = True
    opts.notdef_outline = True
    opts.name_IDs = ["*"]
    opts.glyph_names = True
    subsetter = Subsetter(options=opts)
    subsetter.populate(unicodes=build_unicode_set())
    subsetter.subset(font)
    return font


def bake_tabular_digits(font):
    """Map ASCII digits 0-9 directly to Google Sans's built-in tabular figures (.tf)."""
    if "GSUB" not in font or not font["GSUB"].table.FeatureList:
        return
    gsub = font["GSUB"].table
    tnum_map = {}
    for fr in gsub.FeatureList.FeatureRecord:
        if fr.FeatureTag == "tnum":
            for li in fr.Feature.LookupListIndex:
                lookup = gsub.LookupList.Lookup[li]
                for st in lookup.SubTable:
                    if hasattr(st, "mapping"):
                        tnum_map.update(st.mapping)
    if not tnum_map:
        return
    cmap = font["cmap"]
    for table in cmap.tables:
        if table.isUnicode():
            for d in "0123456789":
                cp = ord(d)
                if cp in table.cmap:
                    orig = table.cmap[cp]
                    if orig in tnum_map:
                        table.cmap[cp] = tnum_map[orig]


def add_geometric_ui_glyphs(font, stroke):
    """Add crisp geometric glyphs for U+2500, U+2502, U+25B8, U+25BE if missing."""
    cmap = font.getBestCmap()
    glyf = font["glyf"]
    hmtx = font["hmtx"]
    glyph_order = font.getGlyphOrder()

    def ensure_glyph(cp, name, advance, lsb, draw_fn):
        if cp in cmap:
            return
        pen = TTGlyphPen(None)
        draw_fn(pen)
        g = pen.glyph()
        g.recalcBounds(glyf)
        glyf[name] = g
        hmtx[name] = (advance, lsb)
        if name not in glyph_order:
            glyph_order.append(name)
        for t in font["cmap"].tables:
            if t.isUnicode():
                t.cmap[cp] = name

    # U+2500 BOX DRAWINGS LIGHT HORIZONTAL '─' (seamless connecting rule)
    half_s = stroke // 2
    ensure_glyph(
        0x2500, "uni2500", 600, 0,
        lambda p: (
            p.moveTo((0, 290 - half_s)),
            p.lineTo((0, 290 + half_s)),
            p.lineTo((600, 290 + half_s)),
            p.lineTo((600, 290 - half_s)),
            p.closePath(),
        )
    )

    # U+2502 BOX DRAWINGS LIGHT VERTICAL '│' (quote rail in ReleaseNotesFormatter)
    cx = 240
    ensure_glyph(
        0x2502, "uni2502", 480, cx - half_s,
        lambda p: (
            p.moveTo((cx - half_s, -160)),
            p.lineTo((cx - half_s, 840)),
            p.lineTo((cx + half_s, 840)),
            p.lineTo((cx + half_s, -160)),
            p.closePath(),
        )
    )

    # U+25B8 BLACK RIGHT-POINTING SMALL TRIANGLE '▸'
    ensure_glyph(
        0x25B8, "uni25B8", 460, 120,
        lambda p: (
            p.moveTo((120, 110)),
            p.lineTo((120, 440)),
            p.lineTo((350, 275)),
            p.closePath(),
        )
    )

    # U+25BE BLACK DOWN-POINTING SMALL TRIANGLE '▾'
    ensure_glyph(
        0x25BE, "uni25BE", 520, 95,
        lambda p: (
            p.moveTo((95, 390)),
            p.lineTo((425, 390)),
            p.lineTo((260, 160)),
            p.closePath(),
        )
    )

    font.setGlyphOrder(glyph_order)


def configure_metadata(font, family, subfamily, typo_family, typo_subfamily, ps_name, weight_class, is_bold, is_italic, version_str="Version 1.240"):
    # Clean name table for deterministic Windows GDI + DirectWrite family resolution
    name_table = font["name"]
    name_table.names = []

    full_name = f"{family}" if subfamily == "Regular" else f"{family} {subfamily}"
    unique_id = f"{version_str};AGDNS;{ps_name}"
    copyright_str = "Copyright 2025 The Google Sans Project Authors; AGDNS Sans adaptation (SIL OFL 1.1)"
    license_str = "This Font Software is licensed under the SIL Open Font License, Version 1.1."
    license_url = "https://openfontlicense.org"

    records = {
        0: copyright_str,
        1: family,
        2: subfamily,
        3: unique_id,
        4: full_name,
        5: version_str,
        6: ps_name,
        8: "AGDNS / Based on Google Sans",
        11: "https://github.com/narechiyaprincess/Antigravity-Gemini-DNS",
        13: license_str,
        14: license_url,
        16: typo_family,
        17: typo_subfamily,
    }
    for name_id, text in records.items():
        # Windows Unicode BMP (platformID=3, platEncID=1, langID=0x0409)
        name_table.setName(text, name_id, 3, 1, 0x0409)

    # Metrics: consistent, clip-free Latin+Cyrillic rhythm matching native Windows UI
    hhea = font["hhea"]
    hhea.ascent = ASCENT
    hhea.descent = DESCENT
    hhea.lineGap = LINE_GAP

    os2 = font["OS/2"]
    os2.usWeightClass = weight_class
    os2.sTypoAscender = ASCENT
    os2.sTypoDescender = DESCENT
    os2.sTypoLineGap = LINE_GAP
    os2.usWinAscent = ASCENT
    os2.usWinDescent = abs(DESCENT)

    # fsSelection: bit 0=ITALIC, bit 5=BOLD, bit 6=REGULAR, bit 7=USE_TYPO_METRICS, bit 8=WWS
    fs = 0x0080  # USE_TYPO_METRICS
    if is_italic:
        fs |= 0x0001
    if is_bold:
        fs |= 0x0020
    if not is_bold and not is_italic:
        fs |= 0x0040
    os2.fsSelection = fs
    os2.achVendID = "AGDN"

    head = font["head"]
    mac = 0
    if is_bold:
        mac |= 0x01
    if is_italic:
        mac |= 0x02
    head.macStyle = mac
    # Deterministic timestamps for reproducible builds
    head.created = 3848400000
    head.modified = 3848400000

    # ClearType symmetric smoothing + grid-fit across all sizes
    gasp = newTable("gasp")
    gasp.version = 1
    gasp.gaspRange = {0xFFFF: 0x000F}
    font["gasp"] = gasp

    # Drop any leftover variation tables if present
    for tag in ("fvar", "gvar", "avar", "HVAR", "MVAR", "STAT", "BASE"):
        if tag in font:
            del font[tag]


def build_variant(subset_base, coords, out_path, family, subfamily, typo_family, typo_subfamily, ps_name, weight_class, is_bold, is_italic, ui_stroke):
    inst = instantiateVariableFont(subset_base, coords, inplace=False)
    add_geometric_ui_glyphs(inst, ui_stroke)
    configure_metadata(
        inst,
        family=family,
        subfamily=subfamily,
        typo_family=typo_family,
        typo_subfamily=typo_subfamily,
        ps_name=ps_name,
        weight_class=weight_class,
        is_bold=is_bold,
        is_italic=is_italic,
    )
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    inst.save(out_path)
    raw = open(out_path, "rb").read()
    sha = hashlib.sha256(raw).hexdigest().upper()
    print(f"BUILT {os.path.basename(out_path):24s} {len(raw):7d} B  glyphs={len(inst.getGlyphOrder()):4d}  SHA256={sha[:16]}...")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src-roman", required=True)
    ap.add_argument("--src-italic", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    print("Subsetting Roman VF...")
    roman_sub = subset_vf(args.src_roman)
    print("Subsetting Italic VF...")
    italic_sub = subset_vf(args.src_italic)

    build_variant(
        roman_sub,
        coords={"opsz": 17.0, "wght": 400.0, "GRAD": 0.0},
        out_path=os.path.join(args.out_dir, "AGDNSSans-Regular.ttf"),
        family="AGDNS Sans",
        subfamily="Regular",
        typo_family="AGDNS Sans",
        typo_subfamily="Regular",
        ps_name="AGDNSSans-Regular",
        weight_class=400,
        is_bold=False,
        is_italic=False,
        ui_stroke=60,
    )
    build_variant(
        roman_sub,
        coords={"opsz": 17.3, "wght": 500.0, "GRAD": 0.0},
        out_path=os.path.join(args.out_dir, "AGDNSSans-Medium.ttf"),
        family="AGDNS Sans Medium",
        subfamily="Regular",
        typo_family="AGDNS Sans",
        typo_subfamily="Medium",
        ps_name="AGDNSSans-Medium",
        weight_class=500,
        is_bold=False,
        is_italic=False,
        ui_stroke=70,
    )
    build_variant(
        roman_sub,
        coords={"opsz": 18.0, "wght": 600.0, "GRAD": 0.0},
        out_path=os.path.join(args.out_dir, "AGDNSSans-SemiBold.ttf"),
        family="AGDNS Sans SemiBold",
        subfamily="Regular",
        typo_family="AGDNS Sans",
        typo_subfamily="SemiBold",
        ps_name="AGDNSSans-SemiBold",
        weight_class=600,
        is_bold=False,
        is_italic=False,
        ui_stroke=80,
    )
    build_variant(
        italic_sub,
        coords={"opsz": 17.0, "wght": 400.0, "GRAD": 0.0},
        out_path=os.path.join(args.out_dir, "AGDNSSans-Italic.ttf"),
        family="AGDNS Sans",
        subfamily="Italic",
        typo_family="AGDNS Sans",
        typo_subfamily="Italic",
        ps_name="AGDNSSans-Italic",
        weight_class=400,
        is_bold=False,
        is_italic=True,
        ui_stroke=60,
    )
    print("ALL_FONTS_BUILT_OK")


if __name__ == "__main__":
    main()
