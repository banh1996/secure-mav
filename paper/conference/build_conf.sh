#!/usr/bin/env bash
set -euo pipefail

CONF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAPER_DIR="$(cd "$CONF_DIR/.." && pwd)"
FIG_SRC="$PAPER_DIR/figures"
FIG_DST="$CONF_DIR/figures"
mkdir -p "$FIG_DST"

CHROME_BIN="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if [ -x "$CHROME_BIN" ] && command -v python3 > /dev/null 2>&1; then
    echo "[1/2] Exporting 5 vector PDF figures for IEEE conference submission..."
    python3 - "$FIG_SRC" "$FIG_DST" "$CHROME_BIN" <<'PY'
import sys, os, subprocess, tempfile, xml.etree.ElementTree as ET

fig_src, fig_dst, chrome = sys.argv[1:4]
for name in [
    "beekem_frame_structure",
    "beekem_lifecycle_handshake",
    "beekem_split_merge_flow",
    "beekem_memory_architecture",
    "beekem_eval",
]:
    svg_path = os.path.join(fig_src, name + ".svg")
    if not os.path.exists(svg_path):
        continue
    vb = ET.parse(svg_path).getroot().attrib["viewBox"].split()
    w, h = float(vb[2]), float(vb[3])
    svg_text = open(svg_path, encoding="utf-8").read()
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
@page {{ size: {w}px {h}px; margin: 0; }}
html, body {{ margin: 0; padding: 0; width: {w}px; height: {h}px; overflow: hidden; background: #fff; }}
svg {{ display: block; width: {w}px; height: {h}px; }}
</style></head><body>{svg_text}</body></html>"""
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as tf:
        tf.write(html)
        tmp_html = tf.name
    pdf_path = os.path.join(fig_dst, name + ".pdf")
    for attempt in range(3):
        r = subprocess.run(
            [chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
             f"--print-to-pdf={pdf_path}", f"file://{tmp_html}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        if r.returncode == 0 and os.path.exists(pdf_path):
            break
    else:
        raise RuntimeError(f"Chrome failed to export {name}.pdf")
    os.unlink(tmp_html)
PY
fi

echo "[2/2] Packaging paper/conference_submission.zip..."
cp "$PAPER_DIR/references.bib" "$CONF_DIR/references.bib"
rm -f "$PAPER_DIR/conference_submission.zip"
(cd "$CONF_DIR" && zip -qr "$PAPER_DIR/conference_submission.zip" main.tex references.bib figures/)
rm -rf "$FIG_DST" "$CONF_DIR/references.bib"

echo "Built Conference LaTeX : $CONF_DIR/main.tex"
echo "Built Conference ZIP   : $PAPER_DIR/conference_submission.zip"
