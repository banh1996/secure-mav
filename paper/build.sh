#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v pandoc > /dev/null 2>&1; then
    echo "Error: pandoc is required to build the paper." >&2
    exit 1
fi

OUTPUT_DIR="$SCRIPT_DIR/output"
OVERLEAF_DIR="$SCRIPT_DIR/overleaf_submission"
mkdir -p "$OUTPUT_DIR/figures" "$OVERLEAF_DIR/figures"

# 1. Export SVG figures into tight-bounding-box vector PDFs for IEEEtran LaTeX (VS Code & Overleaf)
CHROME_BIN="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if [ -x "$CHROME_BIN" ] && command -v python3 > /dev/null 2>&1; then
    echo "[1/3] Exporting vector PDF figures (paper/figures/*.pdf, output/figures/*.pdf, overleaf_submission/figures/*.pdf)..."
    python3 - "$SCRIPT_DIR/figures" "$OUTPUT_DIR/figures" "$OVERLEAF_DIR/figures" "$CHROME_BIN" <<'PY'
import sys, os, subprocess, tempfile, shutil, xml.etree.ElementTree as ET

fig_dir, out_fig_dir, ovl_fig_dir, chrome = sys.argv[1:5]
for name in ["beekem_frame_structure", "beekem_lifecycle_handshake", "beekem_split_merge_flow", "beekem_memory_architecture", "esp32_key_protection", "beekem_eval"]:
    svg_path = os.path.join(fig_dir, name + ".svg")
    if not os.path.exists(svg_path):
        continue
    vb = ET.parse(svg_path).getroot().attrib["viewBox"].split()
    w, h = float(vb[2]), float(vb[3])
    with open(svg_path, "r", encoding="utf-8") as f:
        svg_text = f.read()
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
@page {{ size: {w}px {h}px; margin: 0; }}
html, body {{ margin: 0; padding: 0; width: {w}px; height: {h}px; overflow: hidden; background: #fff; }}
svg {{ display: block; width: {w}px; height: {h}px; }}
</style></head><body>{svg_text}</body></html>"""
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as tf:
        tf.write(html)
        tmp_html = tf.name
    pdf_path = os.path.join(fig_dir, name + ".pdf")
    subprocess.run(
        [chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
         f"--print-to-pdf={pdf_path}", f"file://{tmp_html}"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    os.unlink(tmp_html)
    shutil.copy2(pdf_path, os.path.join(out_fig_dir, name + ".pdf"))
    shutil.copy2(pdf_path, os.path.join(ovl_fig_dir, name + ".pdf"))
PY
fi

# 2. Build standalone IEEE HTML
echo "[2/3] Generating standalone IEEE HTML (output/paper.html)..."
pandoc paper.md \
    --from=markdown-implicit_figures \
    --metadata-file=metadata.yaml \
    --lua-filter=format.lua \
    --standalone \
    --mathml \
    --embed-resources \
    --css=paper.css \
    --resource-path="$SCRIPT_DIR" \
    -o "$OUTPUT_DIR/paper.html"

# 3. Build clean, idiomatic IEEEtran LaTeX (paper/paper.tex, output/paper.tex, overleaf_submission/main.tex)
echo "[3/3] Generating native IEEEtran LaTeX (paper/paper.tex & overleaf_submission.zip)..."
pandoc paper.md \
    --from=markdown-implicit_figures \
    --metadata-file=metadata.yaml \
    --lua-filter=format.lua \
    --standalone \
    --template=ieee_template.tex \
    -o "$SCRIPT_DIR/paper.tex"

python3 -c '
p = "'"$SCRIPT_DIR/paper.tex"'"
lines = open(p, encoding="utf-8").readlines()
out = []
for ln in lines:
    if ln.lstrip().startswith("\\newcommand{\\needinfo}"):
        out.append(ln)
    else:
        out.append(ln.replace("NEED\\_INFO", "\\needinfo{}").replace("\\needinfo{\\_INFO}", "\\needinfo{}"))
open(p, "w", encoding="utf-8").write("".join(out))
'

rm -f "$OUTPUT_DIR/figures/"*.pdf "$OVERLEAF_DIR/figures/"*.pdf
cp "$SCRIPT_DIR/figures/"{beekem_frame_structure,beekem_lifecycle_handshake,beekem_split_merge_flow,beekem_memory_architecture,esp32_key_protection,beekem_eval}.pdf "$OUTPUT_DIR/figures/"
cp "$SCRIPT_DIR/figures/"{beekem_frame_structure,beekem_lifecycle_handshake,beekem_split_merge_flow,beekem_memory_architecture,esp32_key_protection,beekem_eval}.pdf "$OVERLEAF_DIR/figures/"
cp "$SCRIPT_DIR/paper.tex" "$OUTPUT_DIR/paper.tex"
cp "$SCRIPT_DIR/references.bib" "$OUTPUT_DIR/references.bib"
cp "$SCRIPT_DIR/paper.tex" "$OVERLEAF_DIR/main.tex"
cp "$SCRIPT_DIR/references.bib" "$OVERLEAF_DIR/references.bib"
rm -f "$SCRIPT_DIR/overleaf_submission.zip"
(cd "$OVERLEAF_DIR" && zip -qr "$SCRIPT_DIR/overleaf_submission.zip" main.tex references.bib figures/)
rm -rf "$OVERLEAF_DIR"

if command -v pdflatex > /dev/null 2>&1 && kpsewhich IEEEtran.cls > /dev/null 2>&1; then
    (cd "$OUTPUT_DIR" && pdflatex -interaction=nonstopmode paper.tex > /dev/null && bibtex paper > /dev/null && pdflatex -interaction=nonstopmode paper.tex > /dev/null && pdflatex -interaction=nonstopmode paper.tex > /dev/null)
elif [ -x "$CHROME_BIN" ]; then
    "$CHROME_BIN" --headless=new --disable-gpu --no-pdf-header-footer --print-to-pdf="$OUTPUT_DIR/paper.pdf" "file://$OUTPUT_DIR/paper.html" > /dev/null 2>&1
fi

echo "Built Markdown : $SCRIPT_DIR/paper.md"
echo "Built LaTeX    : $SCRIPT_DIR/paper.tex"
echo "Built HTML     : $OUTPUT_DIR/paper.html"
echo "Built PDF      : $OUTPUT_DIR/paper.pdf"
echo "Built Overleaf : $SCRIPT_DIR/overleaf_submission.zip"
