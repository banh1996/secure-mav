#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

OUTPUT_DIR="$SCRIPT_DIR/output"
mkdir -p "$OUTPUT_DIR"

echo "=========================================================="
echo " Building Secure-MAVLink Academic Paper with Pandoc"
echo "=========================================================="

# 1. Compile to standalone HTML with MathJax & Citations
echo "[1/2] Generating HTML version (with MathJax and Bibliography)..."
pandoc paper.md \
    --citeproc \
    --bibliography=references.bib \
    --mathjax \
    --standalone \
    --toc \
    --number-sections \
    --metadata title="Secure-MAVLink: A Lightweight Authenticated Encryption and Dynamic Key-Agreement Protocol for Unmanned Aerial Vehicles" \
    -o "$OUTPUT_DIR/paper.html"
echo "  -> Saved: $OUTPUT_DIR/paper.html"

# 2. Compile to LaTeX (.tex) for submission to IEEE / ACM / arXiv
echo "[2/2] Generating LaTeX source (.tex) for conference/journal submission..."
pandoc paper.md \
    --citeproc \
    --bibliography=references.bib \
    --standalone \
    --number-sections \
    -o "$OUTPUT_DIR/paper.tex"
echo "  -> Saved: $OUTPUT_DIR/paper.tex"

# Optional PDF generation if a PDF engine is present
if command -v xelatex &> /dev/null; then
    echo "[+] xelatex found, compiling PDF..."
    pandoc paper.md \
        --citeproc \
        --bibliography=references.bib \
        --pdf-engine=xelatex \
        -o "$OUTPUT_DIR/paper.pdf"
    echo "  -> Saved: $OUTPUT_DIR/paper.pdf"
elif command -v pdflatex &> /dev/null; then
    echo "[+] pdflatex found, compiling PDF..."
    pandoc paper.md \
        --citeproc \
        --bibliography=references.bib \
        --pdf-engine=pdflatex \
        -o "$OUTPUT_DIR/paper.pdf"
    echo "  -> Saved: $OUTPUT_DIR/paper.pdf"
else
    echo "[!] No LaTeX PDF engine (xelatex/pdflatex) detected. You can open 'output/paper.html' in your browser or import 'output/paper.tex' into Overleaf."
fi

echo "=========================================================="
echo " Build Completed Successfully!"
echo "=========================================================="
