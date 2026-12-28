#!/usr/bin/env python3
"""Generate a visual-first 16:9 Vietnamese presentation deck (HTML + PDF via Headless Chrome)
for PQ-BeeKEM covering:
  1. BeeKEM vs TreeKEM architecture & operation
  2. GCS-free autonomous swarm operation
  3. Wi-Fi / ESP-NOW 250-B broadcast communication & Group SMEP-BK
  4. Post-quantum dual-tier auth + Dynamic Join + Remove/Ban
  5. Offline provisioning, Flash DROM EkKind compression & Seed-Only Expansion
  6. Live 2-board ESP32 <-> ESP32-C3 ESP-NOW trials, evaluation & honest residual risks
"""

import os
import subprocess
import html as html_lib

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
HTML_PATH = os.path.join(OUT_DIR, "pq_beekem_slides.html")
PDF_PATH = os.path.join(OUT_DIR, "pq_beekem_slides.pdf")
CHROME_BIN = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

# Palette
NAVY = "#0F172A"
SLATE = "#475569"
MUTED = "#64748B"
BORDER = "#CBD5E1"
BG_SOFT = "#F8FAFC"
BLUE = "#2563EB"
BLUE_L = "#EFF6FF"
TEAL = "#0D9488"
TEAL_L = "#F0FDFA"
AMBER = "#D97706"
AMBER_L = "#FFFBEB"
RED = "#DC2626"
RED_L = "#FEF2F2"
PURP = "#7C3AED"
PURP_L = "#F5F3FF"
GREEN = "#16A34A"
GREEN_L = "#F0FDF4"


def esc(s: str) -> str:
    return html_lib.escape(s, quote=False)


def svg_wrap(w: int, h: int, body: str) -> str:
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" height="100%" style="display:block">
<defs>
  <marker id="arr-navy" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{NAVY}"/></marker>
  <marker id="arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{BLUE}"/></marker>
  <marker id="arr-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{TEAL}"/></marker>
  <marker id="arr-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{AMBER}"/></marker>
  <marker id="arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{RED}"/></marker>
  <marker id="arr-purp" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{PURP}"/></marker>
  <marker id="arr-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{GREEN}"/></marker>
</defs>
{body}
</svg>'''


def box(x, y, w, h, fill="#FFFFFF", stroke=BORDER, sw=1.8, r=10, dash=""):
    da = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{da}/>'


def txt(x, y, text, size=15, color=NAVY, weight=600, anchor="middle", family=None):
    ff = f' font-family="{family}"' if family else ""
    return f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" text-anchor="{anchor}"{ff}>{esc(text)}</text>'


def drone_icon(cx, cy, color=BLUE, label="", r=20):
    """Crisp quadcopter UAV vector icon."""
    s = f'<g transform="translate({cx},{cy})">'
    # arms
    s += f'<line x1="-18" y1="-12" x2="18" y2="12" stroke="{color}" stroke-width="3" stroke-linecap="round"/>'
    s += f'<line x1="18" y1="-12" x2="-18" y2="12" stroke="{color}" stroke-width="3" stroke-linecap="round"/>'
    # rotors
    for rx, ry in [(-18, -12), (18, -12), (-18, 12), (18, 12)]:
        s += f'<circle cx="{rx}" cy="{ry}" r="7" fill="#FFFFFF" stroke="{color}" stroke-width="2.2"/>'
        s += f'<circle cx="{rx}" cy="{ry}" r="2.2" fill="{color}"/>'
    # body
    s += f'<rect x="-10" y="-8" width="20" height="16" rx="5" fill="{color}"/>'
    if label:
        s += f'<text x="0" y="4" font-size="11" fill="#FFFFFF" font-weight="800" text-anchor="middle">{esc(label)}</text>'
    s += '</g>'
    return s


def shield_icon(cx, cy, color=TEAL, label="PQ"):
    s = f'<g transform="translate({cx},{cy})">'
    s += f'<path d="M0,-24 L20,-15 L20,2 C20,14 10,22 0,26 C-10,22 -20,14 -20,2 L-20,-15 Z" fill="{color}" stroke="#FFFFFF" stroke-width="2"/>'
    s += f'<text x="0" y="5" font-size="12" fill="#FFFFFF" font-weight="800" text-anchor="middle">{esc(label)}</text>'
    s += '</g>'
    return s


def slide_shell(num: int, total: int, tag: str, tag_color: str, title: str, subtitle: str, body_html: str) -> str:
    return f'''<section class="slide">
  <header class="hdr">
    <div class="hdr-left">
      <span class="pill" style="background:{tag_color}18;color:{tag_color};border:1px solid {tag_color}44">{esc(tag)}</span>
      <h1>{esc(title)}</h1>
      <p class="sub">{esc(subtitle)}</p>
    </div>
    <div class="hdr-right">PQ-BeeKEM</div>
  </header>
  <main class="content">
    {body_html}
  </main>
  <footer class="ftr">
    <span>ESP32-D0WD-V3 &amp; ESP32-C3 · FIPS 203 ML-KEM-512 · FIPS 204 ML-DSA-44 · ESP-NOW 250 B</span>
    <span class="pg">{num} / {total}</span>
  </footer>
</section>'''


# =============================================================================
# SLIDE 1: HERO COVER
# =============================================================================
def slide_01(total: int) -> str:
    hero_svg = svg_wrap(520, 420, "".join([
        # Background glow cards
        box(10, 15, 500, 390, "#1E293B", "#334155", 1.5, 18),
        # Mountain obstacle in center
        '<polygon points="195,280 260,155 325,280" fill="#334155" stroke="#64748B" stroke-width="2"/>',
        '<polygon points="236,202 260,155 284,202 270,194 260,204 250,194" fill="#94A3B8"/>',
        txt(260, 298, "Địa hình / Mất GCS", 13, "#94A3B8", 600),
        # Partition A circle
        '<circle cx="115" cy="140" r="88" fill="#2563EB22" stroke="#60A5FA" stroke-width="2" stroke-dasharray="6,5"/>',
        txt(115, 74, "Đàn A (Tách)", 14, "#93C5FD", 700),
        drone_icon(80, 130, "#3B82F6", "#0"),
        drone_icon(148, 165, "#3B82F6", "#1"),
        drone_icon(95, 192, "#A855F7", "#4"),
        # Partition B circle
        '<circle cx="405" cy="140" r="88" fill="#D9770622" stroke="#FBBF24" stroke-width="2" stroke-dasharray="6,5"/>',
        txt(405, 74, "Đàn B (Tách)", 14, "#FDE68A", 700),
        drone_icon(375, 130, "#F59E0B", "#2"),
        drone_icon(438, 165, "#F59E0B", "#3"),
        drone_icon(392, 192, "#A855F7", "#5"),
        # Merge arc at top
        '<path d="M165,65 Q260,12 355,65" fill="none" stroke="#2DD4BF" stroke-width="3" marker-end="url(#arr-teal)" marker-start="url(#arr-teal)"/>',
        box(182, 22, 156, 30, "#0F766E", "#2DD4BF", 1.5, 15),
        txt(260, 42, "1-Op O(log N) Merge", 13, "#FFFFFF", 700),
        # Bottom ESP32 chip + shield
        box(32, 322, 456, 64, "#0F172A", "#2DD4BF", 1.8, 12),
        shield_icon(68, 354, "#0D9488", "PQ"),
        txt(286, 348, "ESP32-D0WD-V3 & ESP32-C3 · ESP-NOW 250 B", 13.5, "#F8FAFC", 700),
        txt(286, 370, "ML-KEM-512 + Dual-Tier ML-DSA-44 + Seed-Only RAM", 11.5, "#5EEAD4", 600),
    ]))
    return f'''<section class="slide cover">
  <div class="cover-grid">
    <div class="cover-left">
      <div class="cover-badge">IEEE SYSTEMS &amp; EMBEDDED SECURITY</div>
      <h1 class="cover-title">PQ-BeeKEM</h1>
      <p class="cover-sub">Thỏa thuận Khóa Nhóm Hậu Lượng Tử<br/>Chịu Tách/Nhập Đàn Không Cần GCS<br/>cho Bầy UAV trên ESP32 &amp; ESP32-C3</p>
      <div class="kpi-row">
        <div class="kpi"><div class="kpi-val">-90.2%</div><div class="kpi-lbl">RAM cây N=8 (6.81 KiB)</div></div>
        <div class="kpi"><div class="kpi-val">18.1%</div><div class="kpi-lbl">SRAM tĩnh ESP32-C3</div></div>
        <div class="kpi"><div class="kpi-val">40.3 µs</div><div class="kpi-lbl">ChaCha20 (12.3k pkt/s)</div></div>
        <div class="kpi"><div class="kpi-val">2-Board</div><div class="kpi-lbl">Sóng ESP-NOW thật</div></div>
      </div>
      <div class="cover-topics">
        <span>1. BeeKEM vs TreeKEM</span>
        <span>2. Tự trị không GCS</span>
        <span>3. Wi-Fi / ESP-NOW</span>
        <span>4. Chống lượng tử &amp; Join/Ban</span>
        <span>5. Provisioning &amp; Thực nghiệm 2 Chip</span>
      </div>
    </div>
    <div class="cover-right">{hero_svg}</div>
  </div>
  <div class="cover-foot">1 / {total}</div>
</section>'''


# =============================================================================
# SLIDE 2: PROBLEM VISUAL — WHY MLS BREAKS WHEN SWARM SPLITS
# =============================================================================
def slide_02(total: int) -> str:
    svg = svg_wrap(1180, 495, "".join([
        # Left panel: MLS / Centralized TreeKEM FAILS
        box(12, 10, 566, 470, RED_L, RED, 2.0, 14),
        box(12, 10, 566, 44, RED, RED, 1, 12),
        txt(295, 38, "Vấn đề: IETF MLS / TreeKEM Tập Trung (Cần GCS)", 18, "#FFFFFF", 700),
        # GCS crossed out
        box(225, 76, 140, 46, "#FFFFFF", RED, 2, 8),
        txt(295, 98, "GCS / Server", 14, NAVY, 700),
        txt(295, 114, "Delivery Service", 11, MUTED, 600),
        '<line x1="220" y1="74" x2="370" y2="124" stroke="#DC2626" stroke-width="4"/>',
        '<line x1="370" y1="74" x2="220" y2="124" stroke="#DC2626" stroke-width="4"/>',
        txt(295, 146, "Mất liên kết GCS (vượt địa hình / nhiễu)", 13, RED, 700),
        # Split into 2 linear commits
        box(42, 174, 225, 130, "#FFFFFF", BLUE, 1.8, 10),
        txt(154, 198, "Phân đàn A {#0, #1}", 14, BLUE, 700),
        drone_icon(100, 238, BLUE, "#0"),
        drone_icon(208, 238, BLUE, "#1"),
        box(66, 268, 176, 26, BLUE_L, BLUE, 1.2, 6),
        txt(154, 286, "Commit cục bộ → Epoch 5A", 12, BLUE, 700),

        box(322, 174, 225, 130, "#FFFFFF", AMBER, 1.8, 10),
        txt(434, 198, "Phân đàn B {#2, #3}", 14, AMBER, 700),
        drone_icon(380, 238, AMBER, "#2"),
        drone_icon(488, 238, AMBER, "#3"),
        box(346, 268, 176, 26, AMBER_L, AMBER, 1.2, 6),
        txt(434, 286, "Commit cục bộ → Epoch 5B", 12, AMBER, 700),

        # Collision arrows
        '<line x1="154" y1="308" x2="255" y2="352" stroke="#DC2626" stroke-width="2.5" marker-end="url(#arr-red)"/>',
        '<line x1="434" y1="308" x2="335" y2="352" stroke="#DC2626" stroke-width="2.5" marker-end="url(#arr-red)"/>',
        box(72, 358, 446, 98, "#FFFFFF", RED, 2.2, 10),
        txt(295, 386, "XUNG ĐỘT EPOCH KHÔNG HÒA GIẢI!", 16, RED, 800),
        txt(295, 412, "Epoch 5A ≠ Epoch 5B  →  MLS treo / phải reset toàn đàn", 14, NAVY, 600),
        txt(295, 438, "Tốn ~MB RAM host · Không vừa khung 250 B ESP-NOW", 13, SLATE, 600),

        # Right panel: PQ-BeeKEM SUCCEEDS
        box(602, 10, 566, 470, TEAL_L, TEAL, 2.0, 14),
        box(602, 10, 566, 44, TEAL, TEAL, 1, 12),
        txt(885, 38, "Giải pháp: PQ-BeeKEM Phi Tập Trung (Không Cần GCS)", 18, "#FFFFFF", 700),

        # Causal DAG top
        box(805, 76, 160, 42, "#FFFFFF", TEAL, 2, 8),
        txt(885, 102, "Gốc chung Op_0", 14, TEAL, 700),
        '<line x1="845" y1="118" x2="744" y2="168" stroke="#2563EB" stroke-width="2.5" marker-end="url(#arr-blue)"/>',
        '<line x1="925" y1="118" x2="1024" y2="168" stroke="#D97706" stroke-width="2.5" marker-end="url(#arr-amber)"/>',

        box(632, 174, 225, 130, "#FFFFFF", BLUE, 1.8, 10),
        txt(744, 198, "Đàn A tự rekey / Join #4", 14, BLUE, 700),
        drone_icon(690, 238, BLUE, "#0"),
        drone_icon(798, 238, PURP, "#4"),
        box(656, 268, 176, 26, BLUE_L, BLUE, 1.2, 6),
        txt(744, 286, "OpId_A (Bí mật riêng A)", 12, BLUE, 700),

        box(912, 174, 225, 130, "#FFFFFF", AMBER, 1.8, 10),
        txt(1024, 198, "Đàn B tự rekey / Ban #7", 14, AMBER, 700),
        drone_icon(970, 238, AMBER, "#2"),
        drone_icon(1078, 238, RED, "X#7"),
        box(936, 268, 176, 26, AMBER_L, AMBER, 1.2, 6),
        txt(1024, 286, "OpId_B (Bí mật riêng B)", 12, AMBER, 700),

        '<line x1="744" y1="308" x2="845" y2="352" stroke="#0D9488" stroke-width="2.5" marker-end="url(#arr-teal)"/>',
        '<line x1="1024" y1="308" x2="925" y2="352" stroke="#0D9488" stroke-width="2.5" marker-end="url(#arr-teal)"/>',

        box(662, 358, 446, 98, "#FFFFFF", TEAL, 2.2, 10),
        txt(885, 386, "1 LỆNH MERGE HỘI TỤ O(log N)", 16, TEAL, 800),
        txt(885, 412, "Bí mật ngược 100% (A không đọc tin cũ B & ngược lại)", 14, NAVY, 600),
        txt(885, 438, "Chỉ 6.81 KiB RAM · Chạy thật trên ESP32 + 250 B ESP-NOW", 13, SLATE, 600),
    ]))
    return slide_shell(
        2, total, "BỐI CẢNH & BÀI TOÁN", RED,
        "Vì sao MLS/TreeKEM truyền thống không chạy được cho bầy UAV tách đàn?",
        "Mất GCS khi bay khuất địa hình khiến giao thức tuần tự bị gãy — PQ-BeeKEM chuyển sang Causal DAG phi tập trung",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 3: TREEKEM (MLS) VS BEEKEM (TOPIC 1A)
# =============================================================================
def slide_03(total: int) -> str:
    svg = svg_wrap(1180, 500, "".join([
        # Left: TreeKEM
        box(12, 10, 558, 350, BG_SOFT, BLUE, 2, 14),
        box(12, 10, 558, 40, BLUE, BLUE, 1, 12),
        txt(291, 36, "TreeKEM (IETF MLS — RFC 9420)", 17, "#FFFFFF", 700),
        # Tree edges
        '<line x1="291" y1="98" x2="171" y2="160" stroke="#94A3B8" stroke-width="2.2"/>',
        '<line x1="291" y1="98" x2="411" y2="160" stroke="#94A3B8" stroke-width="2.2"/>',
        '<line x1="171" y1="184" x2="105" y2="238" stroke="#94A3B8" stroke-width="2.2"/>',
        '<line x1="171" y1="184" x2="237" y2="238" stroke="#94A3B8" stroke-width="2.2"/>',
        '<line x1="411" y1="184" x2="345" y2="238" stroke="#94A3B8" stroke-width="2.2"/>',
        '<line x1="411" y1="184" x2="477" y2="238" stroke="#94A3B8" stroke-width="2.2"/>',
        # Single-slot nodes
        box(226, 72, 130, 34, "#FFFFFF", BLUE, 2, 8), txt(291, 94, "Root (1 khóa)", 13, BLUE, 700),
        box(116, 154, 110, 34, "#FFFFFF", BLUE, 1.8, 8), txt(171, 176, "N1 (1 khóa)", 13, NAVY, 700),
        box(356, 154, 110, 34, "#FFFFFF", BLUE, 1.8, 8), txt(411, 176, "N5 (1 khóa)", 13, NAVY, 700),
        box(75, 236, 60, 32, BLUE_L, BLUE, 1.6, 8), txt(105, 257, "L0", 13, BLUE, 700),
        box(207, 236, 60, 32, BLUE_L, BLUE, 1.6, 8), txt(237, 257, "L1", 13, BLUE, 700),
        box(315, 236, 60, 32, BLUE_L, BLUE, 1.6, 8), txt(345, 257, "L2", 13, BLUE, 700),
        box(447, 236, 60, 32, BLUE_L, BLUE, 1.6, 8), txt(477, 257, "L3", 13, BLUE, 700),
        # Linear chain bar
        box(48, 294, 486, 48, "#FFFFFF", RED, 1.6, 8),
        txt(291, 315, "Lịch sử tuyến tính:  Epoch 1  →  Epoch 2  →  Epoch 3", 13, NAVY, 700),
        txt(291, 333, "Bắt buộc Delivery Service xếp hàng · 2 commit song song = VỠ", 12, RED, 700),

        # Right: BeeKEM
        box(610, 10, 558, 350, TEAL_L, TEAL, 2, 14),
        box(610, 10, 558, 40, TEAL, TEAL, 1, 12),
        txt(889, 36, "PQ-BeeKEM (Causal DAG + Conflict Set)", 17, "#FFFFFF", 700),
        # Tree edges
        '<line x1="889" y1="112" x2="769" y2="160" stroke="#0D9488" stroke-width="2.2"/>',
        '<line x1="889" y1="112" x2="1009" y2="160" stroke="#0D9488" stroke-width="2.2"/>',
        '<line x1="769" y1="188" x2="703" y2="238" stroke="#0D9488" stroke-width="2.2"/>',
        '<line x1="769" y1="188" x2="835" y2="238" stroke="#0D9488" stroke-width="2.2"/>',
        '<line x1="1009" y1="188" x2="943" y2="238" stroke="#0D9488" stroke-width="2.2"/>',
        '<line x1="1009" y1="188" x2="1075" y2="238" stroke="#0D9488" stroke-width="2.2"/>',
        # Multi-version conflict root!
        box(769, 64, 240, 52, "#FFFFFF", RED, 2.2, 8),
        txt(889, 84, "Root Conflict Set V(x) (≤4 bản)", 13, RED, 700),
        box(784, 91, 96, 20, BLUE_L, BLUE, 1.2, 4), txt(832, 105, "Op_A (0 B PQ)", 10.5, BLUE, 700),
        box(898, 91, 96, 20, AMBER_L, AMBER, 1.2, 4), txt(946, 105, "Op_B (0 B PQ)", 10.5, AMBER, 700),
        # Clean subtrees
        box(704, 154, 130, 36, BLUE_L, BLUE, 1.8, 8), txt(769, 177, "N1: cov={0,1}", 12.5, BLUE, 700),
        box(944, 154, 130, 36, AMBER_L, AMBER, 1.8, 8), txt(1009, 177, "N5: cov={2,3}", 12.5, AMBER, 700),
        box(673, 236, 60, 32, BLUE_L, BLUE, 1.6, 8), txt(703, 257, "L0", 13, BLUE, 700),
        box(805, 236, 60, 32, BLUE_L, BLUE, 1.6, 8), txt(835, 257, "L1", 13, BLUE, 700),
        box(913, 236, 60, 32, AMBER_L, AMBER, 1.6, 8), txt(943, 257, "L2", 13, AMBER, 700),
        box(1045, 236, 60, 32, AMBER_L, AMBER, 1.6, 8), txt(1075, 257, "L3", 13, AMBER, 700),
        # DAG diamond bar
        box(646, 294, 486, 48, "#FFFFFF", TEAL, 1.6, 8),
        txt(889, 315, "Causal DAG:  Op_0  →  {Op_A, Op_B}  →  Op_Merge", 13, TEAL, 700),
        txt(889, 333, "Định danh bằng OpId=SHA-256 · Không cần server · Hội tụ CRDT", 12, NAVY, 600),

        # Bottom compact 4-pill comparison matrix
        box(12, 376, 1156, 112, "#FFFFFF", BORDER, 1.6, 12),
        txt(160, 404, "Tiêu chí", 14, MUTED, 700),
        txt(415, 404, "Số phiên bản / nút", 14, MUTED, 700),
        txt(660, 404, "Định danh khóa dữ liệu", 14, MUTED, 700),
        txt(970, 404, "Khi 2 phân đàn cùng xoay khóa", 14, MUTED, 700),
        '<line x1="28" y1="416" x2="1152" y2="416" stroke="#E2E8F0" stroke-width="1.5"/>',
        txt(160, 444, "TreeKEM (MLS)", 14, BLUE, 700),
        txt(415, 444, "1 phiên bản duy nhất", 14, SLATE, 600),
        txt(660, 444, "Số nguyên epoch (1, 2, 3...)", 14, SLATE, 600),
        txt(970, 444, "Va chạm epoch → Treo nhóm", 14, RED, 700),
        txt(160, 474, "PQ-BeeKEM", 14, TEAL, 700),
        txt(415, 474, "Conflict Set V(x) (tối đa 4)", 14, TEAL, 700),
        txt(660, 474, "key_id = OpId[0..4] (32-bit hash)", 14, TEAL, 700),
        txt(970, 474, "Gộp song song → 1 lệnh Merge O(log N)", 14, TEAL, 700),
    ]))
    return slide_shell(
        3, total, "01 · BEEKEM VS TREEKEM", BLUE,
        "Khác biệt cốt lõi: TreeKEM (MLS) vs. PQ-BeeKEM",
        "Chuyển từ cây 1-phiên-bản phụ thuộc server sang Cây Xung Đột (Conflict Set) trên Causal DAG",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 4: HOW BEEKEM WORKS (1/2) — PATH SECRET, COPATH & PARTITION SPLIT TREES
# =============================================================================
def slide_04(total: int) -> str:
    # Left panel: Normal Update (Direct Path + Copath Encryption)
    left = "".join([
        box(12, 10, 568, 400, BG_SOFT, BLUE, 2, 14),
        box(12, 10, 568, 38, BLUE, BLUE, 1, 12),
        txt(296, 35, "1. UAV #0 Cập Nhật Khóa: Đường Đi Trực Tiếp & Nhánh Anh Em (Copath)", 14.5, "#FFFFFF", 800),

        # Normal tree edges (grey)
        '<line x1="170" y1="218" x2="246" y2="272" stroke="#94A3B8" stroke-width="2"/>',
        '<line x1="330" y1="120" x2="424" y2="174" stroke="#94A3B8" stroke-width="2"/>',
        '<line x1="424" y1="218" x2="363" y2="274" stroke="#94A3B8" stroke-width="2"/>',
        '<line x1="424" y1="218" x2="485" y2="274" stroke="#94A3B8" stroke-width="2"/>',

        # Direct Path bold BLUE arrows upward (L0 -> N1 -> R3)
        '<line x1="97" y1="272" x2="148" y2="222" stroke="#2563EB" stroke-width="3.6" marker-end="url(#arr-blue)"/>',
        '<line x1="188" y1="174" x2="258" y2="124" stroke="#2563EB" stroke-width="3.6" marker-end="url(#arr-blue)"/>',
        box(46, 232, 54, 20, BLUE_L, BLUE, 1.2, 5), txt(73, 246, "HKDF", 10.5, BLUE, 800),
        box(144, 134, 54, 20, BLUE_L, BLUE, 1.2, 5), txt(171, 148, "HKDF", 10.5, BLUE, 800),

        # Copath ML-KEM-512 encapsulation arrows (AMBER dashed)
        '<line x1="208" y1="218" x2="258" y2="269" stroke="#D97706" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-amber)"/>',
        box(228, 224, 120, 22, AMBER_L, AMBER, 1.3, 6), txt(288, 239, "① Enc(PK_L1, s1)", 10.5, AMBER, 800),
        '<line x1="364" y1="114" x2="438" y2="171" stroke="#D97706" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-amber)"/>',
        box(408, 112, 148, 22, AMBER_L, AMBER, 1.3, 6), txt(482, 127, "② Enc(PK_N5, s_root)", 10.5, AMBER, 800),

        # Nodes
        box(212, 74, 168, 46, TEAL_L, TEAL, 2.4, 9),
        txt(296, 94, "Root R3 · s_root", 13, TEAL, 800),
        txt(296, 111, "→ K_group = HKDF(s_root)", 11, NAVY, 600),

        box(96, 174, 148, 44, BLUE_L, BLUE, 2.2, 9),
        txt(170, 193, "N1 · s1 = HKDF(s0)", 12.5, BLUE, 800),
        txt(170, 210, "cov = {0, 1}", 11, NAVY, 600),

        box(348, 174, 152, 44, AMBER_L, AMBER, 2.2, 9),
        txt(424, 193, "N5 (Copath #2)", 12.5, AMBER, 800),
        txt(424, 210, "PK_N5 · cov = {2, 3}", 11, NAVY, 600),

        box(46, 272, 102, 42, BLUE, BLUE, 2, 8),
        txt(97, 290, "L0 (#0 ★)", 12.5, "#FFFFFF", 800),
        txt(97, 306, "sinh s0 mới", 10.5, "#DBEAFE", 600),

        box(190, 272, 112, 42, AMBER_L, AMBER, 2, 8),
        txt(246, 290, "L1 (Copath #1)", 12, AMBER, 800),
        txt(246, 306, "mở s1 → băm lên R3", 10, NAVY, 600),

        box(324, 274, 78, 38, "#FFFFFF", BORDER, 1.6, 8), txt(363, 298, "L2 (#2)", 12.5, SLATE, 700),
        box(446, 274, 78, 38, "#FFFFFF", BORDER, 1.6, 8), txt(485, 298, "L3 (#3)", 12.5, SLATE, 700),

        # Summary box inside left panel
        box(28, 330, 536, 66, "#FFFFFF", BLUE, 1.5, 9),
        txt(296, 353, "Chỉ cần 2 bản mã ML-KEM-512 (O(log N)) thay vì gửi riêng cho từng UAV:", 12.5, BLUE, 800),
        txt(296, 377, "• #1 giải mã s1 tại L1 rồi tự băm lên Root   ·   • #2, #3 cùng mở s_root tại N5!", 12, NAVY, 600),
    ])

    # Right panel: Partition Split (2 independent subtrees, cross-partition secrecy)
    right = "".join([
        box(600, 10, 568, 400, AMBER_L, AMBER, 2, 14),
        box(600, 10, 568, 38, AMBER, AMBER, 1, 12),
        txt(884, 35, "2. Tách Đàn Mất Sóng (> 4 s): Hai Phân Đàn Tự Xoay Khóa Độc Lập", 14.5, "#FFFFFF", 800),

        # Sub-box A (Partition A)
        box(614, 60, 258, 256, "#FFFFFF", BLUE, 1.8, 10),
        txt(743, 81, "Đàn A: {#0, #1}  (absent={2,3})", 12.5, BLUE, 800),
        # Tree A edges
        '<line x1="743" y1="126" x2="808" y2="156" stroke="#CBD5E1" stroke-width="1.8" stroke-dasharray="4,3"/>',
        '<line x1="808" y1="188" x2="782" y2="218" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',
        '<line x1="808" y1="188" x2="836" y2="218" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',
        '<line x1="650" y1="218" x2="672" y2="191" stroke="#2563EB" stroke-width="3" marker-end="url(#arr-blue)"/>',
        '<line x1="686" y1="156" x2="722" y2="128" stroke="#2563EB" stroke-width="3" marker-end="url(#arr-blue)"/>',
        '<line x1="690" y1="188" x2="710" y2="216" stroke="#D97706" stroke-width="2.2" stroke-dasharray="4,3" marker-end="url(#arr-amber)"/>',
        # Tree A nodes
        box(687, 94, 112, 32, BLUE_L, BLUE, 2, 7), txt(743, 115, "Root: Op_A", 12, BLUE, 800),
        box(628, 156, 102, 32, BLUE_L, BLUE, 1.8, 7), txt(679, 177, "N1' {0,1}", 11.5, BLUE, 700),
        box(758, 156, 100, 32, "#F1F5F9", BORDER, 1.4, 7, "4,3"), txt(808, 177, "N5 (bỏ qua)", 11, MUTED, 600),
        box(624, 218, 50, 30, BLUE, BLUE, 1.6, 6), txt(649, 238, "L0★", 11.5, "#FFFFFF", 800),
        box(684, 218, 52, 30, AMBER_L, AMBER, 1.8, 6), txt(710, 238, "L1 ✓", 11.5, AMBER, 800),
        box(760, 218, 44, 30, "#F8FAFC", BORDER, 1.2, 6, "3,3"), txt(782, 238, "L2", 11, MUTED, 600),
        box(814, 218, 44, 30, "#F8FAFC", BORDER, 1.2, 6, "3,3"), txt(836, 238, "L3", 11, MUTED, 600),
        txt(743, 274, "Chỉ mã hóa gửi L1 (0 bản mã cho B)", 11.5, BLUE, 700),
        txt(743, 296, "→ Sinh khóa riêng K_A cho Đàn A", 11.5, NAVY, 600),

        # RF split line in middle
        '<line x1="884" y1="64" x2="884" y2="314" stroke="#DC2626" stroke-width="2.4" stroke-dasharray="6,4"/>',

        # Sub-box B (Partition B)
        box(896, 60, 258, 256, "#FFFFFF", AMBER, 1.8, 10),
        txt(1025, 81, "Đàn B: {#2, #3}  (absent={0,1})", 12.5, AMBER, 800),
        # Tree B edges
        '<line x1="1025" y1="126" x2="960" y2="156" stroke="#CBD5E1" stroke-width="1.8" stroke-dasharray="4,3"/>',
        '<line x1="960" y1="188" x2="932" y2="218" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',
        '<line x1="960" y1="188" x2="986" y2="218" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',
        '<line x1="1058" y1="218" x2="1080" y2="191" stroke="#D97706" stroke-width="3" marker-end="url(#arr-amber)"/>',
        '<line x1="1082" y1="156" x2="1046" y2="128" stroke="#D97706" stroke-width="3" marker-end="url(#arr-amber)"/>',
        '<line x1="1098" y1="188" x2="1116" y2="216" stroke="#2563EB" stroke-width="2.2" stroke-dasharray="4,3" marker-end="url(#arr-blue)"/>',
        # Tree B nodes
        box(969, 94, 112, 32, AMBER_L, AMBER, 2, 7), txt(1025, 115, "Root: Op_B", 12, AMBER, 800),
        box(910, 156, 100, 32, "#F1F5F9", BORDER, 1.4, 7, "4,3"), txt(960, 177, "N1 (bỏ qua)", 11, MUTED, 600),
        box(1038, 156, 102, 32, AMBER_L, AMBER, 1.8, 7), txt(1089, 177, "N5' {2,3}", 11.5, AMBER, 700),
        box(910, 218, 44, 30, "#F8FAFC", BORDER, 1.2, 6, "3,3"), txt(932, 238, "L0", 11, MUTED, 600),
        box(964, 218, 44, 30, "#F8FAFC", BORDER, 1.2, 6, "3,3"), txt(986, 238, "L1", 11, MUTED, 600),
        box(1032, 218, 50, 30, AMBER, AMBER, 1.6, 6), txt(1057, 238, "L2★", 11.5, "#FFFFFF", 800),
        box(1092, 218, 52, 30, BLUE_L, BLUE, 1.8, 6), txt(1118, 238, "L3 ✓", 11.5, BLUE, 800),
        txt(1025, 274, "Chỉ mã hóa gửi L3 (0 bản mã cho A)", 11.5, AMBER, 700),
        txt(1025, 296, "→ Sinh khóa riêng K_B cho Đàn B", 11.5, NAVY, 600),

        # Summary box inside right panel
        box(614, 330, 540, 66, "#FFFFFF", RED, 1.5, 9),
        txt(884, 353, "Bí mật ngược chéo phân đàn (Cross-Partition Backward Secrecy):", 12.5, RED, 800),
        txt(884, 377, "Đàn A không hề có bản mã của Op_B → không đọc được tin M_B của B (và ngược lại)!", 12, NAVY, 600),
    ])

    bottom = (
        box(12, 424, 1156, 62, "#F8FAFC", NAVY, 1.6, 10) +
        txt(590, 449, "Tại sao tách đàn vẫn hoạt động mượt không cần GCS?", 13.5, NAVY, 800) +
        txt(590, 472, "Mỗi thao tác tự gán ID bằng mã băm OpId = SHA-256 (không dùng số epoch tuần tự) → hai nhánh không bao giờ va chạm khóa và sẵn sàng ghép lại!", 13, TEAL, 700)
    )

    svg = svg_wrap(1180, 496, left + right + bottom)
    return slide_shell(
        4, total, "01 · CÁCH BEEKEM HOẠT ĐỘNG (1/2)", BLUE,
        "Cách BeeKEM hoạt động (1/2): Cập nhật theo Đường đi & Tách Đàn",
        "Đóng gói ML-KEM-512 theo đường đi O(log N) — khi mất sóng, mỗi phân đàn tự xoay khóa riêng hoàn toàn độc lập",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 5: HOW BEEKEM WORKS (2/2) — CONFLICT TREE (CRDT) & 1-OP O(log N) MERGE
# =============================================================================
def slide_05(total: int) -> str:
    # Left panel: Reunion -> Conflict Tree (CRDT Convergence)
    left = "".join([
        box(12, 10, 520, 396, PURP_L, PURP, 2, 14),
        box(12, 10, 520, 38, PURP, PURP, 1, 12),
        txt(272, 35, "3. Hai Đàn Gặp Lại (BKB1/BKQ1) → Cây Xung Đột (CRDT)", 14.5, "#FFFFFF", 800),

        # Tree edges
        '<line x1="210" y1="132" x2="137" y2="168" stroke="#2563EB" stroke-width="2.2"/>',
        '<line x1="334" y1="132" x2="407" y2="168" stroke="#D97706" stroke-width="2.2"/>',
        '<line x1="137" y1="210" x2="87" y2="244" stroke="#2563EB" stroke-width="2"/>',
        '<line x1="137" y1="210" x2="183" y2="244" stroke="#2563EB" stroke-width="2"/>',
        '<line x1="407" y1="210" x2="361" y2="244" stroke="#D97706" stroke-width="2"/>',
        '<line x1="407" y1="210" x2="457" y2="244" stroke="#D97706" stroke-width="2"/>',

        # Conflict Root R3
        box(130, 64, 284, 68, RED_L, RED, 2.4, 10),
        txt(272, 85, "Root R3: Conflict Set V(R3) = 2 bản", 12.5, RED, 800),
        box(148, 96, 118, 26, BLUE_L, BLUE, 1.5, 6), txt(207, 113, "Op_A (0 B PQ)", 11, BLUE, 700),
        box(278, 96, 118, 26, AMBER_L, AMBER, 1.5, 6), txt(337, 113, "Op_B (0 B PQ)", 11, AMBER, 700),

        # Clean subtrees
        box(64, 168, 146, 42, BLUE_L, BLUE, 2, 8),
        txt(137, 186, "N1: |V|=1 (Sạch ✓)", 12, BLUE, 800),
        txt(137, 203, "Op_A · cov={0,1}", 11, NAVY, 600),

        box(334, 168, 146, 42, AMBER_L, AMBER, 2, 8),
        txt(407, 186, "N5: |V|=1 (Sạch ✓)", 12, AMBER, 800),
        txt(407, 203, "Op_B · cov={2,3}", 11, NAVY, 600),

        # Leaves
        box(56, 244, 62, 34, BLUE_L, BLUE, 1.6, 7), txt(87, 266, "L0 (#0)", 11.5, BLUE, 700),
        box(152, 244, 62, 34, BLUE_L, BLUE, 1.6, 7), txt(183, 266, "L1 (#1)", 11.5, BLUE, 700),
        box(330, 244, 62, 34, AMBER_L, AMBER, 1.6, 7), txt(361, 266, "L2 (#2)", 11.5, AMBER, 700),
        box(426, 244, 62, 34, AMBER_L, AMBER, 1.6, 7), txt(457, 266, "L3 (#3)", 11.5, AMBER, 700),

        # CRDT convergence summary box
        box(28, 294, 488, 96, "#FFFFFF", PURP, 1.6, 10),
        txt(272, 317, "✓ Hội tụ CRDT tuyệt đối — Không cần Server xếp thứ tự:", 12.5, PURP, 800),
        txt(272, 339, "• #0 nhận (Op_A → Op_B) và #2 nhận (Op_B → Op_A) đều ra 1 cây y hệt!", 11.8, NAVY, 600),
        txt(272, 360, "• Tập xung đột sắp theo OpId → mọi UAV có tree_hash khớp từng bit", 11.8, TEAL, 700),
        txt(272, 380, "• Nhánh kia gắn trạng thái NO_KEY → giữ nguyên bí mật tin cũ M_A, M_B", 11.8, RED, 700),
    ])

    # Center Big Merge Arrow
    mid = "".join([
        box(540, 128, 100, 56, TEAL, TEAL, 1, 10),
        txt(590, 148, "1 lệnh MERGE", 12, "#FFFFFF", 800),
        txt(590, 165, "Sponsor #0", 11, "#CCFBF1", 700),
        txt(590, 179, "[Op_A, Op_B]", 10, "#FFFFFF", 600),
        '<line x1="540" y1="204" x2="636" y2="204" stroke="#0D9488" stroke-width="4.5" marker-end="url(#arr-teal)"/>',
        txt(590, 224, "O(log N)", 12, TEAL, 800),
    ])

    # Right panel: After 1-Op Merge -> Clean Tree, Single Shared Key
    right = "".join([
        box(648, 10, 520, 396, TEAL_L, TEAL, 2, 14),
        box(648, 10, 520, 38, TEAL, TEAL, 1, 12),
        txt(908, 35, "4. Sau 1 Lệnh Merge: Xóa Sạch Xung Đột → 1 Khóa Chung", 14.5, "#FFFFFF", 800),

        # Grey tree edges
        '<line x1="772" y1="210" x2="830" y2="244" stroke="#94A3B8" stroke-width="2"/>',
        '<line x1="946" y1="122" x2="1044" y2="168" stroke="#94A3B8" stroke-width="2"/>',
        '<line x1="1044" y1="210" x2="994" y2="244" stroke="#94A3B8" stroke-width="2"/>',
        '<line x1="1044" y1="210" x2="1094" y2="244" stroke="#94A3B8" stroke-width="2"/>',

        # Direct Path bold TEAL arrows (L0 -> N1' -> R3')
        '<line x1="718" y1="244" x2="754" y2="213" stroke="#0D9488" stroke-width="3.6" marker-end="url(#arr-teal)"/>',
        '<line x1="794" y1="168" x2="862" y2="124" stroke="#0D9488" stroke-width="3.6" marker-end="url(#arr-teal)"/>',

        # 2 Copath ML-KEM-512 arrows (GREEN dashed)
        '<line x1="798" y1="210" x2="836" y2="241" stroke="#16A34A" stroke-width="2.5" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',
        box(822, 211, 86, 20, GREEN_L, GREEN, 1.3, 5), txt(865, 225, "① Enc(s1')", 10.5, GREEN, 800),
        '<line x1="984" y1="118" x2="1058" y2="164" stroke="#16A34A" stroke-width="2.5" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',
        box(1022, 114, 118, 22, GREEN_L, GREEN, 1.3, 6), txt(1081, 129, "② Enc(s_root')", 10.5, GREEN, 800),

        # Clean Root R3'
        box(778, 66, 260, 56, "#FFFFFF", TEAL, 2.5, 10),
        txt(908, 89, "Root R3': 1 phiên bản duy nhất ✓", 13, TEAL, 800),
        txt(908, 110, "Op_M → K_chung (0 Xung đột!)", 12, NAVY, 700),

        # Level 1 nodes
        box(702, 168, 140, 42, "#FFFFFF", TEAL, 2.2, 8),
        txt(772, 186, "N1' (Mới · s1')", 12, TEAL, 800),
        txt(772, 203, "cov = {0, 1}", 11, NAVY, 600),

        box(964, 168, 160, 42, GREEN_L, GREEN, 2.2, 8),
        txt(1044, 186, "N5: resolve() CHỌN ✓", 12, GREEN, 800),
        txt(1044, 203, "|V|=1 & cov={2,3} (cả #2,#3)", 10.5, NAVY, 600),

        # Leaves
        box(684, 244, 68, 34, TEAL, TEAL, 1.8, 7), txt(718, 266, "L0 (#0★)", 11.5, "#FFFFFF", 800),
        box(792, 244, 82, 34, GREEN_L, GREEN, 2, 7), txt(833, 266, "L1: CHỌN ✓", 11, GREEN, 800),
        box(964, 244, 60, 34, AMBER_L, AMBER, 1.5, 7), txt(994, 266, "L2 (#2)", 11.5, AMBER, 700),
        box(1064, 244, 60, 34, AMBER_L, AMBER, 1.5, 7), txt(1094, 266, "L3 (#3)", 11.5, AMBER, 700),

        # Merge results summary box
        box(664, 294, 488, 96, "#FFFFFF", TEAL, 1.6, 10),
        txt(908, 317, "✓ Hội tụ toàn đàn sau đúng 1 thao tác Merge (ESP32, N=8):", 12.5, TEAL, 800),
        txt(908, 339, "• Merge thường (dirty=0): Tier-1 (5,130 B · 22 mảnh · 425.0 ms)", 11.8, NAVY, 600),
        txt(908, 360, "• Merge sau Join/Ban (dirty=1): Tier-2 ML-DSA + xoay reunion_auth_key", 11.8, RED, 700),
        txt(908, 380, "• Cả 4 UAV dùng chung K_chung · Tin cũ M_A, M_B vẫn bí mật 100%!", 11.8, TEAL, 700),
    ])

    # Bottom Exact Subtree Resolution Rule
    formula = (
        box(12, 420, 1156, 66, "#F8FAFC", NAVY, 1.8, 10) +
        txt(590, 446, "Quy tắc Phân giải Chính xác — Exact Subtree Resolution  resolve(x, T):", 14, NAVY, 800) +
        txt(590, 471, "Chỉ chọn nút (x, v) khi |V(x)| = 1 VÀ v.covered_mask == T ∩ Sub(x) — nếu nút bị xung đột (|V|>1) hoặc lệch thành viên → tự chẻ xuống 2 con l(x), r(x)!", 13, TEAL, 700)
    )

    svg = svg_wrap(1180, 496, left + mid + right + formula)
    return slide_shell(
        5, total, "01 · CÁCH BEEKEM HOẠT ĐỘNG (2/2)", TEAL,
        "Cách BeeKEM hoạt động (2/2): Cây Xung Đột (CRDT) & Nhập Đàn 1 Thao Tác",
        "Mọi UAV tự dựng cùng một tree_hash giao hoán — chỉ 1 lệnh Merge O(log N) gom sạch xung đột mà vẫn bảo toàn bí mật ngược",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 6: GCS-FREE AUTONOMOUS SWARM OPERATION (TOPIC 2)
# =============================================================================
def slide_06(total: int) -> str:
    svg = svg_wrap(1180, 495, "".join([
        # Top banner: NO GCS
        box(330, 8, 520, 44, RED_L, RED, 1.8, 22),
        txt(590, 36, "ZERO GCS · ZERO AP · ZERO SERVER — MỌI UAV TỰ TRỊ NGANG HÀNG", 14.5, RED, 800),

        # 5-node visual state machine cycle
        # Node 1: Discovery Beacon
        box(24, 86, 240, 148, BLUE_L, BLUE, 2.2, 14),
        txt(144, 114, "① Khám phá (1 Hz)", 16, BLUE, 800),
        txt(144, 140, "Phát BKB1 (100–148 B)", 13, NAVY, 700),
        txt(144, 162, "Ed25519 + 4 B HMAC (wgid)", 12.2, SLATE, 600),
        txt(144, 184, "Mang: heads[], active_mask,", 12, SLATE, 600),
        txt(144, 204, "revoked_mask, lamport", 12, SLATE, 600),

        # Arrow 1 -> 2
        '<line x1="266" y1="160" x2="318" y2="160" stroke="#D97706" stroke-width="3" marker-end="url(#arr-amber)"/>',
        txt(292, 148, "> 4 s", 12, AMBER, 800),

        # Node 2: Partition Split Detection
        box(326, 86, 250, 148, AMBER_L, AMBER, 2.2, 14),
        txt(451, 114, "② Tự Phát Hiện Tách Đàn", 16, AMBER, 800),
        txt(451, 140, "Đồng đội im lặng > 4,000 ms", 13, NAVY, 700),
        txt(451, 162, "Đánh dấu vào absent_mask", 12.5, SLATE, 600),
        txt(451, 186, "Tự bầu Sponsor: ID nhỏ nhất", 12.5, AMBER, 700),
        txt(451, 208, "Phát Auto-Split (2× Jitter)", 12.5, NAVY, 700),

        # Arrow 2 -> 3
        '<line x1="578" y1="160" x2="630" y2="160" stroke="#7C3AED" stroke-width="3" marker-end="url(#arr-purp)"/>',
        txt(604, 148, "Gặp lại", 12, PURP, 800),

        # Node 3: RSSI Hysteresis
        box(638, 86, 250, 148, PURP_L, PURP, 2.2, 14),
        txt(763, 114, "③ Lọc Trễ RSSI Chống Nhiễu", 16, PURP, 800),
        txt(763, 140, "Đo RSSI qua Promiscuous Hook", 13, NAVY, 700),
        txt(763, 164, "EMA 3/4 ≥ -82 dBm × 3 lần", 13, PURP, 700),
        txt(763, 188, "Tránh tách/nhập chập chờn", 12.5, SLATE, 600),
        txt(763, 208, "(multipath flapping)", 12, MUTED, 600),

        # Arrow 3 -> 4
        '<line x1="890" y1="160" x2="942" y2="160" stroke="#0D9488" stroke-width="3" marker-end="url(#arr-teal)"/>',
        txt(916, 148, "Head lạ", 12, TEAL, 800),

        # Node 4: BKQ1 Sync + Jittered Auto-Merge
        box(950, 86, 212, 148, TEAL_L, TEAL, 2.2, 14),
        txt(1056, 114, "④ Kéo Op & Merge", 16, TEAL, 800),
        txt(1056, 140, "BKQ1 (28 B+HMAC) kéo op", 12.2, NAVY, 700),
        txt(1056, 162, "Phát hiện num_heads > 1", 12.5, SLATE, 600),
        txt(1056, 186, "Sponsor trễ 40–100 ms", 12.5, TEAL, 700),
        txt(1056, 208, "Phát 1 lệnh Auto-Merge!", 12.5, NAVY, 700),

        # Bottom Visual: Distributed Sponsor Election & Anti-Collision Timeline
        box(24, 266, 1138, 214, BG_SOFT, BORDER, 1.8, 14),
        txt(593, 296, "Cơ chế Bầu Sponsor Phi Tập Trung & Chống Đụng Độ Broadcast (Không Cần Trọng Tài)", 16, NAVY, 800),

        # Left visual: Sponsor election
        box(48, 316, 480, 144, "#FFFFFF", BLUE, 1.6, 10),
        txt(288, 340, "Tự bầu Sponsor tất định theo ID nhỏ nhất đang online", 13.5, BLUE, 700),
        drone_icon(112, 388, TEAL, "#0"),
        box(76, 424, 72, 24, TEAL_L, TEAL, 1.4, 6), txt(112, 440, "Sponsor", 11.5, TEAL, 800),
        drone_icon(230, 388, BLUE, "#1"),
        box(188, 424, 84, 24, BG_SOFT, BORDER, 1.2, 6), txt(230, 440, "Dự phòng", 11.5, SLATE, 600),
        drone_icon(348, 388, RED, "X#2"),
        box(308, 424, 80, 24, RED_L, RED, 1.2, 6), txt(348, 440, "Bị ban", 11.5, RED, 700),
        drone_icon(466, 388, MUTED, "#3"),
        box(426, 424, 80, 24, BG_SOFT, BORDER, 1.2, 6), txt(466, 440, "Vắng mặt", 11.5, MUTED, 600),

        # Right visual: Jittered Backoff Timeline
        box(556, 316, 582, 144, "#FFFFFF", TEAL, 1.6, 10),
        txt(847, 340, "Lịch phát Merge có Jitter tránh 2 UAV phát đè sóng nhau", 13.5, TEAL, 700),
        # Time axis
        '<line x1="590" y1="436" x2="1115" y2="436" stroke="#64748B" stroke-width="2" marker-end="url(#arr-navy)"/>',
        txt(590, 452, "t = 0 ms", 11, MUTED, 600),
        txt(735, 452, "40–100 ms", 11, TEAL, 700),
        txt(965, 452, "450–700 ms", 11, AMBER, 700),
        # Sponsor bar
        box(655, 358, 160, 32, TEAL, TEAL, 1, 6),
        txt(735, 379, "Sponsor #0 phát Merge", 12, "#FFFFFF", 700),
        # Backup bar cancelled
        box(865, 398, 224, 30, AMBER_L, AMBER, 1.5, 6),
        txt(977, 418, "Dự phòng #1 thấy 1 head → Hủy!", 11.5, AMBER, 700),
        '<line x1="818" y1="374" x2="862" y2="412" stroke="#0D9488" stroke-width="2" stroke-dasharray="4,3" marker-end="url(#arr-teal)"/>',
    ]))
    return slide_shell(
        6, total, "02 · TỰ TRỊ KHÔNG CẦN GCS", AMBER,
        "Cách các UAV tự vận hành, tách đàn & nhập đàn không cần GCS",
        "Vòng lặp tự trị bằng beacon 1 Hz, lọc trễ RSSI EMA, tự bầu sponsor tất định và backoff chống va chạm",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 7: WI-FI & ESP-NOW COMMUNICATION + 250-B CHUNKING + BKN1 NACK (TOPIC 3A)
# =============================================================================
def slide_07(total: int) -> str:
    svg = svg_wrap(1180, 496, "".join([
        # Top half: 2 transport modes side by side
        # Left: Wi-Fi UDP HIL
        box(12, 10, 560, 206, BG_SOFT, BLUE, 1.8, 12),
        box(12, 10, 560, 36, BLUE, BLUE, 1, 10),
        txt(292, 34, "Chế độ 1: Wi-Fi UDP HIL (esp32dev — Testbench đo đạc)", 15, "#FFFFFF", 700),
        drone_icon(92, 120, BLUE, "ESP"),
        box(228, 86, 128, 66, "#FFFFFF", BLUE, 1.8, 10),
        txt(292, 114, "Wi-Fi AP", 14, BLUE, 700),
        txt(292, 134, "2.4 GHz · IP/UDP", 11.5, SLATE, 600),
        box(426, 86, 124, 66, "#FFFFFF", NAVY, 1.8, 10),
        txt(488, 114, "Rust Swarm", 14, NAVY, 700),
        txt(488, 134, "Mô phỏng N UAV", 11.5, SLATE, 600),
        '<line x1="128" y1="118" x2="224" y2="118" stroke="#2563EB" stroke-width="2.5" marker-end="url(#arr-blue)" marker-start="url(#arr-blue)"/>',
        '<line x1="360" y1="118" x2="422" y2="118" stroke="#2563EB" stroke-width="2.5" marker-end="url(#arr-blue)" marker-start="url(#arr-blue)"/>',
        box(42, 170, 500, 32, BLUE_L, BLUE, 1.2, 6),
        txt(292, 191, "Ép cắt mảnh ≤ 250 B y hệt ESP-NOW · Dùng đo latency & bơm lỗi rơi gói", 12, BLUE, 700),

        # Right: Native ESP-NOW L2 Broadcast
        box(608, 10, 560, 206, TEAL_L, TEAL, 2, 12),
        box(608, 10, 560, 36, TEAL, TEAL, 1, 10),
        txt(888, 34, "Chế độ 2: ESP-NOW Broadcast (esp32dev_espnow — Bay thật)", 15, "#FFFFFF", 700),
        # Broadcast mesh of 4 drones with waves
        '<circle cx="888" cy="116" r="66" fill="none" stroke="#0D9488" stroke-width="1.8" stroke-dasharray="5,4"/>',
        '<circle cx="888" cy="116" r="34" fill="none" stroke="#0D9488" stroke-width="1.5" stroke-dasharray="3,3"/>',
        drone_icon(888, 116, TEAL, "#0"),
        drone_icon(712, 96, BLUE, "#1"),
        drone_icon(1062, 96, BLUE, "#2"),
        drone_icon(712, 152, PURP, "#3"),
        drone_icon(1062, 152, PURP, "#4"),
        '<line x1="846" y1="108" x2="746" y2="98" stroke="#0D9488" stroke-width="2.2" marker-end="url(#arr-teal)"/>',
        '<line x1="930" y1="108" x2="1028" y2="98" stroke="#0D9488" stroke-width="2.2" marker-end="url(#arr-teal)"/>',
        '<line x1="846" y1="126" x2="746" y2="148" stroke="#0D9488" stroke-width="2.2" marker-end="url(#arr-teal)"/>',
        '<line x1="930" y1="126" x2="1028" y2="148" stroke="#0D9488" stroke-width="2.2" marker-end="url(#arr-teal)"/>',
        box(638, 170, 500, 32, "#FFFFFF", TEAL, 1.2, 6),
        txt(888, 191, "802.11 Vendor Action Frame · FF:FF:FF:FF:FF:FF · 0 AP · 0 IP · MTU 250 B", 12, TEAL, 700),

        # Bottom half: 250-B Authenticated "SC" Chunker + 2-slot LRU + 20-B BKN1 Selective NACK
        box(12, 234, 1156, 250, "#FFFFFF", NAVY, 1.8, 14),
        txt(590, 264, "Truyền Gói Điều Khiển PQC (4.3–8.9 KB) qua Cổng wire_gid/HMAC & Khung 250 B", 16.5, NAVY, 800),

        # Step A: Big BKO1
        box(32, 286, 176, 86, PURP_L, PURP, 1.8, 10),
        txt(120, 314, "Gói BKO1 lớn", 14, PURP, 700),
        txt(120, 336, "Tier-1: 4.3–5.1 KB", 12, NAVY, 600),
        txt(120, 356, "Tier-2: 8.3–8.9 KB", 12, RED, 700),

        '<line x1="210" y1="329" x2="252" y2="329" stroke="#0F172A" stroke-width="2.5" marker-end="url(#arr-navy)"/>',

        # Step B: 12-B Authenticated "SC" Chunks
        box(258, 282, 344, 94, BG_SOFT, BLUE, 1.8, 10),
        txt(430, 304, "Cắt mảnh \"SC\" 12 B (≤ 64 mảnh = 15.2 KB)", 12.8, BLUE, 700),
        # Mini chunk bar (6 fields across x=266..592)
        box(266, 316, 36, 34, BLUE_L, BLUE, 1.4, 5), txt(284, 337, "\"SC\"", 10.5, BLUE, 700),
        box(304, 316, 40, 34, PURP_L, PURP, 1.4, 5), txt(324, 337, "wgid", 10.5, PURP, 800),
        box(346, 316, 48, 34, BLUE_L, BLUE, 1.4, 5), txt(370, 337, "idx/tot", 9.8, NAVY, 600),
        box(396, 316, 34, 34, PURP_L, PURP, 1.4, 5), txt(413, 337, "tag", 10.5, PURP, 700),
        box(432, 316, 56, 34, RED_L, RED, 1.6, 5), txt(460, 337, "HMAC 4B", 9.8, RED, 800),
        box(490, 316, 102, 34, AMBER_L, AMBER, 1.4, 5), txt(541, 337, "Payload ≤238B", 10.5, AMBER, 700),
        txt(430, 368, "2-slot LRU · Cổng HMAC 2^-48 · 2× Jitter", 11.2, TEAL, 700),

        '<line x1="604" y1="329" x2="646" y2="329" stroke="#DC2626" stroke-width="2.5" marker-end="url(#arr-red)"/>',
        txt(625, 317, "Rơi!", 11.5, RED, 800),

        # Step C: BKN1 20-B Authenticated Selective NACK!
        box(652, 282, 496, 94, RED_L, RED, 1.8, 10),
        txt(900, 304, "Phục hồi chọn lọc BKN1 (20 B + 4 B HMAC) sau 120 ms", 13.2, RED, 700),
        # Chunk receipt visual
        box(670, 316, 46, 32, GREEN_L, GREEN, 1.4, 5), txt(693, 337, "#0 ✓", 11, GREEN, 700),
        box(720, 316, 46, 32, GREEN_L, GREEN, 1.4, 5), txt(743, 337, "#1 ✓", 11, GREEN, 700),
        box(770, 316, 46, 32, "#FEE2E2", RED, 1.8, 5), txt(793, 337, "#2 ✗", 11, RED, 800),
        box(820, 316, 46, 32, GREEN_L, GREEN, 1.4, 5), txt(843, 337, "#3 ✓", 11, GREEN, 700),
        box(870, 316, 46, 32, "#FEE2E2", RED, 1.8, 5), txt(893, 337, "#4 ✗", 11, RED, 800),
        txt(934, 337, "...", 14, MUTED, 700),
        box(954, 316, 178, 32, "#FFFFFF", RED, 1.5, 5), txt(1043, 337, "bitmap 64-bit: chỉ gửi #2,#4", 11, RED, 700),
        txt(900, 368, "Giảm 85.7% tải sóng (5/35 mảnh) · Chặn khuếch đại đàn lạ!", 11.8, NAVY, 700),

        # Bottom summary note: Wi-Fi Radio TRNG & ESP32-C3 TX Power
        box(32, 396, 1116, 72, TEAL_L, TEAL, 1.5, 10),
        txt(590, 424, "Lưu ý phần cứng sóng RF 2.4 GHz: Giữ WiFi.setSleep(false) & giới hạn 8.5 dBm cho ESP32-C3 Mini!", 14, TEAL, 800),
        txt(590, 449, "Giữ RF thức giúp nguồn TRNG esp_random() + RX ESP-NOW ổn định; ESP32-C3 SuperMini cần 8.5 dBm tránh sụt áp LDO khi phát gói không ACK.", 12.8, NAVY, 600),
    ]))
    return slide_shell(
        7, total, "03 · GIAO TIẾP WI-FI & ESP-NOW", BLUE,
        "Cách các UAV giao tiếp qua sóng Wi-Fi 2.4 GHz & ESP-NOW",
        "Khung 802.11 broadcast không cần AP, phân mảnh 12-B \"SC\" có cổng wire_gid/HMAC, 2-slot LRU & BKN1 20 B",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 8: DATA PLANE — GROUP SMEP-BK MAVLINK V2 OVER WI-FI/ESP-NOW (TOPIC 3B)
# =============================================================================
def slide_08(total: int) -> str:
    svg = svg_wrap(1180, 496, "".join([
        # Top: Packet Anatomy
        box(12, 12, 1156, 190, BG_SOFT, NAVY, 1.8, 14),
        txt(590, 40, "Khung Dữ Liệu Bay Realtime: Group SMEP-BK (N + 47 B tổng · Gọn trong 1 khung ≤ 250 B!)", 16.5, NAVY, 800),
        # Frame fields
        box(28, 60, 56, 62, BLUE_L, BLUE, 1.8, 6), txt(56, 86, "STX*", 12.5, BLUE, 700), txt(56, 108, "1 B", 11, SLATE, 600),
        box(88, 60, 52, 62, "#F1F5F9", BORDER, 1.5, 6), txt(114, 86, "LEN", 12, SLATE, 700), txt(114, 108, "1 B", 11, MUTED, 600),
        box(144, 60, 96, 62, BLUE_L, BLUE, 1.8, 6), txt(192, 86, "INC..COMP*", 12, BLUE, 700), txt(192, 108, "5 B", 11, SLATE, 600),
        box(244, 60, 92, 62, "#F1F5F9", BORDER, 1.5, 6), txt(290, 86, "0x00FE00", 11.5, SLATE, 700), txt(290, 108, "Outer 3 B", 10.5, MUTED, 600),
        # H_BK 16 B highlighted in TEAL (obf_gid obfuscates static group_id per OpId at +0 B)
        box(340, 60, 62, 62, TEAL_L, TEAL, 2, 6), txt(371, 86, "obf_gid*", 10.8, TEAL, 800), txt(371, 108, "2 B (ẩn)", 9.8, SLATE, 600),
        box(406, 60, 106, 62, PURP_L, PURP, 2.2, 6), txt(459, 84, "key_id*", 12.5, PURP, 800), txt(459, 106, "OpId[0..4] 4 B", 10.2, PURP, 700),
        box(516, 60, 50, 62, TEAL_L, TEAL, 2, 6), txt(541, 86, "f|c*", 12, TEAL, 700), txt(541, 108, "1 B", 11, SLATE, 600),
        box(570, 60, 54, 62, TEAL_L, TEAL, 2, 6), txt(597, 86, "leaf*", 12, TEAL, 700), txt(597, 108, "1 B", 11, SLATE, 600),
        box(628, 60, 92, 62, TEAL_L, TEAL, 2, 6), txt(674, 86, "Counter C*", 12, TEAL, 700), txt(674, 108, "8 B BE", 11, SLATE, 600),
        # Ciphertext + Tag + CRC
        box(724, 60, 266, 62, AMBER_L, AMBER, 2, 6), txt(857, 84, "ChaCha20 Ciphertext", 13.5, AMBER, 800), txt(857, 108, "InnerMsgID(3 B) || MAVLink Payload(N B)", 11, NAVY, 600),
        box(994, 60, 96, 62, RED_L, RED, 2, 6), txt(1042, 84, "Poly1305", 12.5, RED, 800), txt(1042, 108, "Tag 16 B", 11, RED, 600),
        box(1094, 60, 58, 62, "#F1F5F9", BORDER, 1.5, 6), txt(1123, 86, "CRC", 12, SLATE, 700), txt(1123, 108, "2 B", 11, MUTED, 600),

        # AAD & Nonce formula strip
        box(28, 138, 560, 46, "#FFFFFF", BLUE, 1.4, 8),
        txt(308, 166, "*AAD 22 B = STX(1) || INC..COMP(5) || H_BK(16 B)  (trừ LEN & Outer ID)", 12.5, BLUE, 700),
        box(602, 138, 550, 46, "#FFFFFF", TEAL, 1.4, 8),
        txt(877, 166, "Nonce 96-bit = KeySalt(3 B) || sender_leaf(1 B) || Counter C(8 B)", 12.5, TEAL, 700),

        # Bottom Left: 4-Slot Causal Key Ring (Why no epoch collision!)
        box(12, 224, 570, 258, "#FFFFFF", PURP, 2, 14),
        box(12, 224, 570, 38, PURP, PURP, 1, 12),
        txt(297, 249, "Vòng 4 Khe Khóa Nhân Quả (KeySlot32[0..3]) — Giải mã 0-RTT", 15, "#FFFFFF", 700),
        # 4 slots
        box(36, 282, 120, 80, BLUE_L, BLUE, 1.8, 10), txt(96, 308, "Slot 0", 13, BLUE, 700), txt(96, 330, "key_id: A1F2", 11.5, NAVY, 600), txt(96, 350, "(Nhánh A)", 11, BLUE, 600),
        box(170, 282, 120, 80, AMBER_L, AMBER, 1.8, 10), txt(230, 308, "Slot 1", 13, AMBER, 700), txt(230, 330, "key_id: 9C04", 11.5, NAVY, 600), txt(230, 350, "(Nhánh B)", 11, AMBER, 600),
        box(304, 282, 120, 80, TEAL_L, TEAL, 2.2, 10), txt(364, 308, "Slot 2 ★", 13, TEAL, 800), txt(364, 330, "key_id: 7E8B", 11.5, NAVY, 700), txt(364, 350, "(Đang TX)", 11, TEAL, 700),
        box(438, 282, 120, 80, BG_SOFT, BORDER, 1.5, 10), txt(498, 308, "Slot 3", 13, MUTED, 700), txt(498, 330, "key_id: 003D", 11.5, MUTED, 600), txt(498, 350, "(Gốc cũ)", 11, MUTED, 600),
        txt(297, 398, "Ẩn group_id tĩnh theo từng OpId (obf_gid, +0 B) · Không đụng epoch!", 12.8, NAVY, 700),
        txt(297, 424, "Gói bay chậm trong lúc đang Merge vẫn giải mã 0-RTT tức thì", 13, SLATE, 600),
        txt(297, 452, "Xóa trắng khóa cũ bằng zeroize (0-op PCS) ngay khi có lệnh Ban!", 13, RED, 700),

        # Bottom Right: Anti-Replay & Speed
        box(606, 224, 562, 258, "#FFFFFF", TEAL, 2, 14),
        box(606, 224, 562, 38, TEAL, TEAL, 1, 12),
        txt(887, 249, "Chống Phát Lại Sau AEAD & Tốc Độ Bay 50 Hz", 15.5, "#FFFFFF", 700),
        # 3-step pipeline
        box(632, 284, 150, 74, BLUE_L, BLUE, 1.6, 10), txt(707, 314, "1. Đọc cửa sổ", 13, BLUE, 700), txt(707, 336, "RFC 6479 (Read-only)", 11, SLATE, 600),
        '<line x1="784" y1="321" x2="812" y2="321" stroke="#0F172A" stroke-width="2.5" marker-end="url(#arr-navy)"/>',
        box(816, 284, 146, 74, AMBER_L, AMBER, 1.8, 10), txt(889, 314, "2. Xác thực Tag", 13, AMBER, 800), txt(889, 336, "Poly1305 128-bit", 11, NAVY, 600),
        '<line x1="964" y1="321" x2="992" y2="321" stroke="#0D9488" stroke-width="2.5" marker-end="url(#arr-teal)"/>',
        box(996, 284, 148, 74, GREEN_L, GREEN, 1.8, 10), txt(1070, 314, "3. Commit 64-bit", 13, GREEN, 800), txt(1070, 336, "Chống trượt giả!", 11, GREEN, 700),

        # Speed highlight card
        box(626, 380, 524, 82, TEAL_L, TEAL, 1.8, 10),
        txt(888, 410, "ESP32: 40.3 µs (12,318 pkt/s)  ·  ESP32-C3: 53.5 µs (9,245 pkt/s)", 13.5, TEAL, 800),
        txt(888, 438, "Gấp 1.95×–2.57× HW AES-GCM (82.3 / 144.0 µs) · >180× vòng bay 50 Hz!", 11.8, NAVY, 600),
    ]))
    return slide_shell(
        8, total, "03 · TẦNG DỮ LIỆU MAVLINK", TEAL,
        "Group SMEP-BK: Truyền MAVLink v2 An Toàn 0-RTT Trong 1 Khung 250 B",
        "Đánh khóa theo OpId[0..4] tránh va chạm phân đàn, bảo vệ chống phát lại sau AEAD, kháng lượng tử Grover 256-bit",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 9: POST-QUANTUM DUAL-TIER ARCHITECTURE FOR MESSAGE & CONTROL (TOPIC 4A)
# =============================================================================
def slide_09(total: int) -> str:
    svg = svg_wrap(1180, 496, "".join([
        # Top: Data Plane PQ
        box(12, 10, 1156, 86, GREEN_L, GREEN, 2, 12),
        shield_icon(62, 53, GREEN, "256b"),
        txt(116, 42, "TẦNG BẢN TIN DỮ LIỆU (MAVLink Group SMEP-BK)", 15.5, GREEN, 800, "start"),
        txt(116, 68, "ChaCha20-Poly1305 khóa 256-bit → Tự kháng tìm kiếm lượng tử Grover (128-bit quantum security) · 1 khung duy nhất (0 mảnh phụ)", 13.5, NAVY, 600, "start"),

        # Middle: Control Plane Hybrid Rationale (Defense-in-Depth "AND")
        box(12, 114, 1156, 102, BLUE_L, BLUE, 2, 12),
        shield_icon(62, 165, BLUE, "AND"),
        txt(116, 143, "TẠI SAO DÙNG LAI CỔ ĐIỂN + PQC (X25519+ML-KEM-512 & Ed25519+ML-DSA-44)?", 15, BLUE, 800, "start"),
        txt(116, 169, "① Chống máy tính lượng tử (Shor) lật ngược pubkey → privkey (chặn giải mã HNDL & giả mạo danh tính UAV)", 13, NAVY, 700, "start"),
        txt(116, 195, "② Phòng rủi ro hệ mật PQC mới chưa đủ thời gian kiểm chứng: nếu lattice bị phá, cổ điển vẫn bảo vệ 128-bit!", 13, TEAL, 700, "start"),

        # Bottom: Dual-Tier PQ Authentication (The Core Innovation!)
        box(12, 232, 1156, 252, BG_SOFT, NAVY, 2, 14),
        txt(590, 260, "XÁC THỰC HAI TẦNG THÍCH ỨNG RỦI RO (PQ-DualTier) — Tiết Kiệm Khung 250 B Mà Vẫn Khóa Chặt", 15, NAVY, 800),

        # Left Tier 1
        box(32, 280, 520, 186, TEAL_L, TEAL, 2.2, 12),
        box(32, 280, 520, 36, TEAL, TEAL, 1, 10),
        txt(292, 304, "TẦNG 1 (NHẸ): Ed25519 + 32-B PQ-HMAC", 15, "#FFFFFF", 800),
        txt(292, 338, "Dùng cho: Cập nhật khóa · Tách đàn · Nhập đàn bình thường", 13, NAVY, 700),
        box(58, 354, 468, 42, "#FFFFFF", TEAL, 1.5, 8),
        txt(292, 380, "reunion_auth_key = HKDF(root_secret_PQ) → HMAC 32 B", 13, TEAL, 700),
        txt(292, 422, "Split N=8: 4,308 B (19 ch)  |  Merge N=8: 5,130 B (22 ch)", 13, NAVY, 700),
        txt(292, 448, "✓ +0 mảnh ESP-NOW · Cắt root mlkem_ek (-800 B) + share X25519", 12, TEAL, 700),

        # Center escalation arrow
        '<line x1="556" y1="358" x2="620" y2="358" stroke="#DC2626" stroke-width="3" marker-end="url(#arr-red)"/>',
        txt(588, 344, "Join/Ban", 11.5, RED, 800),
        '<line x1="620" y1="402" x2="556" y2="402" stroke="#0D9488" stroke-width="3" marker-end="url(#arr-teal)"/>',
        txt(588, 422, "Hội tụ", 11.5, TEAL, 800),

        # Right Tier 2
        box(626, 280, 522, 186, RED_L, RED, 2.2, 12),
        box(626, 280, 522, 36, RED, RED, 1, 10),
        txt(887, 304, "TẦNG 2 (LAI AND): Ed25519 + 2,420-B ML-DSA-44", 14.5, "#FFFFFF", 800),
        txt(887, 338, "Bắt buộc cho: Leave/Ban · Dynamic Join · Post-Change Merge", 13, NAVY, 700),
        box(652, 354, 470, 42, "#FFFFFF", RED, 1.5, 8),
        txt(887, 380, "Chống hạ cấp theo cấu trúc DAG (parents>1 || conflicted)", 12.5, RED, 700),
        txt(887, 422, "Leave N=8: 8,308 B (35 ch)  |  Join N=8: 8,873 B (38 ch)", 13, NAVY, 700),
        txt(887, 448, "✓ Phải phá ĐỒNG THỜI cả Ed25519 lẫn ML-DSA-44 mới giả được!", 12, RED, 700),
    ]))
    return slide_shell(
        9, total, "04 · CHỐNG LƯỢNG TỬ HAI TẦNG", PURP,
        "Cách PQ-BeeKEM chống lượng tử cho cả Bản tin dữ liệu & Gói điều khiển",
        "Không ký ML-DSA-44 tràn lan — chỉ trả giá +2,420 B đúng lúc đổi thành viên trọng yếu (Join / Ban / Post-Change Merge)",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 10: DYNAMIC MID-FLIGHT JOIN — 8-LEAF BINARY TREE EXPLANATION (TOPIC 4B)
# =============================================================================
def slide_10(total: int) -> str:
    # 8 leaf centers uniformly spaced across left tree panel (12..728)
    lx = [66, 152, 238, 324, 410, 496, 582, 668]
    # Parent centers: N1=109, N5=281, N9=453, N13=625; N3=195, N11=539; R7=367

    tree_left = "".join([
        box(12, 10, 716, 474, BG_SOFT, PURP, 2, 14),
        box(12, 10, 716, 38, PURP, PURP, 1, 12),
        txt(370, 35, "Cây 8 Lá Khi Thêm UAV #4: Lắp Khe Trống L4 & Xoay Đường Đi (OP_FLAG_JOIN)", 14.5, "#FFFFFF", 800),

        # Background grey/dashed edges for unused/passive subtrees
        '<line x1="281" y1="258" x2="238" y2="302" stroke="#94A3B8" stroke-width="1.8"/>',
        '<line x1="281" y1="258" x2="324" y2="302" stroke="#94A3B8" stroke-width="1.8"/>',
        '<line x1="453" y1="258" x2="496" y2="302" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',
        '<line x1="539" y1="178" x2="625" y2="218" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',
        '<line x1="625" y1="258" x2="582" y2="302" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',
        '<line x1="625" y1="258" x2="668" y2="302" stroke="#CBD5E1" stroke-width="1.6" stroke-dasharray="4,3"/>',

        # Direct Path bold BLUE arrows upward: L0 -> N1' -> N3' -> R7'
        '<line x1="66" y1="302" x2="96" y2="261" stroke="#2563EB" stroke-width="3.4" marker-end="url(#arr-blue)"/>',
        '<line x1="126" y1="218" x2="176" y2="181" stroke="#2563EB" stroke-width="3.4" marker-end="url(#arr-blue)"/>',
        '<line x1="226" y1="138" x2="318" y2="108" stroke="#2563EB" stroke-width="3.4" marker-end="url(#arr-blue)"/>',

        # Copath ML-KEM-512 encryption arrows:
        # 1) N1' -> L1 (GREEN dashed)
        '<line x1="124" y1="258" x2="148" y2="299" stroke="#16A34A" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',
        # 2) N3' -> N5 (GREEN dashed)
        '<line x1="222" y1="178" x2="266" y2="215" stroke="#16A34A" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',
        # 3) R7' -> N11 -> N9 -> L4 (PURPLE dashed resolve traversal straight to new leaf L4!)
        '<line x1="422" y1="106" x2="518" y2="136" stroke="#7C3AED" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-purp)"/>',
        '<line x1="518" y1="178" x2="466" y2="215" stroke="#7C3AED" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-purp)"/>',
        '<line x1="438" y1="258" x2="414" y2="299" stroke="#7C3AED" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-purp)"/>',

        # Root R7'
        box(235, 62, 264, 44, TEAL_L, TEAL, 2.5, 9),
        txt(367, 81, "Root R7' · s_root' → K_mới", 13, TEAL, 800),
        txt(367, 98, "T = {0,1,2,3} → {0,1,2,3,4} · dirty = 1", 11, NAVY, 600),

        # Level 1: N3' & N11
        box(125, 138, 140, 40, BLUE_L, BLUE, 2.2, 8),
        txt(195, 156, "N3' (s3' mới)", 12, BLUE, 800),
        txt(195, 172, "cov = {0,1,2,3}", 10.5, NAVY, 600),

        box(457, 138, 164, 40, "#FFFFFF", PURP, 2, 8, "5,3"),
        txt(539, 156, "N11 (trống → chẻ ↓)", 12, PURP, 800),
        txt(539, 172, "resolve(N11) đi xuống L4", 10.5, SLATE, 600),

        # Level 2: N1', N5, N9, N13
        box(49, 218, 120, 40, BLUE_L, BLUE, 2.2, 8),
        txt(109, 236, "N1' (s1' mới)", 12, BLUE, 800),
        txt(109, 252, "cov = {0, 1}", 10.5, NAVY, 600),

        box(217, 218, 128, 40, GREEN_L, GREEN, 2.2, 8),
        txt(281, 236, "N5 · ② Enc(s3')", 12, GREEN, 800),
        txt(281, 252, "1 bản mã cho #2,#3", 10.5, NAVY, 600),

        box(389, 218, 128, 40, "#FFFFFF", PURP, 2, 8, "5,3"),
        txt(453, 236, "N9 (trống → chẻ ↓)", 11.5, PURP, 800),
        txt(453, 252, "chỉ có #4 ở L4", 10.5, SLATE, 600),

        box(565, 218, 120, 40, "#F1F5F9", BORDER, 1.4, 8, "4,3"),
        txt(625, 236, "N13 (trống)", 11.5, MUTED, 700),
        txt(625, 252, "0 B RAM", 10.5, MUTED, 600),

        # Level 3: 8 Leaves L0..L7
        box(lx[0] - 37, 302, 74, 46, BLUE, BLUE, 2, 7),
        txt(lx[0], 322, "L0 (#0★)", 11.5, "#FFFFFF", 800), txt(lx[0], 339, "Sponsor", 10, "#DBEAFE", 600),

        box(lx[1] - 37, 302, 74, 46, GREEN_L, GREEN, 2.2, 7),
        txt(lx[1], 322, "L1 (#1)", 11.5, GREEN, 800), txt(lx[1], 339, "① Enc(s1')", 10, NAVY, 700),

        box(lx[2] - 37, 302, 74, 46, BLUE_L, BLUE, 1.6, 7),
        txt(lx[2], 322, "L2 (#2)", 11.5, BLUE, 700), txt(lx[2], 339, "đang bay", 10, SLATE, 600),

        box(lx[3] - 37, 302, 74, 46, BLUE_L, BLUE, 1.6, 7),
        txt(lx[3], 322, "L3 (#3)", 11.5, BLUE, 700), txt(lx[3], 339, "đang bay", 10, SLATE, 600),

        box(lx[4] - 37, 302, 74, 46, PURP, PURP, 2.4, 7),
        txt(lx[4], 322, "L4 (+#4)", 11.5, "#FFFFFF", 800), txt(lx[4], 339, "③ Enc(s_r')", 10, "#EDE9FE", 700),

        box(lx[5] - 37, 302, 74, 46, "#F8FAFC", BORDER, 1.4, 7, "4,3"),
        txt(lx[5], 322, "L5", 11.5, MUTED, 700), txt(lx[5], 339, "trống 0 B", 10, MUTED, 600),

        box(lx[6] - 37, 302, 74, 46, "#F8FAFC", BORDER, 1.4, 7, "4,3"),
        txt(lx[6], 322, "L6", 11.5, MUTED, 700), txt(lx[6], 339, "trống 0 B", 10, MUTED, 600),

        box(lx[7] - 37, 302, 74, 46, "#F8FAFC", BORDER, 1.4, 7, "4,3"),
        txt(lx[7], 322, "L7", 11.5, MUTED, 700), txt(lx[7], 339, "trống 0 B", 10, MUTED, 600),

        # Bottom explanation box inside tree panel
        box(28, 366, 684, 104, "#FFFFFF", PURP, 1.6, 10),
        txt(44, 389, "• Chỉ gửi đúng 3 bản mã ML-KEM-512 (L1, N5, L4) — dùng mlkem_ek mới của #4 tại L4.", 12, NAVY, 700, "start"),
        txt(44, 412, "• Pre-Join BS: #4 chỉ giải được K_mới từ Op_Join trở đi (mọi Op cũ đều là NO_KEY).", 12, TEAL, 700, "start"),
        txt(44, 435, "• Chống ghi đè: (joined_mask & (1<<4)) == 0 → cấm kết nạp đè lên khe đang có UAV!", 12, BLUE, 700, "start"),
        txt(44, 458, "• Join song song 2 đàn: A nạp L4, B nạp L5 → gặp lại 1 Merge tự gom đủ cả 6 UAV!", 12, PURP, 700, "start"),
    ])

    # Right column: BkJoinPayload + Tier-2 Auth & Production Note
    right_col = "".join([
        box(744, 10, 424, 242, "#FFFFFF", PURP, 2, 14),
        box(744, 10, 424, 38, PURP, PURP, 1, 12),
        txt(956, 35, "Gói BKO1(JOIN): 8,873 B (38 ch)", 14.5, "#FFFFFF", 800),
        box(764, 60, 384, 30, BG_SOFT, BORDER, 1.3, 6), txt(956, 80, "join_leaf (1 B) — chỉ số khe trống (L4)", 12, NAVY, 700),
        box(764, 96, 384, 30, BLUE_L, BLUE, 1.3, 6), txt(956, 116, "ed25519_pk (32 B) + x25519_pk (32 B)", 12, BLUE, 700),
        box(764, 132, 384, 30, TEAL_L, TEAL, 1.3, 6), txt(956, 152, "mlkem_ek (800 B — FIPS 203 ML-KEM-512)", 12, TEAL, 700),
        box(764, 168, 384, 30, RED_L, RED, 1.3, 6), txt(956, 188, "mldsa_pk (1,312 B — FIPS 204 ML-DSA-44)", 12, RED, 700),
        box(764, 204, 384, 34, RED, RED, 1, 6), txt(956, 226, "Bắt buộc ký Tier-2: Ed25519 + ML-DSA-44 (2,420 B)", 11.5, "#FFFFFF", 800),

        box(744, 268, 424, 216, AMBER_L, AMBER, 1.8, 14),
        txt(956, 296, "Quy Trình & Ranh Giới Thực Chiến", 15, AMBER, 800),
        box(764, 310, 384, 44, "#FFFFFF", TEAL, 1.3, 8),
        txt(956, 329, "1. Không cần nạp sẵn khóa #4 vào Flash DROM", 12, TEAL, 700),
        txt(956, 346, "Đồng đội nhận BkJoinPayload (2,177 B) → gắn thẳng L4", 11, NAVY, 600),
        box(764, 362, 384, 44, "#FFFFFF", BLUE, 1.3, 8),
        txt(956, 381, "2. Bật cờ reunion_dirty = 1 sau Join", 12, BLUE, 700),
        txt(956, 398, "Ép lần Merge kế tiếp ký ML-DSA & xoay reunion_auth_key", 11, NAVY, 600),
        box(764, 414, 384, 56, "#FFFFFF", RED, 1.5, 8),
        txt(956, 434, "! Bản sản phẩm cần thêm Chứng chỉ CA trong Join", 12, RED, 800),
        txt(956, 454, "Chặn sponsor bị chiếm quyền tự ý kết nạp drone lạ", 11.2, NAVY, 600),
    ])

    svg = svg_wrap(1180, 496, tree_left + right_col)
    return slide_shell(
        10, total, "04 · THÊM THÀNH VIÊN MỚI (JOIN)", PURP,
        "Gia nhập động giữa chuyến bay (Dynamic Join) trên Cây 8 Lá",
        "Lắp 4 khóa công khai vào khe trống L4, xoay đường đi Direct Path, ký bắt buộc Tier-2 ML-DSA-44",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 11: REMOVE / PERMANENT BAN — 8-LEAF BINARY TREE EXPLANATION (TOPIC 4C)
# =============================================================================
def slide_11(total: int) -> str:
    lx = [66, 152, 238, 324, 410, 496, 582, 668]

    tree_left = "".join([
        box(12, 10, 716, 474, RED_L, RED, 2, 14),
        box(12, 10, 716, 38, RED, RED, 1, 12),
        txt(370, 35, "Cây 8 Lá Khi Cấm Vĩnh Viễn UAV #7: resolve() Né Sạch Nút #7 Biết (OP_FLAG_REVOKE)", 14, "#FFFFFF", 800),

        # Background grey edges for passive leaves
        '<line x1="281" y1="258" x2="238" y2="302" stroke="#94A3B8" stroke-width="1.8"/>',
        '<line x1="281" y1="258" x2="324" y2="302" stroke="#94A3B8" stroke-width="1.8"/>',
        '<line x1="453" y1="258" x2="410" y2="302" stroke="#94A3B8" stroke-width="1.8"/>',
        '<line x1="453" y1="258" x2="496" y2="302" stroke="#94A3B8" stroke-width="1.8"/>',

        # Direct Path bold BLUE arrows upward: L0 -> N1' -> N3' -> R7'
        '<line x1="66" y1="302" x2="96" y2="261" stroke="#2563EB" stroke-width="3.4" marker-end="url(#arr-blue)"/>',
        '<line x1="126" y1="218" x2="176" y2="181" stroke="#2563EB" stroke-width="3.4" marker-end="url(#arr-blue)"/>',
        '<line x1="226" y1="138" x2="318" y2="108" stroke="#2563EB" stroke-width="3.4" marker-end="url(#arr-blue)"/>',

        # Contaminated path traversal (RED dashed): R7' -> N11(X) -> N13(X) -X-> L7
        '<line x1="422" y1="106" x2="518" y2="136" stroke="#DC2626" stroke-width="2.4" stroke-dasharray="5,3" marker-end="url(#arr-red)"/>',
        '<line x1="564" y1="178" x2="612" y2="215" stroke="#DC2626" stroke-width="2.4" stroke-dasharray="5,3" marker-end="url(#arr-red)"/>',
        '<line x1="642" y1="258" x2="664" y2="300" stroke="#DC2626" stroke-width="2" stroke-dasharray="3,4"/>',
        # Cut mark on N13 -> L7 edge!
        '<circle cx="654" cy="279" r="10" fill="#DC2626"/>',
        txt(654, 283, "✕", 12, "#FFFFFF", 900),

        # 4 Clean Copath ML-KEM-512 encryption targets (GREEN dashed): L1, N5, N9, L6!
        '<line x1="124" y1="258" x2="148" y2="299" stroke="#16A34A" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',
        '<line x1="222" y1="178" x2="266" y2="215" stroke="#16A34A" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',
        '<line x1="518" y1="178" x2="466" y2="215" stroke="#16A34A" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',
        '<line x1="606" y1="258" x2="585" y2="299" stroke="#16A34A" stroke-width="2.6" stroke-dasharray="5,3" marker-end="url(#arr-green)"/>',

        # Root R7'
        box(227, 62, 280, 44, TEAL_L, TEAL, 2.5, 9),
        txt(367, 81, "Root R7' · s_root' → K_mới (0-op PCS)", 12.5, TEAL, 800),
        txt(367, 98, "T = {0..6} · Xóa sạch khóa cũ tức thì!", 11, NAVY, 600),

        # Level 1: N3' (fresh) & N11 (CONTAMINATED by #7!)
        box(125, 138, 140, 40, BLUE_L, BLUE, 2.2, 8),
        txt(195, 156, "N3' (s3' mới)", 12, BLUE, 800),
        txt(195, 172, "cov = {0,1,2,3}", 10.5, NAVY, 600),

        box(457, 138, 164, 40, "#FEE2E2", RED, 2.2, 8, "5,3"),
        '<line x1="463" y1="143" x2="615" y2="173" stroke="#DC2626" stroke-width="2" opacity="0.22"/>',
        '<line x1="615" y1="143" x2="463" y2="173" stroke="#DC2626" stroke-width="2" opacity="0.22"/>',
        txt(539, 156, "N11 (#7 biết ✗ → chẻ!)", 11.5, RED, 800),
        txt(539, 172, "cov={4..7} ≠ {4..6}", 10.5, NAVY, 600),

        # Level 2: N1', N5 (target 2), N9 (target 3), N13 (CONTAMINATED by #7!)
        box(49, 218, 120, 40, BLUE_L, BLUE, 2.2, 8),
        txt(109, 236, "N1' (s1' mới)", 12, BLUE, 800),
        txt(109, 252, "cov = {0, 1}", 10.5, NAVY, 600),

        box(217, 218, 128, 40, GREEN_L, GREEN, 2.2, 8),
        txt(281, 236, "N5 · ② Enc(s3')", 12, GREEN, 800),
        txt(281, 252, "sạch → gửi #2,#3", 10.5, NAVY, 600),

        box(389, 218, 128, 40, GREEN_L, GREEN, 2.2, 8),
        txt(453, 236, "N9 · ③ Enc(s_r')", 12, GREEN, 800),
        txt(453, 252, "sạch → gửi #4,#5", 10.5, NAVY, 600),

        box(561, 218, 128, 40, "#FEE2E2", RED, 2.2, 8, "5,3"),
        '<line x1="567" y1="223" x2="683" y2="253" stroke="#DC2626" stroke-width="2" opacity="0.22"/>',
        '<line x1="683" y1="223" x2="567" y2="253" stroke="#DC2626" stroke-width="2" opacity="0.22"/>',
        txt(625, 236, "N13 (#7 biết ✗)", 11.5, RED, 800),
        txt(625, 252, "cov={6,7} → chẻ!", 10.5, NAVY, 600),

        # Level 3: 8 Leaves L0..L7
        box(lx[0] - 37, 302, 74, 46, BLUE, BLUE, 2, 7),
        txt(lx[0], 322, "L0 (#0★)", 11.5, "#FFFFFF", 800), txt(lx[0], 339, "Sponsor", 10, "#DBEAFE", 600),

        box(lx[1] - 37, 302, 74, 46, GREEN_L, GREEN, 2.2, 7),
        txt(lx[1], 322, "L1 (#1)", 11.5, GREEN, 800), txt(lx[1], 339, "① Enc(s1')", 10, NAVY, 700),

        box(lx[2] - 37, 302, 74, 46, BLUE_L, BLUE, 1.5, 7),
        txt(lx[2], 322, "L2 (#2)", 11.5, BLUE, 700), txt(lx[2], 339, "mở N5", 10, SLATE, 600),

        box(lx[3] - 37, 302, 74, 46, BLUE_L, BLUE, 1.5, 7),
        txt(lx[3], 322, "L3 (#3)", 11.5, BLUE, 700), txt(lx[3], 339, "mở N5", 10, SLATE, 600),

        box(lx[4] - 37, 302, 74, 46, BLUE_L, BLUE, 1.5, 7),
        txt(lx[4], 322, "L4 (#4)", 11.5, BLUE, 700), txt(lx[4], 339, "mở N9", 10, SLATE, 600),

        box(lx[5] - 37, 302, 74, 46, BLUE_L, BLUE, 1.5, 7),
        txt(lx[5], 322, "L5 (#5)", 11.5, BLUE, 700), txt(lx[5], 339, "mở N9", 10, SLATE, 600),

        box(lx[6] - 37, 302, 74, 46, GREEN_L, GREEN, 2.4, 7),
        txt(lx[6], 322, "L6 (#6)", 11.5, GREEN, 800), txt(lx[6], 339, "④ Enc(s_r')", 10, NAVY, 700),

        box(lx[7] - 37, 302, 74, 46, RED, RED, 2.4, 7),
        txt(lx[7], 322, "✕ L7 (#7)", 11.5, "#FFFFFF", 800), txt(lx[7], 339, "BỊ BAN!", 10, "#FEE2E2", 800),

        # Bottom explanation box inside tree panel
        box(28, 366, 684, 104, "#FFFFFF", RED, 1.6, 10),
        txt(44, 389, "• Vì sao NÉ N11 và N13? Vì trước khi bị bắt, #7 đang giữ khóa giải mật của N13 & N11!", 12, RED, 800, "start"),
        txt(44, 412, "• resolve(N11, {0..6}) tự động chẻ nhánh chọn N9 (cho #4,#5) và L6 (cho #6), bỏ hẳn L7.", 12, GREEN, 700, "start"),
        txt(44, 435, "• Chỉ tốn 4 bản mã ML-KEM-512 (L1, N5, N9, L6) → 0 bản mã nào #7 giải được!", 12, NAVY, 700, "start"),
        txt(44, 458, "• BKO1(REVOKE) = 8,308 B (35 ch + BKN1) · Bắt buộc ký Tier-2 Ed25519 + ML-DSA-44.", 12, SLATE, 700, "start"),
    ])

    # Right column: Instant effects + 4 blocked post-ban attacks
    right_col = "".join([
        box(744, 10, 424, 212, TEAL_L, TEAL, 2, 14),
        box(744, 10, 424, 38, TEAL, TEAL, 1, 12),
        txt(956, 35, "3 Tác Động Tức Thì (0-op PCS & CRDT)", 14.5, "#FFFFFF", 800),
        box(762, 58, 388, 44, "#FFFFFF", RED, 1.3, 8),
        txt(956, 77, "1. Xác minh đủ Ed25519 + ML-DSA-44", 12, RED, 800),
        txt(956, 94, "Ngăn kẻ thù lượng tử giả lệnh Ban đồng đội trung thực", 11, NAVY, 600),
        box(762, 110, 388, 46, "#FFFFFF", TEAL, 1.3, 8),
        txt(956, 129, "2. 0-op PCS & Xoay wire_gid / reunion_key", 11.8, TEAL, 800),
        txt(956, 147, "Cắt sạch khóa cũ · #7 self-ban xóa trắng khóa (zeroize)", 11, NAVY, 600),
        box(762, 164, 388, 46, "#FFFFFF", PURP, 1.3, 8),
        txt(956, 183, "3. CRDT OR-set (revoked_mask |= 1<<7)", 12, PURP, 800),
        txt(956, 201, "Lan truyền vĩnh viễn qua mọi lần tách/nhập đàn", 11, NAVY, 600),

        box(744, 238, 424, 246, BG_SOFT, NAVY, 1.8, 14),
        txt(956, 265, "4 Đòn Phản Công Của #7 Đã Bị Chặn", 14.5, NAVY, 800),

        box(760, 280, 190, 90, "#FFFFFF", RED, 1.6, 9),
        txt(855, 302, "Đòn 1: Bơm op DAG", 12, RED, 800),
        txt(855, 322, "Tạo BKO1 gây rẽ nhánh", 11, SLATE, 600),
        box(770, 334, 170, 28, GREEN_L, GREEN, 1.2, 6), txt(855, 353, "CHẶN: Revoked Quarantine", 10.5, GREEN, 800),

        box(962, 280, 190, 90, "#FFFFFF", RED, 1.6, 9),
        txt(1057, 302, "Đòn 2: Spam BKB1", 12, RED, 800),
        txt(1057, 322, "Phát head giả câu kéo", 11, SLATE, 600),
        box(972, 334, 170, 28, GREEN_L, GREEN, 1.2, 6), txt(1057, 353, "CHẶN: Cổng HMAC + Lọc Ban", 10.2, GREEN, 800),

        box(760, 382, 190, 90, "#FFFFFF", RED, 1.6, 9),
        txt(855, 404, "Đòn 3: Xóa cờ né Tier-2", 12, RED, 800),
        txt(855, 424, "Bỏ cờ MERGE né ML-DSA", 11, SLATE, 600),
        box(770, 436, 170, 28, GREEN_L, GREEN, 1.2, 6), txt(855, 455, "CHẶN: Anti-Downgrade", 10.5, GREEN, 800),

        box(962, 382, 190, 90, "#FFFFFF", RED, 1.6, 9),
        txt(1057, 404, "Đòn 4: Đổi MAC xin Join", 12, RED, 800),
        txt(1057, 424, "Giả SYSID / xin đè khe", 11, SLATE, 600),
        box(972, 436, 170, 28, GREEN_L, GREEN, 1.2, 6), txt(1057, 455, "CHẶN: Khóa theo khóa gốc", 10.5, GREEN, 800),
    ])

    svg = svg_wrap(1180, 496, tree_left + right_col)
    return slide_shell(
        11, total, "04 · THU HỒI & CẤM VĨNH VIỄN (BAN)", RED,
        "Loại bỏ & Cấm vĩnh viễn UAV #7 trên Cây 8 Lá (0-op PCS & CRDT)",
        "Quy tắc resolve() tự né các nút bị lộ (N11, N13), chẻ gửi bản mã cho N9 và L6, khóa cứng #7 vĩnh viễn",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 12: OFFLINE PROVISIONING & FLASH DROM + EKKIND COMPRESSION (TOPIC 5A)
# =============================================================================
def slide_12(total: int) -> str:
    svg = svg_wrap(1180, 496, "".join([
        # Top: Provisioning pipeline (PC -> ESP32 Flash + Vault)
        box(12, 10, 1156, 174, BG_SOFT, BLUE, 2, 14),
        txt(590, 38, "Quy Trình Cấp Phát Khóa Ngoại Tuyến Trước Chuyến Bay (beekem_keygen)", 16, BLUE, 800),

        box(34, 56, 240, 110, "#FFFFFF", NAVY, 1.8, 10),
        txt(154, 82, "HSM Trạm Nạp Ngoại Tuyến", 13.5, NAVY, 800),
        txt(154, 106, "beekem_keygen (Rust)", 12.5, BLUE, 700),
        txt(154, 128, "Sinh gốc Op_0 (N=2..16)", 12, SLATE, 600),
        txt(154, 148, "Nạp khóa công khai & Seed riêng", 11.2, MUTED, 600),

        '<line x1="278" y1="111" x2="334" y2="111" stroke="#2563EB" stroke-width="3" marker-end="url(#arr-blue)"/>',
        txt(306, 98, "USB", 11.5, BLUE, 700),

        # Flash DROM box
        box(342, 56, 404, 110, PURP_L, PURP, 2, 10),
        txt(544, 80, "SPI Flash .rodata (DROM) — 33.0 KiB / 0 B DRAM", 13.2, PURP, 800),
        box(358, 92, 180, 58, "#FFFFFF", PURP, 1.4, 8), txt(448, 116, "16 × 800 B ML-KEM-512", 11.8, NAVY, 700), txt(448, 136, "= 12.5 KiB (chỉ đọc)", 11.2, PURP, 700),
        box(550, 92, 180, 58, "#FFFFFF", RED, 1.4, 8), txt(640, 116, "16 × 1,312 B ML-DSA-44", 11.8, NAVY, 700), txt(640, 136, "= 20.5 KiB (chỉ đọc)", 11.2, RED, 700),

        # HSM Root of Trust + Seed-Only Ephemeral Expansion
        box(762, 56, 386, 110, TEAL_L, TEAL, 2, 10),
        txt(955, 80, "HSM Root of Trust + Seed-Only (0 B Idle dk/sk)", 13, TEAL, 800),
        txt(955, 104, "• Root of Trust (Seed gốc, CA, counter): bảo vệ bởi HSM", 11.2, RED, 700),
        txt(955, 126, "• Kết hợp eFuse: Secure Boot v2, Flash Enc, JTAG_DISABLE", 11, NAVY, 600),
        txt(955, 148, "• RAM chỉ giữ Seed 32 B → bung tạm dk/sk rồi zeroize", 11.2, TEAL, 700),

        # Bottom: Naive Tree vs EkKind 4-State Tree
        box(12, 202, 344, 282, RED_L, RED, 2, 14),
        txt(184, 232, "Cây PQ Tĩnh Thông Thường (N=8)", 15, RED, 800),
        txt(184, 260, "71,260 B (69.59 KiB) DRAM", 17, RED, 800),
        box(34, 278, 300, 74, "#FCA5A5", RED, 1.5, 8),
        txt(184, 308, "Mảng tĩnh mlkem_ek: 48,000 B", 13, NAVY, 700),
        txt(184, 330, "(15 nút × 4 xung đột × 800 B)", 11.5, NAVY, 600),
        box(34, 362, 300, 56, "#FECACA", RED, 1.5, 8),
        txt(184, 386, "Cache thường trực mlkem_dk: 19,584 B", 12.2, RED, 700),
        txt(184, 405, "(Lãng phí 19.1 KiB DRAM nhàn rỗi!)", 11.5, NAVY, 600),
        txt(184, 444, "+ 3,676 B metadata (Ở N=16: 129.78 KiB!)", 12, SLATE, 700),
        txt(184, 466, "Chiếm > 60% Heap trống của ESP32", 12, RED, 700),

        # Big reduction arrow
        '<line x1="364" y1="344" x2="430" y2="344" stroke="#0D9488" stroke-width="5" marker-end="url(#arr-teal)"/>',
        box(358, 294, 80, 34, TEAL, TEAL, 1, 17),
        txt(398, 316, "-90.2%", 15, "#FFFFFF", 800),

        # Right: PQ-BeeKEM 4-State EkKind Tree
        box(444, 202, 724, 282, "#FFFFFF", TEAL, 2, 14),
        txt(806, 230, "PQ-BeeKEM 4 Trạng Thái EkKind (Leaf #3, N=8): Chỉ 6.81 KiB Boot (-90.2%)", 15.5, TEAL, 800),

        # Visual binary tree on left inside box
        '<line x1="600" y1="276" x2="536" y2="318" stroke="#64748B" stroke-width="2"/>',
        '<line x1="600" y1="276" x2="664" y2="318" stroke="#64748B" stroke-width="2"/>',
        '<line x1="536" y1="340" x2="496" y2="380" stroke="#64748B" stroke-width="2"/>',
        '<line x1="536" y1="340" x2="576" y2="380" stroke="#64748B" stroke-width="2"/>',
        '<line x1="664" y1="340" x2="624" y2="380" stroke="#64748B" stroke-width="2"/>',
        '<line x1="664" y1="340" x2="704" y2="380" stroke="#64748B" stroke-width="2"/>',
        # Root (EK_NONE)
        box(578, 256, 44, 26, "#F1F5F9", BORDER, 1.6, 6), txt(600, 274, "R7", 12, SLATE, 700),
        # Level 1
        box(514, 316, 44, 26, PURP_L, PURP, 2, 6), txt(536, 334, "N3", 12, PURP, 800),
        box(642, 316, 44, 26, AMBER_L, AMBER, 2, 6), txt(664, 334, "N11", 12, AMBER, 800),
        # Level 2
        box(474, 376, 44, 26, AMBER_L, AMBER, 2, 6), txt(496, 394, "N1", 12, AMBER, 800),
        box(554, 376, 44, 26, PURP_L, PURP, 2, 6), txt(576, 394, "N5", 12, PURP, 800),
        box(602, 376, 44, 26, AMBER_L, AMBER, 2, 6), txt(624, 394, "N9", 12, AMBER, 800),
        box(682, 376, 44, 26, AMBER_L, AMBER, 2, 6), txt(704, 394, "N13", 12, AMBER, 800),
        # Leaves L0..L7
        "".join(
            box(462 + k * 34, 434, 28, 26, PURP_L if k == 3 else BLUE_L, PURP if k == 3 else BLUE, 2 if k == 3 else 1.5, 5) +
            txt(476 + k * 34, 452, f"L{k}", 11, PURP if k == 3 else BLUE, 800 if k == 3 else 700)
            for k in range(8)
        ),

        # 4 Legend Cards on right inside box
        box(756, 250, 390, 48, "#F8FAFC", BORDER, 1.5, 8),
        txt(772, 271, "EK_NONE (Nút gốc R7)", 12.5, SLATE, 800, "start"),
        txt(772, 289, "0 B PQ heap — không ai đóng gói tới nút gốc", 11.5, MUTED, 600, "start"),

        box(756, 306, 390, 48, BLUE_L, BLUE, 1.6, 8),
        txt(772, 327, "EK_DROM_800 (Lá đồng đội L0..L7)", 12.5, BLUE, 800, "start"),
        txt(772, 345, "0 B DRAM — trỏ thẳng Flash .rodata không copy", 11.5, NAVY, 600, "start"),

        box(756, 362, 390, 48, PURP_L, PURP, 1.6, 8),
        txt(772, 383, "EK_HASH_32 (Đường đi bản thân L3→N5→N3)", 12.5, PURP, 800, "start"),
        txt(772, 401, "32 B SHA-256 (-768 B/tầng) — chỉ để tính tree_hash", 11.5, NAVY, 600, "start"),

        box(756, 418, 390, 48, AMBER_L, AMBER, 1.6, 8),
        txt(772, 439, "EK_HEAP_800 (Chỉ cây con anh em)", 12.5, AMBER, 800, "start"),
        txt(772, 457, "3,200 B (N=8 boot) · Tự giải phóng ngay sau Merge!", 11.5, NAVY, 600, "start"),
    ]))
    return slide_shell(
        12, total, "05 · HSM ROOT OF TRUST & SEED-ONLY RAM", PURP,
        "HSM Root of Trust, Nén Cây EkKind (-90.2%) & Seed-Only Expansion",
        "Bảo vệ gốc tin cậy bằng HSM phần cứng; ghim 33.0 KiB lên Flash DROM & giữ 0 B khóa giải mật nhàn rỗi trong DRAM",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 13: LIVE 2-BOARD HETEROGENEOUS ESP-NOW TRIALS (ESP32 <-> ESP32-C3)
# =============================================================================
def slide_13(total: int) -> str:
    # Top: Two real boards communicating over 2.4 GHz ESP-NOW
    top = "".join([
        # Board 0: ESP32-D0WD-V3
        box(12, 10, 390, 146, BLUE_L, BLUE, 2.2, 14),
        box(12, 10, 390, 36, BLUE, BLUE, 1, 12),
        txt(207, 34, "Board #0 · ESP32-D0WD-V3 (Leaf #0)", 14.5, "#FFFFFF", 800),
        drone_icon(62, 98, BLUE, "#0"),
        txt(110, 72, "Xtensa LX6 · 2 nhân @ 240 MHz", 13, NAVY, 800, "start"),
        txt(110, 94, "SRAM tĩnh: 65.2 KB (19.9%) · Flash: 65.7%", 12, BLUE, 700, "start"),
        txt(110, 115, "FreeHeap: 232.3 KiB (Min 122.5 KiB khi ký)", 11.8, NAVY, 600, "start"),
        txt(110, 136, "ChaCha20: 40.3 µs (12,318 pkt/s)", 12, TEAL, 800, "start"),

        # Center RF link
        '<line x1="406" y1="68" x2="770" y2="68" stroke="#0D9488" stroke-width="3.2" marker-end="url(#arr-teal)" marker-start="url(#arr-teal)"/>',
        box(470, 26, 240, 32, TEAL, TEAL, 1, 16),
        txt(590, 47, "Sóng ESP-NOW 2.4 GHz thật (Ch=1)", 12.5, "#FFFFFF", 800),
        box(420, 82, 340, 70, TEAL_L, TEAL, 1.5, 10),
        txt(590, 104, "Broadcast FF:FF:FF:FF:FF:FF · 0 AP · 0 GCS", 12, TEAL, 800),
        txt(590, 124, "RSSI thật: -40 đến -49 dBm · C3 TX = 8.5 dBm", 11.5, NAVY, 700),
        txt(590, 143, "Đồng bộ observe_verified_op → 0 ping-pong Merge!", 11.2, PURP, 700),

        # Board 1: ESP32-C3
        box(778, 10, 390, 146, PURP_L, PURP, 2.2, 14),
        box(778, 10, 390, 36, PURP, PURP, 1, 12),
        txt(973, 34, "Board #1 · ESP32-C3 SuperMini (Leaf #1)", 14.5, "#FFFFFF", 800),
        drone_icon(828, 98, PURP, "#1"),
        txt(876, 72, "RISC-V · 1 nhân @ 160 MHz (giá ~$2)", 13, NAVY, 800, "start"),
        txt(876, 94, "SRAM tĩnh: 59.2 KB (18.1%) · Flash: 64.4%", 12, PURP, 700, "start"),
        txt(876, 115, "FreeHeap: 207.0 KiB (Min 137.3 KiB khi ký)", 11.8, NAVY, 600, "start"),
        txt(876, 136, "ChaCha20: 53.5 µs (9,245 pkt/s)", 12, TEAL, 800, "start"),
    ])

    # Middle: 5 Live Over-the-Air ESP-NOW Test Results (Mode 3 PQ-DualTier, N=4)
    tests = [
        (BLUE, BLUE_L, "① Auto-Split + MAVLink", "2,669 B (12 ch) qua sóng RF", "Khớp TreeHash · 14/14 gói", "Dec ~82–154 µs"),
        (TEAL, TEAL_L, "② Tier-1 Update 2 chiều", "L0→L1: 279.6→360.1 ms", "L1→L0: 353.1→283.2 ms", "PQ-HMAC (+32 B)"),
        (PURP, PURP_L, "③ Fork → 1-Op Merge", "2 chip tự rẽ nhánh song song", "Heads=2 → 1 lệnh Merge!", "279.7→361.7 ms"),
        (RED, RED_L, "④ Tier-2 Ban #3 (RF)", "ML-DSA-44 · 5,057 B (21 ch)", "Create 430.5 → C3 450.7 ms", "Khớp bit Rev=0x08"),
        (AMBER, AMBER_L, "⑤ Self-Ban #1 (0-op PCS)", "4,219 B (18 ch) · 314.9 ms", "C3 tự zeroize khóa ngay", "InGrp=0 · Khóa cứng"),
    ]
    mid_parts = [txt(590, 182, "Kết Quả 5 Kịch Bản Chạy Thật Qua Sóng 2.4 GHz (Mode 3 PQ-DualTier · 100% PASS)", 14.5, NAVY, 800)]
    for i, (col, bg, t1, t2, t3, t4) in enumerate(tests):
        cx = 12 + i * 234
        mid_parts.append(
            box(cx, 192, 222, 108, bg, col, 1.8, 10) +
            box(cx, 192, 222, 28, col, col, 1, 8) +
            txt(cx + 111, 211, t1, 12, "#FFFFFF", 800) +
            txt(cx + 111, 240, t2, 11.2, NAVY, 700) +
            txt(cx + 111, 261, t3, 11.2, SLATE, 600) +
            txt(cx + 111, 284, t4, 11.5, col, 800)
        )
    mid = "".join(mid_parts)

    # Bottom: Direct 20-iter Silicon Crypto Microbenchmark Comparison Table
    rows = [
        ("ML-KEM-512 (KeyGen / Encaps / Decaps)", "14.68 / 15.40 / 17.01 ms", "26.23 / 26.88 / 28.67 ms", "20 vòng · 100% ok"),
        ("ML-DSA-44 (KeyGen / Sign / SeedExp+Sign / Verify)", "52.55 / 99.94 / 152.49 / 51.54 ms", "96.64 / 247.22 / 343.85 / 93.77 ms", "Verify NHANH hơn Ed25519!"),
        ("Ed25519 (Sign / Verify — rweather/Crypto)", "59.96 / 95.82 ms", "69.65 / 111.37 ms", "Nền cổ điển thuần C++"),
        ("AEAD 28 B (SW ChaCha20 vs. HW AES-128-GCM)", "40.3 µs (12.3k) vs. 82.3 µs (6.3k)", "53.5 µs (9.2k) vs. 144.0 µs (3.6k)", "ChaCha20 nhanh gấp 2–2.6×"),
    ]
    tbl_parts = [
        box(12, 314, 1156, 174, "#FFFFFF", NAVY, 1.8, 12),
        box(12, 314, 1156, 32, NAVY, NAVY, 1, 10),
        txt(220, 335, "Thuật toán đo trực tiếp trên Silicon (n=20 PQC / n=500 AEAD)", 12.5, "#FFFFFF", 700),
        txt(595, 335, "ESP32-D0WD-V3 (240 MHz Xtensa)", 12.5, "#93C5FD", 800),
        txt(865, 335, "ESP32-C3 (160 MHz RISC-V)", 12.5, "#DDD6FE", 800),
        txt(1078, 335, "Ghi chú", 12.5, "#5EEAD4", 800),
    ]
    for idx, (c0, c1, c2, c3) in enumerate(rows):
        ry = 346 + idx * 35
        bg = BG_SOFT if idx % 2 == 1 else "#FFFFFF"
        tbl_parts.append(f'<rect x="14" y="{ry}" width="1152" height="35" fill="{bg}"/>')
        if idx > 0:
            tbl_parts.append(f'<line x1="14" y1="{ry}" x2="1166" y2="{ry}" stroke="#E2E8F0" stroke-width="1"/>')
        tbl_parts.append(txt(26, ry + 22, c0, 12, NAVY, 700, "start"))
        tbl_parts.append(txt(595, ry + 22, c1, 12, BLUE if idx != 1 else TEAL, 800 if idx in (1, 3) else 700))
        tbl_parts.append(txt(865, ry + 22, c2, 12, PURP if idx != 1 else TEAL, 800 if idx in (1, 3) else 700))
        tbl_parts.append(txt(1078, ry + 22, c3, 11.2, TEAL if idx in (1, 3) else SLATE, 700))

    svg = svg_wrap(1180, 496, top + mid + "".join(tbl_parts))
    return slide_shell(
        13, total, "06 · THỰC NGHIỆM 2 CHIP QUA SÓNG ESP-NOW", TEAL,
        "Kiểm nghiệm Sóng ESP-NOW Thật: ESP32-D0WD-V3 (Xtensa) ↔ ESP32-C3 (RISC-V)",
        "Đo trực tiếp ML-KEM-512, ML-DSA-44 Sign/Verify, ChaCha20 và 5 kịch bản Split/Fork/Merge/Ban không cần GCS",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 14: PHYSICAL ESP32-D0WD-V3 EVALUATION DASHBOARD
# =============================================================================
def slide_14(total: int) -> str:
    # Panel A: Scaling bars (N=4,8,16)
    def panel_a():
        x0, y0 = 24, 18
        s = box(x0, y0, 362, 368, BG_SOFT, BORDER, 1.6, 12)
        s += txt(x0 + 181, y0 + 28, "(a) CPU & OTA RTT trên ESP32 thật", 14.5, NAVY, 800)
        # Y axis: 0..500 ms -> y from 290 down to 70 (220px = 500ms -> 0.44 px/ms)
        base_y = y0 + 275
        scale = 200.0 / 500.0
        for v in [0, 100, 200, 300, 400, 500]:
            yy = base_y - v * scale
            s += f'<line x1="{x0+46}" y1="{yy:.1f}" x2="{x0+342}" y2="{yy:.1f}" stroke="#E2E8F0" stroke-width="1"/>'
            s += txt(x0 + 38, yy + 4, str(v), 11, MUTED, 600, "end")
        # Groups: N=4, N=8, N=16 -> (cl_cpu, pq_cpu, cl_rtt, pq_rtt) — Clean Seed-Only HIL
        data = [("N = 4", 196.8, 233.4, 241.4, 298.7), ("N = 8", 230.0, 286.6, 278.5, 371.0), ("N = 16", 263.2, 343.2, 306.4, 472.9)]
        for idx, (lbl, cl, pq, cr, pr) in enumerate(data):
            gx = x0 + 78 + idx * 92
            h_cl, h_pq = cl * scale, pq * scale
            s += f'<rect x="{gx-28}" y="{base_y-h_cl:.1f}" width="26" height="{h_cl:.1f}" rx="4" fill="{BLUE}"/>'
            s += f'<rect x="{gx+2}" y="{base_y-h_pq:.1f}" width="26" height="{h_pq:.1f}" rx="4" fill="{TEAL}"/>'
            s += txt(gx - 15, base_y - h_cl + 16, f"{int(cl + 0.5)}", 10.5, "#FFFFFF", 700)
            s += txt(gx + 15, base_y - h_pq + 16, f"{int(pq + 0.5)}", 10.5, "#FFFFFF", 700)
            # RTT circles & clean labels above circles
            cy_cl = base_y - cr * scale
            cy_pq = base_y - pr * scale
            s += f'<circle cx="{gx-15}" cy="{cy_cl:.1f}" r="4.5" fill="#FFFFFF" stroke="{RED}" stroke-width="2"/>'
            s += f'<circle cx="{gx+15}" cy="{cy_pq:.1f}" r="4.5" fill="#FFFFFF" stroke="{RED}" stroke-width="2"/>'
            s += txt(gx - 15, cy_cl - 9, f"{int(cr + 0.5)}", 10, RED, 700)
            s += txt(gx + 15, cy_pq - 9, f"{int(pr + 0.5)}", 10, RED, 700)
            s += txt(gx, base_y + 20, lbl, 12.5, NAVY, 700)
        # Legend
        s += f'<rect x="{x0+42}" y="{y0+44}" width="12" height="12" rx="2" fill="{BLUE}"/>' + txt(x0 + 58, y0 + 54, "Classical", 11.5, NAVY, 600, "start")
        s += f'<rect x="{x0+128}" y="{y0+44}" width="12" height="12" rx="2" fill="{TEAL}"/>' + txt(x0 + 144, y0 + 54, "PQ-Hybrid", 11.5, NAVY, 600, "start")
        s += f'<circle cx="{x0+236}" cy="{y0+50}" r="4.5" fill="#FFFFFF" stroke="{RED}" stroke-width="2"/>' + txt(x0 + 246, y0 + 54, "OTA RTT (ms)", 11.5, RED, 700, "start")
        s += txt(x0 + 181, y0 + 324, "+18.6% → +30.4% CPU khi bật ML-KEM-512", 12, TEAL, 700)
        s += txt(x0 + 181, y0 + 346, "ML-DSA-44 (n=20): Ver 51.5 · Sign 152.5 ms", 11.5, TEAL, 700)
        return s

    # Panel B: Proportional TreeRAM & Merge
    def panel_b():
        x0, y0 = 408, 18
        s = box(x0, y0, 366, 368, BG_SOFT, BORDER, 1.6, 12)
        s += txt(x0 + 183, y0 + 28, "(b) Nén TreeRAM (Tỷ lệ tuyến tính)", 14.5, NAVY, 800)
        bars = [
            ("Tĩnh N=16", 129.8, RED, "129.8 KiB"),
            ("Tĩnh N=8", 69.6, RED, "69.6 KiB"),
            ("PQ N=16 Boot", 16.12, TEAL, "16.1 (-87.6%)"),
            ("PQ N=8 Xoay hết", 12.28, TEAL, "12.3 (-82.4%)"),
            ("PQ N=8 Boot", 6.81, TEAL, "6.8 (-90.2%)"),
        ]
        max_w = 175.0
        for idx, (lbl, val, col, vtxt) in enumerate(bars):
            by = y0 + 56 + idx * 36
            bw = max(6.0, (val / 130.0) * max_w)
            s += txt(x0 + 114, by + 16, lbl, 11.5, NAVY, 700, "end")
            s += f'<rect x="{x0+122}" y="{by}" width="{bw:.1f}" height="22" rx="4" fill="{col}"/>'
            s += txt(x0 + 128 + bw, by + 16, vtxt, 11.5, col, 700, "start")

        s += f'<line x1="{x0+20}" y1="{y0+244}" x2="{x0+346}" y2="{y0+244}" stroke="#CBD5E1" stroke-width="1.5" stroke-dasharray="4,4"/>'
        s += txt(x0 + 183, y0 + 268, "Đo thật Merge 2 Nhánh (ESP32, N=8)", 13.5, NAVY, 800)
        # Merge bars (Clean Seed-Only HIL)
        for idx, (lbl, ms, col) in enumerate([("Classical (2 ch)", 323.4, BLUE), ("PQ-Hybrid (22 ch)", 425.0, TEAL)]):
            by = y0 + 284 + idx * 34
            bw = (ms / 500.0) * 165.0
            s += txt(x0 + 124, by + 16, lbl, 11.5, NAVY, 700, "end")
            s += f'<rect x="{x0+132}" y="{by}" width="{bw:.1f}" height="22" rx="4" fill="{col}"/>'
            s += txt(x0 + 138 + bw, by + 16, f"{ms:.1f} ms", 11.5, col, 700, "start")
        s += txt(x0 + 183, y0 + 356, "20/20 Bí mật ngược & Khớp bit tree_hash", 12, TEAL, 800)
        return s

    # Panel C: Broadcast Loss 0..15%
    def panel_c():
        x0, y0 = 796, 18
        s = box(x0, y0, 360, 368, BG_SOFT, BORDER, 1.6, 12)
        s += txt(x0 + 180, y0 + 28, "(c) Mất gói Broadcast 250 B (N=8)", 14.5, NAVY, 800)
        gx0, gy0, gw, gh = x0 + 54, y0 + 258, 276, 180
        for p in [0, 25, 50, 75, 100]:
            yy = gy0 - (p / 100.0) * gh
            s += f'<line x1="{gx0}" y1="{yy:.1f}" x2="{gx0+gw}" y2="{yy:.1f}" stroke="#E2E8F0" stroke-width="1"/>'
            s += txt(gx0 - 8, yy + 4, f"{p}%", 11, MUTED, 600, "end")
        xs = [gx0 + i * (gw / 3.0) for i in range(4)]
        for i, pl in enumerate(["0%", "5%", "10%", "15%"]):
            s += txt(xs[i], gy0 + 20, pl, 11.5, NAVY, 700)
        s += txt(x0 + 190, gy0 + 40, "Tỷ lệ rơi mảnh ngẫu nhiên p (UDP HIL)", 11.5, SLATE, 600)

        def poly(vals, col, dash=""):
            pts = " ".join(f"{xs[i]:.1f},{gy0 - (v/100.0)*gh:.1f}" for i, v in enumerate(vals))
            da = f' stroke-dasharray="{dash}"' if dash else ""
            out = f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="3"{da}/>'
            for i, v in enumerate(vals):
                out += f'<circle cx="{xs[i]:.1f}" cy="{gy0-(v/100.0)*gh:.1f}" r="4.5" fill="#FFFFFF" stroke="{col}" stroke-width="2.2"/>'
            return out

        s += poly([100, 100, 100, 100], BLUE, "5,4")
        s += poly([100, 100, 53.3, 53.3], TEAL)
        s += poly([100, 40, 0, 0], RED, "7,4")

        s += txt((xs[1] + xs[2]) / 2.0, gy0 - gh - 12, "Classical 2× / Ideal BKN1*", 11.5, BLUE, 700)
        s += box(1004, 134, 142, 22, "#F0FDFA", TEAL, 1.1, 5)
        s += txt(1075, 149, "PQ 2× Jitter (53.3%)", 10.5, TEAL, 700)
        s += box(1004, 216, 142, 22, "#FEF2F2", RED, 1.1, 5)
        s += txt(1075, 231, "PQ 1× (0% @10–15%)", 10.5, RED, 700)

        s += txt(x0 + 180, y0 + 324, "2× Jitter đạt 100% (15/15) ở mất mảnh 5%", 12, TEAL, 700)
        s += txt(x0 + 180, y0 + 346, "BKN1 gửi lại 5/35 mảnh (-85.7% tải sóng)", 12, BLUE, 700)
        return s

    bottom_strip = "".join([
        box(24, 404, 272, 74, TEAL_L, TEAL, 1.8, 10), txt(160, 434, "18.1%–19.9% RAM", 18, TEAL, 800), txt(160, 460, "59.2–65.2 KB tĩnh (ESP32-C3 / ESP32)", 11.5, NAVY, 600),
        box(314, 404, 272, 74, BLUE_L, BLUE, 1.8, 10), txt(450, 434, "64.4%–65.9% Flash", 18, BLUE, 800), txt(450, 460, "844–863 KB (đủ 3 chế độ + DROM)", 11.5, NAVY, 600),
        box(604, 404, 272, 74, PURP_L, PURP, 1.8, 10), txt(740, 434, "217–232 KiB Heap", 18, PURP, 800), txt(740, 460, "HIL sạch N=4..16 (ESP32-C3: 207 KiB)", 11.5, NAVY, 600),
        box(894, 404, 262, 74, GREEN_L, GREEN, 1.8, 10), txt(1025, 434, "59 + 7 + 5 RF PASS", 18, GREEN, 800), txt(1025, 460, "Rust + C++17 + 2-Board ESP-NOW", 11.5, NAVY, 600),
    ])

    svg = svg_wrap(1180, 492, panel_a() + panel_b() + panel_c() + bottom_strip)
    return slide_shell(
        14, total, "KẾT QUẢ THỰC NGHIỆM", GREEN,
        "Đánh giá Mở Rộng (N = 4..16), Nén Bộ Nhớ & Mất Gói Broadcast 250 B",
        "Đo thật trên firmware Seed-Only sạch (0 B khóa nhàn rỗi): scaling, merge và mất gói 250 B trên ESP32 & ESP32-C3",
        f'<div class="svg-stage">{svg}</div>'
    )


# =============================================================================
# SLIDE 15: HONEST RESIDUAL RISKS & NEXT STEPS
# =============================================================================
def slide_15(total: int) -> str:
    cards = [
        (
            RED, RED_L, "1. Nội gián trước khi bị ban",
            ("1 UAV chưa bị ban có thể tự ký", "lệnh Revoke hoặc Join giả mạo"),
            ("→ Chữ ký ngưỡng Quorum t-of-m", "và Chứng chỉ CA trong JoinPayload"),
        ),
        (
            AMBER, AMBER_L, "2. Cửa sổ Tier-1 sau Revoke",
            ("Khi tách đàn xóa reunion_auth_key,", "tạm rơi về chỉ ký Ed25519 ở Tier-1"),
            ("→ Theo dõi khóa theo DAG frontier", "hoặc dùng ML-DSA qua ESP-NOW v2"),
        ),
        (
            PURP, PURP_L, "3. Replay cùng kỳ & Nhiễu PHY",
            ("wire_gid+HMAC+LRU đã chặn giả mạo;", "còn replay cùng kỳ & nhiễu sóng PHY"),
            ("→ Thêm nonce/rate-limit cho BKN1/BKQ1", "và nâng cấp ESP-NOW v2 (1,470 B)/FHSS"),
        ),
        (
            BLUE, BLUE_L, "4. Đỉnh Heap ~75 KB & Ký chặn",
            ("Ký Tier-2 tạo đỉnh heap ~53–75 KB,", "chặn task 152 ms (ESP32) / 344 ms (C3)"),
            ("→ Chuyển static scratch slab, hedged", "signing, đẩy sang Core 0 & snapshot"),
        ),
        (
            TEAL, TEAL_L, "5. Tích Hợp HSM Root of Trust & Sụt Áp",
            ("Bo dev chưa gắn chip HSM; sụt áp", "reset counter RAM; khóa data dùng chung"),
            ("→ Gắn HSM/Secure Element + eFuse", "(Boot/Flash/JTAG) & per-sender key"),
        ),
        (
            GREEN, GREEN_L, "6. Bay Ngoài Trời & Chứng Minh",
            ("Đã chạy 2 bo ESP32↔C3 trên bàn, chưa", "bay ngoài trời đa nút & chưa ProVerif"),
            ("→ Thử nghiệm bay đa UAV (ESP-NOW", "v2 1,470 B) & kiểm chứng ProVerif"),
        ),
    ]
    svg_parts = []
    for idx, (col, bg, title, prob, fix) in enumerate(cards):
        col_i = idx % 3
        row_i = idx // 3
        cx = 16 + col_i * 388
        cy = 14 + row_i * 234
        svg_parts.append(
            box(cx, cy, 370, 218, bg, col, 2, 14) +
            box(cx, cy, 370, 40, col, col, 1, 12) +
            txt(cx + 185, cy + 26, title, 14.5, "#FFFFFF", 800) +
            box(cx + 16, cy + 50, 338, 72, "#FFFFFF", BORDER, 1.2, 8) +
            txt(cx + 185, cy + 70, "Hạn chế hiện tại:", 11, RED, 700) +
            txt(cx + 185, cy + 90, prob[0], 11.8, NAVY, 600) +
            txt(cx + 185, cy + 109, prob[1], 11.8, NAVY, 600) +
            box(cx + 16, cy + 130, 338, 74, "#FFFFFF", col, 1.5, 8) +
            txt(cx + 185, cy + 150, "Hướng xử lý cho sản phẩm:", 11, col, 800) +
            txt(cx + 185, cy + 170, fix[0], 11.8, NAVY, 700) +
            txt(cx + 185, cy + 189, fix[1], 11.8, NAVY, 700)
        )

    svg = svg_wrap(1180, 488, "".join(svg_parts))
    return slide_shell(
        15, total, "KIỂM TOÁN TRUNG THỰC & HƯỚNG PHÁT TRIỂN", NAVY,
        "Rủi ro Tồn dư, Hạn chế Thực tế & Lộ trình Triển khai Ngoài trời",
        "Phân tách rạch ròi giữa năng lực bản nguyên mẫu hiện tại và các hạng mục bắt buộc trước khi bay thật",
        f'<div class="svg-stage">{svg}</div>'
    )


def main():
    total = 15
    slides = [
        slide_01(total),
        slide_02(total),
        slide_03(total),
        slide_04(total),
        slide_05(total),
        slide_06(total),
        slide_07(total),
        slide_08(total),
        slide_09(total),
        slide_10(total),
        slide_11(total),
        slide_12(total),
        slide_13(total),
        slide_14(total),
        slide_15(total),
    ]

    doc = f'''<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8"/>
<title>PQ-BeeKEM — Presentation Slides</title>
<style>
  @page {{ size: 1280px 720px; margin: 0; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1280px;
    background: #E2E8F0;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Helvetica Neue", Arial, sans-serif;
    -webkit-font-smoothing: antialiased;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .slide {{
    width: 1280px;
    height: 720px;
    background: #FFFFFF;
    position: relative;
    overflow: hidden;
    page-break-after: always;
    break-after: page;
    display: flex;
    flex-direction: column;
    padding: 28px 46px 20px 46px;
  }}
  .slide:last-child {{ page-break-after: auto; break-after: auto; }}

  /* Cover Slide */
  .slide.cover {{
    background: linear-gradient(135deg, #0B1220 0%, #162238 60%, #0F293A 100%);
    color: #F8FAFC;
    padding: 46px 54px;
    justify-content: center;
  }}
  .cover-grid {{
    display: grid;
    grid-template-columns: 1.08fr 0.92fr;
    gap: 36px;
    align-items: center;
    height: 100%;
  }}
  .cover-badge {{
    display: inline-block;
    padding: 6px 14px;
    border-radius: 999px;
    background: rgba(45, 212, 191, 0.16);
    border: 1px solid rgba(45, 212, 191, 0.5);
    color: #5EEAD4;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.08em;
    margin-bottom: 18px;
  }}
  .cover-title {{
    font-size: 62px;
    font-weight: 900;
    letter-spacing: -0.02em;
    line-height: 1.05;
    color: #FFFFFF;
    margin-bottom: 18px;
  }}
  .cover-sub {{
    font-size: 24px;
    line-height: 1.4;
    color: #CBD5E1;
    font-weight: 500;
    margin-bottom: 30px;
  }}
  .kpi-row {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin-bottom: 28px;
  }}
  .kpi {{
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(148,163,184,0.28);
    border-radius: 12px;
    padding: 12px 10px;
    text-align: center;
  }}
  .kpi-val {{
    font-size: 24px;
    font-weight: 800;
    color: #2DD4BF;
  }}
  .kpi-lbl {{
    font-size: 11.5px;
    color: #CBD5E1;
    margin-top: 4px;
    font-weight: 500;
  }}
  .cover-topics {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }}
  .cover-topics span {{
    font-size: 12.5px;
    font-weight: 600;
    color: #E2E8F0;
    background: rgba(37, 99, 235, 0.22);
    border: 1px solid rgba(96, 165, 250, 0.4);
    padding: 6px 12px;
    border-radius: 8px;
  }}
  .cover-right {{
    height: 450px;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  .cover-foot {{
    position: absolute;
    right: 46px;
    bottom: 20px;
    font-size: 13px;
    color: #64748B;
    font-weight: 600;
  }}

  /* Content Slides */
  .hdr {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    border-bottom: 2px solid #E2E8F0;
    padding-bottom: 12px;
    margin-bottom: 14px;
  }}
  .pill {{
    display: inline-block;
    font-size: 11.5px;
    font-weight: 800;
    letter-spacing: 0.06em;
    padding: 3px 10px;
    border-radius: 999px;
    margin-bottom: 6px;
  }}
  .hdr h1 {{
    font-size: 26px;
    font-weight: 800;
    color: #0F172A;
    line-height: 1.18;
    letter-spacing: -0.015em;
  }}
  .hdr .sub {{
    font-size: 14.5px;
    color: #475569;
    margin-top: 4px;
    font-weight: 500;
  }}
  .hdr-right {{
    font-size: 14px;
    font-weight: 800;
    color: #0D9488;
    letter-spacing: 0.04em;
    padding-top: 4px;
  }}
  .content {{
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 0;
  }}
  .svg-stage {{
    width: 100%;
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  .ftr {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 12px;
    color: #64748B;
    border-top: 1px solid #E2E8F0;
    padding-top: 8px;
    margin-top: 8px;
    font-weight: 500;
  }}
  .ftr .pg {{
    font-weight: 700;
    color: #0F172A;
  }}
</style>
</head>
<body>
{"".join(slides)}
</body>
</html>
'''

    with open(HTML_PATH, "w", encoding="utf-8") as f:
        f.write(doc)
    print(f"Wrote HTML: {HTML_PATH} ({len(doc)} B)")

    for attempt in range(3):
        r = subprocess.run(
            [
                CHROME_BIN,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-pdf-header-footer",
                f"--print-to-pdf={PDF_PATH}",
                f"file://{HTML_PATH}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if r.returncode == 0 and os.path.exists(PDF_PATH):
            print(f"Wrote PDF : {PDF_PATH} ({os.path.getsize(PDF_PATH)} B)")
            return
    raise RuntimeError("Chrome failed to render slide deck PDF")


if __name__ == "__main__":
    main()
