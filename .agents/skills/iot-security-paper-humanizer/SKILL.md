---
name: iot-security-paper-humanizer
description: >-
  Review, tighten, and humanize IoT, embedded systems, and cybersecurity research papers
  (IEEE Transactions, USENIX Security, ACM CCS, NDSS). Eliminates LLM writing fingerprints,
  enforces concise engineering prose, checks diagram clarity, and audits honest security risks,
  threat-model boundaries, and unsolved deployment limitations.
---

# IoT & Security Academic Paper Humanizer Skill

Use this skill whenever writing, reviewing, tightening, or revising an academic manuscript in embedded systems, IoT networking, UAV/CPS security, or applied cryptography.

## 1. Core Principles (Senior IEEE / USENIX Reviewer Standard)

1. **Concise Over Comprehensive:** Cut word count by 20–35% relative to typical draft text. State each architectural decision and empirical number once in the most appropriate section rather than repeating full recaps across Abstract, Introduction, Section summaries, and Conclusion.
2. **Concrete Mechanisms Over Promotional Framing:** Replace hype adjectives and marketing verbs with exact bytes, clock cycles, milliseconds, memory regions, and security assumptions.
3. **Brutal Scientific Honesty on Risks & Unsolved Problems:** Every systems-security paper MUST include an explicit, non-defensive analysis of residual cryptographic risks, attack vectors left open by performance trade-offs, hardware assumptions not tested, and real-world deployment gaps.

## 2. Hard Anti-AI Prose Checklist (Must Pass With Zero Violations)

Audit every sentence outside of code blocks, equations, and references against these rules:

- **Zero Exclamation Marks (`!`):** Never use `!` in technical prose, captions, or tables.
- **Zero Mid-Sentence Boldface Spam:** Do not bold arbitrary measurements, phrases, or adjectives inside body paragraphs or the Abstract. Reserve boldface for table headers, highlighted table rows, and occasional short lead-in terms.
- **Proper Typography for Numbers and Units:** Never wrap ordinary measurements, percentages, frequencies, or byte counts in monospace backticks (write `6.81 KiB`, `23.5%`, `427.1 ms`, `50 Hz` in plain roman text). Reserve backticks strictly for code identifiers, packet magic tags, hex literals, struct/function names, and file paths (`BKO1`, `mlkem_ek`, `0x00FE00`, `beekem_esp32.h`).
- **Ban LLM Peacock & Filler Vocabulary:** Remove or rewrite: *increasingly rely on, delve, tapestry, testament, crucial, pivotal, vital, remarkably, elegantly, ultra-low, seamlessly, robustly, transparently note, explicitly state, landscape, underscores, showcases, comprehensive, game-changing, state-of-the-art* (unless citing a benchmark).
- **Avoid Paired Em-Dash Clutter (`— ... —`) and Trailing `-ing` Grand Finales:** Prefer crisp periods, semicolons, or short parentheses. Break 50+ word multi-clause sentences into varied short (10–15 words) and medium (18–28 words) declarative sentences.
- **Break Repetitive Enumeration Templates:** Do not format every section as `1. *Title Case Header:* ... 2. *Title Case Header:* ...`. Mix direct prose paragraphs with compact lists only where discrete items (e.g., protocol states or contributions) genuinely aid scanning.
- **No Unverifiable Superlatives:** Avoid "the first-ever..." unless exhaustively proven; state clearly what the design builds on and what specific gap it closes.

## 3. IoT & Embedded Security Technical Rigor Checklist

1. **Threat Model Precision:** Distinguish passive HNDL quantum adversaries from active real-time quantum adversaries, external attackers from compromised insiders, and single-bank RAM readout from full-chip JTAG/DMA or oscilloscope DPA/EMA side channels.
2. **Protocol Lifecycle Coverage:** Ensure readers can visually trace the complete lifecycle: bootstrap/provisioning, handshake/discovery, member join, partition split/rekey, compromise detection & permanent leave/revocation, and post-partition merge.
3. **Explicit Risks & Unsolved Real-World Problems Table/Subsection:** Dedicated coverage of:
   - Cryptographic trade-offs (e.g., classical vs. PQ signatures, key-ID truncation, multi-recipient ephemeral reuse, insider revocation abuse / quorum governance);
   - Wireless/PHY vulnerabilities (fragmentation cliff, selective jamming of multi-chunk control frames, lack of broadcast MAC ACKs);
   - Microcontroller constraints (heap fragmentation over long missions, CPU/battery DoS from expensive PQC verification, Flash/eFuse provisioning, non-volatile anti-rollback across brownouts);
   - Evaluation boundaries (benchtop HIL vs. multi-node outdoor flight, lack of formal Tamarin/ProVerif proofs or DPA oscilloscope testing).
4. **Data & Hardware Fidelity:** Separate physically measured silicon benchmarks from host-simulated or analytical figures. Never round away unfavorable failure regimes (e.g., 0% success at 10–15% loss without NACK).

## 4. Figure & Visual Design Rules (IEEE Two-Column Clarity)

1. **Low Text Density:** Keep box labels concise (target 3–6 words per line, at most 3–4 lines per box). Never pack full paragraphs inside SVG rectangles.
2. **Readable Typography at Column Width:** Use clean sans-serif labels ($\ge 10.5\text{–}12\text{ px}$ in a ~1000 px wide viewBox), generous padding, and clear visual hierarchy (titles, step numbers, color-coded security zones).
3. **One Concept per Figure:** Separate frame byte layouts, protocol handshake/join/leave/compromise sequence flows, split-merge topology, memory architecture, and empirical plots rather than overloading one diagram.

## 5. Execution Workflow

1. Read the full manuscript and run an automated check for `!`, Abstract bold spans, AI cliché words, backticked numbers/units, and em-dash density.
2. Tighten prose section-by-section, cutting redundancy while keeping 100% of verified formulas, numbers, and citations intact.
3. Verify every figure visually after PDF/SVG export for clipping, overlap, and readability.
4. Audit LaTeX/BibTeX compilation (zero undefined citations, zero brace imbalances, 100% clickable DOI/URL references).
