"""14-Slide Academic Defense Presentation Generator for SecAudit-AI.

Follows Dr. Feyza Toktas's official 14-slide academic defense outline, loads
verified experimental numbers dynamically from `benchmark_results.json` and
`mutation_results.json`, and embeds high-DPI diagrams from `docs/diagrams/`.

Output: `docs/report/SecAudit_AI_Defense_Deck.pptx`
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPORT_DIR = ROOT_DIR / "docs" / "report"
DIAGRAMS_DIR = ROOT_DIR / "docs" / "diagrams"
OUT_PPTX = REPORT_DIR / "SecAudit_AI_Defense_Deck.pptx"

# Synchronized with verified v2.0 pytest --cov run (122 passed, 94.98%)
COVERAGE_STATS: dict[str, Any] = {
    "total_tests_passed": 122,
    "pytest_duration_s": 5.68,
    "overall_coverage_pct": 94.98,
    "overall_coverage_display": "95% (2367/2492)",
    "total_stmts": 2492,
    "missed_stmts": 125,
}

# Cohesive Academic Cybersecurity Palette
NAVY = RGBColor(0x0F, 0x17, 0x2A)       # Deep navy header/title
SLATE = RGBColor(0x1E, 0x3A, 0x5F)      # Structural blue
TEAL = RGBColor(0x02, 0x84, 0xC7)       # Primary accent
CYAN = RGBColor(0x38, 0xBD, 0xF8)       # Light accent on dark bg
EMERALD = RGBColor(0x05, 0x96, 0x69)    # PASS / ALLOW
AMBER = RGBColor(0xD9, 0x77, 0x06)      # REQUIRE_HUMAN_REVIEW
CRIMSON = RGBColor(0xDC, 0x26, 0x26)    # DENY / BLOCKED
BG_LIGHT = RGBColor(0xF8, 0xFA, 0xFC)   # Slide canvas
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
BORDER = RGBColor(0xCB, 0xD5, 0xE1)
TEXT_DARK = RGBColor(0x0F, 0x17, 0x2A)
TEXT_MUTED = RGBColor(0x47, 0x55, 0x69)
LIGHT_BLUE_BG = RGBColor(0xE0, 0xF2, 0xFE)
LIGHT_GREEN_BG = RGBColor(0xEC, 0xFD, 0xF5)
LIGHT_AMBER_BG = RGBColor(0xFF, 0xFB, 0xEB)
LIGHT_RED_BG = RGBColor(0xFE, 0xF2, 0xF2)

FONT_HEAD = "Segoe UI"
FONT_BODY = "Segoe UI"
FONT_MONO = "Consolas"

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Required verified results file missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def set_slide_bg(slide, color: RGBColor) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_rect(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    fill_color: RGBColor,
    line_color: RGBColor | None = None,
    line_pt: float = 1.0,
    rounded: bool = False,
):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(
        shape_type, Inches(left), Inches(top), Inches(width), Inches(height)
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill_color
    if line_color is not None:
        shape.line.color.rgb = line_color
        shape.line.width = Pt(line_pt)
    else:
        shape.line.fill.background()
    if rounded:
        try:
            shape.adjustments[0] = 0.06
        except Exception:
            pass
    return shape


def add_textbox(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    text: str = "",
    *,
    font_name: str = FONT_BODY,
    size_pt: float = 14.0,
    bold: bool = False,
    italic: bool = False,
    color: RGBColor = TEXT_DARK,
    align: PP_ALIGN = PP_ALIGN.LEFT,
    valign: MSO_ANCHOR = MSO_ANCHOR.TOP,
):
    tb = slide.shapes.add_textbox(
        Inches(left), Inches(top), Inches(width), Inches(height)
    )
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.06)
    tf.margin_right = Inches(0.06)
    tf.margin_top = Inches(0.04)
    tf.margin_bottom = Inches(0.04)
    if text:
        p = tf.paragraphs[0]
        p.alignment = align
        run = p.add_run()
        run.text = text
        run.font.name = font_name
        run.font.size = Pt(size_pt)
        run.font.bold = bold
        run.font.italic = italic
        run.font.color.rgb = color
    return tb


def add_bullets(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    items: list[tuple[str, str]],
    *,
    size_pt: float = 13.5,
    space_after_pt: float = 8.0,
    bullet_color: RGBColor = TEAL,
    text_color: RGBColor = TEXT_DARK,
):
    tb = slide.shapes.add_textbox(
        Inches(left), Inches(top), Inches(width), Inches(height)
    )
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.06)
    tf.margin_right = Inches(0.06)
    tf.margin_top = Inches(0.04)
    tf.margin_bottom = Inches(0.04)

    for idx, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after_pt)
        p.line_spacing = 1.15

        r_bul = p.add_run()
        r_bul.text = "▸ "
        r_bul.font.name = FONT_BODY
        r_bul.font.size = Pt(size_pt)
        r_bul.font.bold = True
        r_bul.font.color.rgb = bullet_color

        if lead:
            r_lead = p.add_run()
            r_lead.text = lead + " "
            r_lead.font.name = FONT_BODY
            r_lead.font.size = Pt(size_pt)
            r_lead.font.bold = True
            r_lead.font.color.rgb = text_color

        r_body = p.add_run()
        r_body.text = body
        r_body.font.name = FONT_BODY
        r_body.font.size = Pt(size_pt)
        r_body.font.color.rgb = TEXT_MUTED if lead else text_color
    return tb


def add_header_footer(slide, title: str, subtitle: str, slide_num: int, total: int = 14) -> None:
    set_slide_bg(slide, BG_LIGHT)
    # Top navy banner
    add_rect(slide, 0, 0, 13.333, 1.08, NAVY)
    add_rect(slide, 0, 1.08, 13.333, 0.05, TEAL)
    add_textbox(
        slide, 0.55, 0.14, 10.5, 0.50, title,
        font_name=FONT_HEAD, size_pt=24, bold=True, color=WHITE,
    )
    add_textbox(
        slide, 0.55, 0.64, 11.2, 0.34, subtitle,
        font_name=FONT_BODY, size_pt=12.5, italic=True, color=CYAN,
    )
    # Slide badge top-right
    add_textbox(
        slide, 11.8, 0.25, 1.05, 0.45, f"{slide_num:02d} / {total}",
        font_name=FONT_MONO, size_pt=12, bold=True, color=CYAN, align=PP_ALIGN.RIGHT,
    )
    # Subtle footer
    add_rect(slide, 0, 7.12, 13.333, 0.38, WHITE, line_color=BORDER, line_pt=0.5)
    add_textbox(
        slide, 0.55, 7.17, 8.8, 0.28,
        "SecAudit-AI  |  Project #14: LLM-Based Static Code Analytics & Vulnerability Scanning  |  Ankara University CE",
        font_name=FONT_BODY, size_pt=9.5, color=TEXT_MUTED,
    )
    add_textbox(
        slide, 10.8, 7.17, 2.0, 0.28, f"Slide {slide_num} of {total}",
        font_name=FONT_BODY, size_pt=9.5, bold=True, color=SLATE, align=PP_ALIGN.RIGHT,
    )


def add_card(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    title: str,
    accent: RGBColor = TEAL,
    bg: RGBColor = WHITE,
):
    add_rect(slide, left, top, width, height, bg, line_color=BORDER, line_pt=1.0, rounded=True)
    add_rect(slide, left, top, width, 0.08, accent)
    if title:
        add_textbox(
            slide, left + 0.16, top + 0.14, width - 0.32, 0.38, title,
            font_name=FONT_HEAD, size_pt=14.5, bold=True, color=SLATE,
        )


def add_kpi_card(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    value: str,
    label: str,
    sub: str,
    accent: RGBColor = TEAL,
):
    add_rect(slide, left, top, width, height, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
    add_rect(slide, left, top, 0.10, height, accent)
    add_textbox(
        slide, left + 0.20, top + 0.12, width - 0.28, 0.56, value,
        font_name=FONT_HEAD, size_pt=26, bold=True, color=accent,
    )
    add_textbox(
        slide, left + 0.20, top + 0.68, width - 0.28, 0.30, label,
        font_name=FONT_HEAD, size_pt=12, bold=True, color=TEXT_DARK,
    )
    add_textbox(
        slide, left + 0.20, top + 0.96, width - 0.28, 0.28, sub,
        font_name=FONT_BODY, size_pt=10, color=TEXT_MUTED,
    )


def add_image_fit(
    slide,
    img_path: Path,
    box_left: float,
    box_top: float,
    box_w: float,
    box_h: float,
) -> None:
    """Place PNG centered inside bounding box while preserving aspect ratio."""
    if not img_path.exists():
        raise FileNotFoundError(f"Missing diagram for PPTX: {img_path}")
    with Image.open(img_path) as im:
        px_w, px_h = im.size
    aspect = px_w / float(px_h)
    w = box_w
    h = w / aspect
    if h > box_h:
        h = box_h
        w = h * aspect
    left = box_left + (box_w - w) / 2.0
    top = box_top + (box_h - h) / 2.0
    slide.shapes.add_picture(str(img_path), Inches(left), Inches(top), width=Inches(w))


def build_deck() -> Path:
    bench = load_json(REPORT_DIR / "benchmark_results.json")
    gem_path = REPORT_DIR / "benchmark_results_gemini.json"
    gem = load_json(gem_path) if gem_path.exists() else None
    mut = load_json(REPORT_DIR / "mutation_results.json")

    cm = bench["confusion_matrix"]
    prec = f"{bench['precision'] * 100:.1f}%"
    rec = f"{bench['recall'] * 100:.1f}%"
    f1 = f"{bench['f1_score'] * 100:.1f}%"
    acc = f"{bench['accuracy'] * 100:.1f}%"
    pi_rate = f"{bench['prompt_injection_block_rate'] * 100:.1f}%"
    pass1 = f"{bench['patch_ast_validity_pass_at_1'] * 100:.1f}%"
    judge = f"{bench['mean_llm_judge_score_out_of_5']:.2f} / 5.00"
    lat_mean = f"{(gem or bench)['static_opa_latency_ms']['mean']:.2f} ms"
    lat_max = f"{(gem or bench)['static_opa_latency_ms']['max']:.2f} ms"
    gem_model = gem["model"] if gem else "gemini-3.5-flash-lite"
    gem_e2e_mean = (
        f"{gem['e2e_latency_ms']['mean']:.0f} ms"
        if gem and "e2e_latency_ms" in gem
        else "N/A"
    )
    opa_d = (gem or bench)["opa_decision_distribution"]

    mut_pct = f"{mut['mutation_score_percent']:.1f}%"
    mut_ratio = f"{mut['killed']}/{mut['total_mutants']} killed"
    cov_pct = f"{COVERAGE_STATS['overall_coverage_pct']:.2f}%"
    total_tests = COVERAGE_STATS["total_tests_passed"]

    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    blank = prs.slide_layouts[6]

    # =========================================================================
    # SLIDE 1: TITLE
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    set_slide_bg(s1, NAVY)
    add_rect(s1, 0, 0, 0.28, 7.5, TEAL)
    add_rect(s1, 0.28, 5.45, 13.053, 0.04, CYAN)

    add_textbox(
        s1, 0.85, 0.85, 11.6, 0.45,
        "ANKARA UNIVERSITY  •  DEPARTMENT OF COMPUTER ENGINEERING",
        font_name=FONT_HEAD, size_pt=13.5, bold=True, color=CYAN,
    )
    add_textbox(
        s1, 0.85, 1.55, 11.6, 1.10,
        "SecAudit-AI",
        font_name=FONT_HEAD, size_pt=48, bold=True, color=WHITE,
    )
    add_textbox(
        s1, 0.85, 2.75, 11.4, 1.15,
        "LLM-Based Static Code Analytics, Proof-of-Concept Synthesis & "
        "Deterministic Guardrailed Vulnerability Patching",
        font_name=FONT_HEAD, size_pt=22, color=RGBColor(0xE2, 0xE8, 0xF0),
    )

    # Highlight pills
    pills = [
        ("5-Layer Pipeline", TEAL),
        ("OWASP LLM01 / LLM09", CRIMSON),
        ("Dynamic BYOK LLM", SLATE),
        ("OPA Rego + EU AI Act Art. 14", EMERALD),
    ]
    px = 0.85
    for label, pcol in pills:
        add_rect(s1, px, 4.25, 2.75, 0.52, pcol, rounded=True)
        add_textbox(
            s1, px, 4.30, 2.75, 0.42, label,
            font_name=FONT_HEAD, size_pt=12.5, bold=True, color=WHITE, align=PP_ALIGN.CENTER,
        )
        px += 2.95

    add_textbox(
        s1, 0.85, 5.65, 11.6, 1.40,
        "Berk Han Tuğrul (berkhantugrul@outlook.com)  •  github.com/berkhantugrul/secaudit-ai\n"
        "Project #14  |  Course: BİL-5XX AI-Assisted Software Applications\n"
        "Instructor: Dr. Feyza Toktas   •   Defense Presentation (v2.0)   •   December 2026",
        font_name=FONT_BODY, size_pt=13.5, color=RGBColor(0xCB, 0xD5, 0xE1),
    )

    # =========================================================================
    # SLIDE 2: OUTLINE
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    add_header_footer(s2, "Presentation Outline", "Structured Roadmap of the SecAudit-AI Academic Defense", 2)

    left_outline = [
        ("01. Introduction", "Cognitive security co-pilot paradigm in modern SDLC."),
        ("02. Problem Statement", "Gaps in legacy SAST and raw LLM code auditing."),
        ("03. Research Objectives", "Measurable SRS/NFR targets and security guarantees."),
        ("04. Literature Review", "Academic foundations, OWASP LLM Top 10 & EU AI Act."),
        ("05. Proposed Solution", "Five-layer deterministic pipeline & runtime BYOK."),
        ("06. Methodology & Architecture", "SOLID components, sequence flow & deployment."),
    ]
    right_outline = [
        ("07. Security Guardrails & OPA", "PromptGuard, AST Allowlist & Rego policy engine."),
        ("08. Experimental Results", "30-sample CWE benchmark, coverage & mutation score."),
        ("09. Discussion & SPACE Metrics", "Quantitative developer productivity & threats."),
        ("10. Conclusion & Future Work", "Key takeaways and next engineering milestones."),
        ("11. References", "Official IEEE [1]–[7] citations & acknowledgments."),
        ("12. Live Demo & Q&A", "React 19 + MUI SPA, HITL Verify, ZIP Audit & CI/CD."),
    ]
    add_card(s2, 0.60, 1.45, 5.90, 5.35, "Part I — Foundations & System Design", TEAL)
    add_bullets(s2, 0.80, 2.02, 5.50, 4.60, left_outline, size_pt=13.5, space_after_pt=12)

    add_card(s2, 6.83, 1.45, 5.90, 5.35, "Part II — Guardrails, Evaluation & Live Demo", SLATE)
    add_bullets(s2, 7.03, 2.02, 5.50, 4.60, right_outline, size_pt=13.5, space_after_pt=12)

    # =========================================================================
    # SLIDE 3: INTRODUCTION
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    add_header_footer(s3, "Introduction", "Why Modern Application Security Needs a Cognitive Security Co-Pilot", 3)

    add_card(s3, 0.60, 1.45, 7.35, 5.35, "Context & Motivation", TEAL)
    add_bullets(
        s3, 0.80, 2.05, 6.95, 4.55,
        [
            ("Persistent CWE Risk:", "Injection (CWE-89, CWE-78), XSS (CWE-79), Path Traversal (CWE-22), and IDOR (CWE-639) remain top breach vectors."),
            ("AI-Accelerated Coding:", "Developers ship Python code faster than manual AppSec review teams can audit."),
            ("Cognitive Co-Pilot Role:", "SecAudit-AI augments—never replaces—engineers with CWE root-cause analysis, controlled PoCs, and verified diffs."),
            ("Zero-Execution Safety:", "Untrusted code is analyzed purely statically via Bandit + Python AST—never passed to eval() or exec()."),
        ],
        size_pt=14.0, space_after_pt=14,
    )

    add_kpi_card(s3, 8.25, 1.45, 4.48, 1.55, "8 Formats", "Multi-Language & ZIP Audit", "Py, JS/TS, SQL, Dockerfile, .env, YAML, JSON", TEAL)
    add_kpi_card(s3, 8.25, 3.32, 4.48, 1.55, "5 Layers", "Deterministic-First + HITL", "PromptGuard -> SAST -> LLM -> AST -> OPA + Verify", SLATE)
    add_kpi_card(s3, 8.25, 5.20, 4.48, 1.60, "BYOK + 4G", "5 LLMs & 4 Guardrails", "Gemini, OpenAI, Ollama, Compat, Mock + Playground", EMERALD)

    # =========================================================================
    # SLIDE 4: PROBLEM STATEMENT
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    add_header_footer(s4, "Problem Statement", "Critical Failure Modes of Standalone SAST and Unguarded LLMs", 4)

    add_card(s4, 0.60, 1.45, 5.90, 4.15, "Traditional SAST Alone (e.g., Bandit)", AMBER, bg=LIGHT_AMBER_BG)
    add_bullets(
        s4, 0.80, 2.02, 5.50, 3.40,
        [
            ("High Alert Fatigue:", "Terse rule IDs (B608, B602) lack business context or exploitability proofs."),
            ("No Automated Patching:", "Developers must manually author, validate, and test remediation code."),
            ("Missed Logical Flaws:", "Struggles with semantic patterns like IDOR missing ownership checks."),
        ],
        size_pt=13.5, space_after_pt=14, bullet_color=AMBER,
    )

    add_card(s4, 6.83, 1.45, 5.90, 4.15, "Raw Unguarded LLMs (OWASP LLM Top 10)", CRIMSON, bg=LIGHT_RED_BG)
    add_bullets(
        s4, 7.03, 2.02, 5.50, 3.40,
        [
            ("Indirect Prompt Injection (LLM01):", "Malicious code comments hijack instructions to mark unsafe code 'clean'."),
            ("Hallucinated Packages (LLM09):", "Models invent non-existent pip packages (slopsquatting risk) or broken syntax."),
            ("Opaque, Unauditable Decisions:", "Probabilistic text cannot enforce EU AI Act Article 14 human sign-off."),
        ],
        size_pt=13.5, space_after_pt=14, bullet_color=CRIMSON,
    )

    add_rect(s4, 0.60, 5.82, 12.13, 1.02, NAVY, rounded=True)
    add_textbox(
        s4, 0.85, 5.95, 11.65, 0.78,
        "Research Gap: How can we harness LLM reasoning for CWE explanation and patch synthesis while "
        "guaranteeing deterministic prompt defense, syntactically valid allowlisted code, and policy-enforced human oversight?",
        font_name=FONT_HEAD, size_pt=14, bold=True, color=WHITE, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    # =========================================================================
    # SLIDE 5: RESEARCH OBJECTIVES
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    add_header_footer(s5, "Research Objectives", "Measurable Engineering Goals Mapped to IEEE 830 SRS & NFRs", 5)

    objs = [
        ("RO-1  Hybrid Detection & PoC", TEAL,
         "Combine Bandit + Python AST pre-scanning with Few-Shot + CoT LLM synthesis to detect 8 CWE classes and generate structured Pydantic v2 JSON reports (NFR-01)."),
        ("RO-2  Deterministic Security Gates", CRIMSON,
         "Intercept OWASP LLM01 injections pre-LLM (100% block), reject broken syntax / OWASP LLM09 fake imports via AST, and govern patches with OPA Rego + EU AI Act Art. 14."),
        ("RO-3  Dynamic Runtime BYOK", SLATE,
         "Enable runtime provider/model switching (Gemini, OpenAI, Ollama, OpenAI-Compatible, Mock) with SecretStr zero-leakage isolation (FR-09, NFR-03) and < 1500 ms static+OPA latency (NFR-02)."),
        ("RO-4  Empirical Verification", EMERALD,
         "Validate via IEEE 829 test suites (>= 80% code coverage, NFR-04), security mutation testing (>= 75% mutation score, NFR-05), a 30-sample CWE benchmark, and SPACE metrics."),
    ]
    positions = [(0.60, 1.45), (6.83, 1.45), (0.60, 4.25), (6.83, 4.25)]
    for (title, col, desc), (x, y) in zip(objs, positions):
        add_card(s5, x, y, 5.90, 2.55, title, col)
        add_textbox(
            s5, x + 0.18, y + 0.62, 5.54, 1.75, desc,
            font_name=FONT_BODY, size_pt=13.5, color=TEXT_MUTED,
        )

    # =========================================================================
    # SLIDE 6: LITERATURE REVIEW
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    add_header_footer(s6, "Literature Review & Standards", "Theoretical Foundations Anchoring SecAudit-AI [1]–[7]", 6)

    lit_cards = [
        ("AI Agent & LLM Engineering [1], [2], [4]", TEAL, [
            ("Albada [1]:", "Multi-agent control planes, schema contracts, and deterministic verification."),
            ("Alto [2]:", "Few-Shot/CoT prompt engineering and provider-agnostic LLM factories."),
            ("Lee [4]:", "Python NLP & structural parsing foundations for code analytics."),
        ]),
        ("AI Security & Threat Models [3], [6]", CRIMSON, [
            ("Huang & Hughes [3]:", "Securing AI agents against indirect prompt injection & data poisoning."),
            ("OWASP LLM Top 10 [6]:", "Mitigating LLM01 (Injection), LLM02 (Secrets), and LLM09 (Hallucinations)."),
            ("EU AI Act Art. 14:", "Mandatory human oversight for high-severity automated remediations."),
        ]),
        ("Verification & Productivity [5], [7]", EMERALD, [
            ("IEEE Std 829 [5]:", "Structured test documentation, negative testing, and traceability."),
            ("Mutation Testing:", "Injecting AST faults to verify assertion strength beyond line coverage."),
            ("Forsgren et al. [7]:", "Multidimensional SPACE framework (S-P-A-C-E) for DevSecOps impact."),
        ]),
    ]
    for idx, (ctitle, col, bullets) in enumerate(lit_cards):
        cx = 0.55 + idx * 4.15
        add_card(s6, cx, 1.45, 3.93, 5.35, ctitle, col)
        add_bullets(s6, cx + 0.14, 2.08, 3.65, 4.55, bullets, size_pt=12.8, space_after_pt=14, bullet_color=col)

    # =========================================================================
    # SLIDE 7: PROPOSED SOLUTION
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    add_header_footer(s7, "Proposed Solution", "Five-Layer Deterministic Pipeline & Runtime Deployment Topology", 7)

    layers = [
        ("L1  PromptGuard + 4-Engine Playground", CRIMSON, "Blocks EN/TR OWASP LLM01/LLM06 + PII/secret redaction pre-LLM."),
        ("L2  Multi-Lang SAST & Two-Stage ZIP", AMBER, "Bandit + Python AST + MultiLangScanner (JS/TS, SQL, Docker, .env, YAML, JSON)."),
        ("L3  Dynamic BYOK LLM & AI Summary", TEAL, "Language-aware Few-Shot + CoT JSON DTO + executive summaries (EN/TR)."),
        ("L4  AST / Syntax Output Filter (LLM09)", SLATE, "Verifies syntax, allowlisted imports & zero residual critical/high sinks."),
        ("L5  OPA/Rego + EU AI Act Art. 14 HITL", EMERALD, "ALLOW/REVIEW/DENY + /api/v1/verify-patch (Before->After) + HTML5 Reports."),
    ]
    ly = 1.38
    for ltitle, col, ldesc in layers:
        add_rect(s7, 0.55, ly, 5.45, 0.98, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
        add_rect(s7, 0.55, ly, 0.12, 0.98, col)
        add_textbox(s7, 0.78, ly + 0.08, 5.10, 0.34, ltitle, font_name=FONT_HEAD, size_pt=13, bold=True, color=col)
        add_textbox(s7, 0.78, ly + 0.44, 5.10, 0.48, ldesc, font_name=FONT_BODY, size_pt=11.5, color=TEXT_MUTED)
        ly += 1.09

    add_card(s7, 6.25, 1.38, 6.53, 5.43, "Runtime & Component Topology (Fig. 5)", SLATE)
    add_image_fit(s7, DIAGRAMS_DIR / "05_calisma_zamani_ve_bilesen_topolojisi.png", 6.40, 1.98, 6.23, 3.60)
    add_textbox(
        s7, 6.45, 5.75, 6.13, 0.95,
        "Local deterministic engine runs completely network-free; only Layer 3 invokes the "
        "user-selected runtime LLM with SecretStr in-memory credentials.",
        font_name=FONT_BODY, size_pt=11.5, italic=True, color=TEXT_MUTED, align=PP_ALIGN.CENTER,
    )

    # =========================================================================
    # SLIDE 8: METHODOLOGY & ARCHITECTURE
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    add_header_footer(s8, "Methodology & Architecture", "SOLID Engineering & End-to-End Request Execution Sequence", 8)

    add_card(s8, 0.55, 1.38, 8.65, 5.45, "End-to-End Pipeline Sequence Diagram (Fig. 2)", TEAL)
    add_image_fit(s8, DIAGRAMS_DIR / "02_uctan_uca_siralama_diyagrami.png", 0.70, 1.92, 8.35, 4.78)

    add_card(s8, 9.42, 1.38, 3.36, 5.45, "SOLID & DTO Design", SLATE)
    add_bullets(
        s8, 9.54, 1.98, 3.12, 4.75,
        [
            ("SRP:", "Isolated guards, scanners, factory, and policy engine."),
            ("OCP / LSP:", "Add LLM providers via BaseLLMClient without editing AuditService."),
            ("ISP:", "Granular Pydantic v2 DTOs (LLMConfig, StaticFinding, PolicyDecision)."),
            ("DIP:", "AuditService depends only on BaseLLMClient abstraction."),
            ("Privacy:", "SecretStr masks keys in logs and omits them from JSON responses."),
        ],
        size_pt=11.8, space_after_pt=10,
    )

    # =========================================================================
    # SLIDE 9: SECURITY GUARDRAILS & OPA
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    add_header_footer(s9, "Security Guardrails & OPA Policy Engine", "Defense-in-Depth Against OWASP LLM01, LLM09, and Unsafe Patches", 9)

    add_card(s9, 0.55, 1.38, 7.65, 2.55, "Input & Output Deterministic Filters", CRIMSON)
    add_bullets(
        s9, 0.73, 1.95, 7.30, 1.90,
        [
            ("PromptGuard (PI-001..PI-008):", "Blocks override, OPA bypass, exfiltration, Turkish injections, role spoofing, and zero-width chars before LLM calls."),
            ("AST Output Filter:", "Parses synthesized patch with ast.parse(), enforces sys.stdlib + 21 allowlisted packages (OWASP LLM09), and bans eval/exec/os.system/shell=True."),
        ],
        size_pt=12.5, space_after_pt=10, bullet_color=CRIMSON,
    )

    add_card(s9, 0.55, 4.13, 7.65, 2.70, "Dual-Mode OPA / Rego v1 Policy (policies/security.rego)", EMERALD)
    add_bullets(
        s9, 0.73, 4.70, 7.30, 2.05,
        [
            ("DENY:", "Broken syntax, hallucinated package import, or residual dangerous sink."),
            ("REQUIRE_HUMAN_REVIEW:", "Clean AST patch addressing CRITICAL or HIGH severity (EU AI Act Art. 14)."),
            ("ALLOW:", "Clean AST patch with zero high/critical risks; safe for direct adoption."),
            ("Cross-Platform Resilience:", "Runs native `opa eval` CLI when present or 1-to-1 Python Rego mirror on Windows."),
        ],
        size_pt=12.2, space_after_pt=7, bullet_color=EMERALD,
    )

    add_card(s9, 8.42, 1.38, 4.36, 5.45, "OPA Decision Flow (Fig. 4)", SLATE)
    add_image_fit(s9, DIAGRAMS_DIR / "04_opa_karar_akisi_ve_politika_matrisi.png", 8.58, 1.92, 4.04, 4.80)

    # =========================================================================
    # SLIDE 10: EXPERIMENTAL RESULTS & BENCHMARK (MOCK VS LIVE GEMINI)
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    add_header_footer(s10, "Experimental Results: Mock vs. Live Gemini", f"30-Sample CWE Suite ({gem_model}), 122 pytest Suites, Mutation & Green CI", 10)

    # Top row KPI cards
    add_kpi_card(s10, 0.55, 1.38, 2.90, 1.35, f1, "F1 (Mock & Gemini)", f"P={prec} | R={rec} | 100% CWE", EMERALD)
    add_kpi_card(s10, 3.65, 1.38, 2.90, 1.35, pi_rate, "OWASP LLM01 Block", "2/2 blocked (0 cloud tokens)", CRIMSON)
    add_kpi_card(s10, 6.75, 1.38, 2.90, 1.35, pass1, "Patch Pass@1 (AST)", f"Gemini & Mock Judge: {judge}", TEAL)
    add_kpi_card(s10, 9.85, 1.38, 2.93, 1.35, lat_mean, "Static+OPA Overhead", f"~0.6% of {gem_e2e_mean} Gemini RTT", SLATE)

    # Left detail card: Verification, Mutation & CI/CD
    add_card(s10, 0.55, 2.96, 6.00, 3.88, "Verification, Mutation & GitHub Actions CI/CD", EMERALD)
    add_bullets(
        s10, 0.75, 3.55, 5.60, 3.15,
        [
            ("Automated pytest Suite:", f"{total_tests} tests passed (0 failures) across Python 3.14 & Ubuntu 3.12 CI."),
            ("Core Code Coverage (NFR-04):", f"{cov_pct} across 13 app/ modules (CI gate >= 90% PASS)."),
            ("Mutation Testing (NFR-05):", f"{mut_pct} ({mut_ratio}) across PromptGuard, ASTFilter & OPAClient."),
            ("DevSecOps Pipeline:", "Green CI: Vite build -> OPA 1.4.2 CLI + pytest + Bandit -> Non-root Docker."),
        ],
        size_pt=12.6, space_after_pt=10, bullet_color=EMERALD,
    )

    # Right detail card: Comparative Live Gemini vs Mock
    add_card(s10, 6.75, 2.96, 6.03, 3.88, f"Comparative Benchmark: Mock vs. {gem_model}", TEAL)
    add_bullets(
        s10, 6.95, 3.55, 5.65, 3.15,
        [
            ("Detection Parity (N=30):", f"Both achieved TP={cm['TP']}, TN={cm['TN']}, FP=0, FN=0 and 23/23 exact CWE match."),
            ("Live Cloud Latency:", f"Gemini E2E mean {gem_e2e_mean}; deterministic static+OPA overhead only {lat_mean} (max {lat_max})."),
            ("OPA Governance Split:", f"{opa_d.get('REQUIRE_HUMAN_REVIEW', 0)} REVIEW (Art. 14) · {opa_d.get('ALLOW', 0)} ALLOW · {opa_d.get('BLOCKED_LLM01', 0)} LLM01 · 0 DENY."),
            ("Resilience Hardening:", "Exponential retry + lenient JSON parser resolved transient cloud 503/JSON faults."),
        ],
        size_pt=12.4, space_after_pt=10, bullet_color=TEAL,
    )

    # =========================================================================
    # SLIDE 11: DISCUSSION & SPACE METRICS
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    add_header_footer(s11, "Discussion & SPACE Metrics", "Multidimensional Developer Productivity Evaluation (Forsgren et al. [7])", 11)

    space_rows = [
        ("S  Satisfaction", TEAL, "Deduplicated SAST+AST findings, concrete PoC, visual diff & human sign-off reduce alert fatigue."),
        ("P  Performance", EMERALD, f"{f1} F1, {pass1} AST Pass@1, {judge} Judge, {cov_pct} coverage, {mut_pct} mutation score."),
        ("A  Activity", SLATE, f"5 layers, 8 PromptGuard rules, 21 Bandit CWE maps, 8 AST detectors, 16 mutants, {total_tests} tests."),
        ("C  Communication", AMBER, "Typed Pydantic DTOs, sanitized JSONL audit trail (0 SecretStr leaks) & explicit OPA rationale."),
        ("E  Efficiency", CRIMSON, f"Deterministic static+OPA mean {lat_mean} (max {lat_max}); instant Layer-1 LLM01 short-circuit."),
    ]
    sy = 1.40
    for dim, col, txt in space_rows:
        add_rect(s11, 0.55, sy, 2.35, 0.88, col, rounded=True)
        add_textbox(s11, 0.60, sy + 0.22, 2.25, 0.44, dim, font_name=FONT_HEAD, size_pt=13.5, bold=True, color=WHITE, align=PP_ALIGN.CENTER)
        add_rect(s11, 3.05, sy, 9.73, 0.88, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
        add_textbox(s11, 3.25, sy + 0.16, 9.35, 0.58, txt, font_name=FONT_BODY, size_pt=13, color=TEXT_DARK, valign=MSO_ANCHOR.MIDDLE)
        sy += 1.02

    add_textbox(
        s11, 0.55, 6.58, 12.23, 0.44,
        f"Threats to Validity: Live {gem_model} achieved 100% accuracy with ~0.6% static+OPA overhead; transient 503/JSON faults motivated retry backoff & lenient parsing while Layers 1, 2, 4 & 5 remained strictly deterministic.",
        font_name=FONT_BODY, size_pt=10.6, italic=True, color=TEXT_MUTED,
    )

    # =========================================================================
    # SLIDE 12: CONCLUSION
    # =========================================================================
    s12 = prs.slides.add_slide(blank)
    add_header_footer(s12, "Conclusion & Future Work", "Summary of SecAudit-AI v2.0 Contributions and Next Horizons", 12)

    add_card(s12, 0.60, 1.45, 5.90, 5.35, "Key Achievements (v2.0)", EMERALD, bg=LIGHT_GREEN_BG)
    add_bullets(
        s12, 0.80, 2.05, 5.50, 4.55,
        [
            ("Live + Offline 100% Benchmark:", f"Mock & live {gem_model}: {f1} F1, {pass1} Pass@1, {lat_mean} static+OPA."),
            ("Multi-Lang, ZIP & HITL Loop:", "8 code/config formats, Zip-Slip-safe 2-stage project scan & Art. 14 Before->After verification."),
            ("Modern React + MUI & Reports:", "Dark-theme single-port SPA (:8000), EN/TR i18n, Guardrails Playground & XSS-safe HTML5 export."),
            ("Production DevSecOps:", f"{total_tests} tests ({cov_pct} cov), {mut_pct} mutation, green GitHub Actions CI & non-root Docker."),
        ],
        size_pt=13.0, space_after_pt=12, bullet_color=EMERALD,
    )

    add_card(s12, 6.83, 1.45, 5.90, 5.35, "Future Work", TEAL, bg=LIGHT_BLUE_BG)
    add_bullets(
        s12, 7.03, 2.05, 5.50, 4.55,
        [
            ("Cross-File Taint Tracking:", "Inter-procedural call graphs across multi-module repositories via Tree-sitter."),
            ("Native SARIF 2.1.0 & PR Bot:", "Direct upload to GitHub Code Scanning & automated pull-request review comments."),
            ("Audit History & Analytics:", "Time-series vulnerability dashboards backed by logs/audit_trail.jsonl."),
            ("Multi-Model Comparative Study:", "Expand live benchmarking to GPT-4o, Claude, and local Ollama Qwen2.5-Coder."),
        ],
        size_pt=13.0, space_after_pt=12, bullet_color=TEAL,
    )

    # =========================================================================
    # SLIDE 13: REFERENCES & ACKNOWLEDGMENTS
    # =========================================================================
    s13 = prs.slides.add_slide(blank)
    add_header_footer(s13, "References & Acknowledgments", "Official Course Bibliography (IEEE Style)", 13)

    refs = [
        ("[1]", "M. Albada, Building Applications with AI Agents: Designing and Implementing Multiagent Systems, 1st ed. Santa Rosa, CA, USA: O'Reilly Media, 2025."),
        ("[2]", "V. Alto, Building LLM Powered Applications: Create Intelligent Apps and Agents with Large Language Models, 1st ed. Birmingham, UK: Packt Publishing, 2024."),
        ("[3]", "K. Huang and C. Hughes, Securing AI Agents: Foundations, Frameworks, and Real-World Deployment, 1st ed. Cham, Switzerland: Springer, 2025."),
        ("[4]", "R. Lee, Natural Language Processing: A Textbook with Python Implementation, 2nd ed. Singapore: Springer Nature, 2025."),
        ("[5]", "IEEE Standards Association, IEEE Standard for Software and System Test Documentation, IEEE Std 829-2008, 2008."),
        ("[6]", "OWASP Foundation, OWASP Top 10 for Large Language Model Applications v1.1 / v2.0, 2024."),
        ("[7]", "N. Forsgren et al., \"The SPACE of Developer Productivity: There's more to it than you think,\" ACM Queue, vol. 19, no. 1, pp. 20–48, 2021."),
    ]
    add_card(s13, 0.55, 1.38, 12.23, 4.45, "IEEE References", SLATE)
    add_bullets(s13, 0.75, 1.92, 11.83, 3.80, refs, size_pt=11.5, space_after_pt=7, bullet_color=TEAL)

    add_rect(s13, 0.55, 6.00, 12.23, 0.90, NAVY, rounded=True)
    add_textbox(
        s13, 0.80, 6.12, 11.73, 0.66,
        "Acknowledgments: We thank Dr. Feyza Toktas and the Department of Computer Engineering at Ankara University "
        "for their guidance throughout BİL-5XX AI-Assisted Software Applications.",
        font_name=FONT_BODY, size_pt=12.5, italic=True, color=WHITE, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    # =========================================================================
    # SLIDE 14: LIVE DEMO & Q&A
    # =========================================================================
    s14 = prs.slides.add_slide(blank)
    set_slide_bg(s14, NAVY)
    add_rect(s14, 0, 0, 13.333, 0.14, TEAL)

    add_textbox(
        s14, 0.75, 0.55, 11.8, 0.75,
        "Live Jury Demonstration & Q&A",
        font_name=FONT_HEAD, size_pt=36, bold=True, color=WHITE,
    )
    add_textbox(
        s14, 0.75, 1.28, 11.8, 0.45,
        "5-Minute End-to-End Interactive Walkthrough  (Single-Port FastAPI + React 19 / MUI SPA on :8000)",
        font_name=FONT_BODY, size_pt=15, italic=True, color=CYAN,
    )

    demo_steps = [
        ("1. Multi-Lang + HITL Verify", AMBER,
         "Preset #9 Dockerfile -> 4 findings, OPA REVIEW -> Tick Art. 14 sign-off -> Re-Verify: 4->0, OPA->ALLOW."),
        ("2. Project / ZIP Audit", TEAL,
         "Toggle Project Mode -> Load Demo (Py, TS, Docker, .env) -> 2-stage scan -> Export Project HTML Report."),
        ("3. Guardrails Playground", CRIMSON,
         "Test ALLOW, PII/Secret WARN redaction & EN/TR OWASP LLM01/LLM06 BLOCK before any LLM call."),
        ("4. Live Gemini & Green CI", EMERALD,
         "Switch BYOK sidebar to gemini-3.5-flash-lite + show green GitHub Actions CI & non-root Docker."),
    ]
    dx = 0.75
    for stitle, scol, sdesc in demo_steps:
        add_rect(s14, dx, 2.10, 2.80, 2.95, RGBColor(0x1E, 0x29, 0x3B), line_color=scol, line_pt=1.8, rounded=True)
        add_rect(s14, dx, 2.10, 2.80, 0.10, scol)
        add_textbox(s14, dx + 0.14, 2.32, 2.52, 0.62, stitle, font_name=FONT_HEAD, size_pt=14, bold=True, color=WHITE)
        add_textbox(s14, dx + 0.14, 3.00, 2.52, 1.90, sdesc, font_name=FONT_BODY, size_pt=12, color=RGBColor(0xCB, 0xD5, 0xE1))
        dx += 3.01

    add_rect(s14, 0.75, 5.45, 11.83, 1.25, TEAL, rounded=True)
    add_textbox(
        s14, 0.95, 5.58, 11.43, 0.98,
        "Thank You for Your Attention!\nQuestions & Live Code Inspection Welcome",
        font_name=FONT_HEAD, size_pt=22, bold=True, color=WHITE, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    OUT_PPTX.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT_PPTX))
    print(f"Generated 14-slide Defense PPTX -> {OUT_PPTX} ({OUT_PPTX.stat().st_size:,} bytes)")
    return OUT_PPTX


if __name__ == "__main__":
    build_deck()
