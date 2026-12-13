"""14-Slide Academic Defense Presentation Generator for SecAudit-AI (EN & TR).

Follows Dr. Feyza Toktas's official 14-slide academic defense outline, loads
verified experimental numbers dynamically from benchmark_results.json,
benchmark_results_gemini.json, and mutation_results.json, and embeds high-DPI
diagrams from docs/diagrams/.

Outputs:
  - docs/report/SecAudit_AI_Defense_Deck.pptx     (English, 14 slides, code-free)
  - docs/report/SecAudit_AI_Defense_Deck_TR.pptx  (Turkish, 14 slides, code-free)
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
OUT_PPTX_EN = REPORT_DIR / "SecAudit_AI_Defense_Deck.pptx"
OUT_PPTX_TR = REPORT_DIR / "SecAudit_AI_Defense_Deck_TR.pptx"
OUT_PPTX = OUT_PPTX_EN

# Synchronized with verified v2.0 automated test & coverage run (123 passed, 95.08%)
COVERAGE_STATS: dict[str, Any] = {
    "total_tests_passed": 123,
    "pytest_duration_s": 5.82,
    "overall_coverage_pct": 95.08,
    "overall_coverage_display": "95% (2414/2539)",
    "total_stmts": 2539,
    "missed_stmts": 125,
}

STUDENT_NAME = "Berk Han Tuğrul"
STUDENT_ID = "26812608"
STUDENT_EMAIL = "berkhantugrul@outlook.com"

REFS_ALL: list[tuple[str, str]] = [
    ("[1]", "M. Albada, Building Applications with AI Agents, O'Reilly Media, 2025."),
    ("[2]", "V. Alto, Building LLM Powered Applications, Packt Publishing, 2024."),
    ("[3]", "K. Huang & C. Hughes, Securing AI Agents, Springer, 2025."),
    ("[4]", "R. Lee, Natural Language Processing with Python, 2nd ed., Springer, 2025."),
    ("[5]", "IEEE Std 829-2008, Software and System Test Documentation, 2008."),
    ("[6]", "OWASP Foundation, OWASP Top 10 for LLM Applications v1.1 / v2.0, 2024."),
    ("[7]", "N. Forsgren et al., \"The SPACE of Developer Productivity,\" ACM Queue, 2021."),
    ("[8]", "K. Greshake et al., \"Indirect Prompt Injection,\" Proc. ACM AISec '23, 2023."),
    ("[9]", "J. Spracklen et al., \"Package Hallucinations by Code LLMs,\" USENIX Security, 2025."),
    ("[10]", "H. Pearce et al., \"Zero-Shot Vulnerability Repair with LLMs,\" IEEE S&P, 2023."),
    ("[11]", "S. Ullah et al., \"LLMs Cannot Reliably Identify Vulnerabilities,\" IEEE S&P, 2024."),
    ("[12]", "Z. Li, S. Dutta & M. Naik, \"IRIS: LLM-Assisted Static Analysis,\" ICLR, 2025."),
    ("[13]", "Y. Jia & M. Harman, \"Survey of Mutation Testing,\" IEEE TSE, 2011."),
]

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

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Required verified results file missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_metrics() -> dict[str, Any]:
    bench = load_json(REPORT_DIR / "benchmark_results.json")
    gem_path = REPORT_DIR / "benchmark_results_gemini.json"
    gem = load_json(gem_path) if gem_path.exists() else None
    mut = load_json(REPORT_DIR / "mutation_results.json")

    cm = bench["confusion_matrix"]
    active = gem or bench
    return {
        "bench": bench,
        "gem": gem,
        "mut": mut,
        "cm": cm,
        "prec": f"{bench['precision'] * 100:.1f}%",
        "rec": f"{bench['recall'] * 100:.1f}%",
        "f1": f"{bench['f1_score'] * 100:.1f}%",
        "acc": f"{bench['accuracy'] * 100:.1f}%",
        "pi_rate": f"{bench['prompt_injection_block_rate'] * 100:.1f}%",
        "pass1": f"{bench['patch_ast_validity_pass_at_1'] * 100:.1f}%",
        "judge": f"{bench['mean_llm_judge_score_out_of_5']:.2f} / 5.00",
        "lat_mean": f"{active['static_opa_latency_ms']['mean']:.2f} ms",
        "lat_max": f"{active['static_opa_latency_ms']['max']:.2f} ms",
        "mock_lat_mean": f"{bench['static_opa_latency_ms']['mean']:.2f} ms",
        "gem_model": gem["model"] if gem else "gemini-3.5-flash-lite",
        "gem_e2e_mean": (
            f"{gem['e2e_latency_ms']['mean']:,.2f} ms"
            if gem and "e2e_latency_ms" in gem
            else "N/A"
        ),
        "opa_d": active["opa_decision_distribution"],
        "mut_pct": f"{mut['mutation_score_percent']:.1f}%",
        "mut_killed": mut["killed"],
        "mut_total": mut["total_mutants"],
        "mut_ratio_en": f"{mut['killed']}/{mut['total_mutants']} killed",
        "mut_ratio_tr": f"{mut['killed']}/{mut['total_mutants']} öldürüldü",
        "cov_pct": f"{COVERAGE_STATS['overall_coverage_pct']:.2f}%",
        "total_tests": COVERAGE_STATS["total_tests_passed"],
    }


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


def add_header_footer(
    slide,
    title: str,
    subtitle: str,
    slide_num: int,
    total: int = 14,
    *,
    lang: str = "en",
) -> None:
    set_slide_bg(slide, BG_LIGHT)
    # Top navy banner
    add_rect(slide, 0, 0, 13.333, 1.08, NAVY)
    add_rect(slide, 0, 1.08, 13.333, 0.05, TEAL)
    add_textbox(
        slide, 0.55, 0.14, 10.9, 0.50, title,
        font_name=FONT_HEAD, size_pt=23.5 if lang == "tr" else 24, bold=True, color=WHITE,
    )
    add_textbox(
        slide, 0.55, 0.64, 11.2, 0.34, subtitle,
        font_name=FONT_BODY, size_pt=12.0 if lang == "tr" else 12.5, italic=True, color=CYAN,
    )
    # Slide badge top-right
    add_textbox(
        slide, 11.8, 0.25, 1.05, 0.45, f"{slide_num:02d} / {total}",
        font_name=FONT_HEAD, size_pt=12, bold=True, color=CYAN, align=PP_ALIGN.RIGHT,
    )
    # Subtle footer
    add_rect(slide, 0, 7.12, 13.333, 0.38, WHITE, line_color=BORDER, line_pt=0.5)
    if lang == "tr":
        footer_left = (
            "SecAudit-AI  |  Proje #14: LLM Tabanlı Statik Kod Analizi ve Zafiyet Tarama  |  "
            "Ankara Üniversitesi Bilgisayar Mühendisliği"
        )
        footer_right = f"Slayt {slide_num} / {total}"
        left_w = 10.0
        left_pt = 9.0
    else:
        footer_left = (
            "SecAudit-AI  |  Project #14: LLM-Based Static Code Analytics & Vulnerability Scanning  |  "
            "Ankara University CE"
        )
        footer_right = f"Slide {slide_num} of {total}"
        left_w = 9.2
        left_pt = 9.5

    add_textbox(
        slide, 0.55, 7.17, left_w, 0.28, footer_left,
        font_name=FONT_BODY, size_pt=left_pt, color=TEXT_MUTED,
    )
    add_textbox(
        slide, 10.8, 7.17, 2.0, 0.28, footer_right,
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
    title_pt: float = 14.5,
):
    add_rect(slide, left, top, width, height, bg, line_color=BORDER, line_pt=1.0, rounded=True)
    add_rect(slide, left, top, width, 0.08, accent)
    if title:
        add_textbox(
            slide, left + 0.16, top + 0.14, width - 0.32, 0.38, title,
            font_name=FONT_HEAD, size_pt=title_pt, bold=True, color=SLATE,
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
    *,
    val_pt: float = 26.0,
    label_pt: float = 12.0,
    sub_pt: float = 10.0,
):
    add_rect(slide, left, top, width, height, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
    add_rect(slide, left, top, 0.10, height, accent)
    add_textbox(
        slide, left + 0.20, top + 0.12, width - 0.28, 0.56, value,
        font_name=FONT_HEAD, size_pt=val_pt, bold=True, color=accent,
    )
    add_textbox(
        slide, left + 0.20, top + 0.68, width - 0.28, 0.30, label,
        font_name=FONT_HEAD, size_pt=label_pt, bold=True, color=TEXT_DARK,
    )
    add_textbox(
        slide, left + 0.20, top + 0.96, width - 0.28, 0.32, sub,
        font_name=FONT_BODY, size_pt=sub_pt, color=TEXT_MUTED,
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


def build_deck_en(m: dict[str, Any]) -> Path:
    cm = m["cm"]
    prec = m["prec"]
    rec = m["rec"]
    f1 = m["f1"]
    pi_rate = m["pi_rate"]
    pass1 = m["pass1"]
    judge = m["judge"]
    lat_mean = m["lat_mean"]
    lat_max = m["lat_max"]
    mock_lat_mean = m["mock_lat_mean"]
    gem_model = m["gem_model"]
    gem_e2e_mean = m["gem_e2e_mean"]
    opa_d = m["opa_d"]
    mut_pct = m["mut_pct"]
    mut_ratio = m["mut_ratio_en"]
    cov_pct = m["cov_pct"]
    total_tests = m["total_tests"]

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
        f"{STUDENT_NAME}  |  Student ID: {STUDENT_ID}  |  {STUDENT_EMAIL}\n"
        "Project #14  |  Course: BİL-5XX AI-Assisted Software Applications  |  github.com/berkhantugrul/secaudit-ai\n"
        "Instructor: Dr. Feyza Toktas   •   Defense Presentation (v2.0)   •   December 2026",
        font_name=FONT_BODY, size_pt=13.5, color=RGBColor(0xCB, 0xD5, 0xE1),
    )

    # =========================================================================
    # SLIDE 2: OUTLINE (Official 14-Slide Order)
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    add_header_footer(s2, "Presentation Outline", "Structured 14-Slide Roadmap Following Official Academic Defense Standards", 2, lang="en")

    left_outline = [
        ("03. Introduction", "Cognitive security co-pilot & live React + MUI dark SPA."),
        ("04. Problem Statement", "Standalone SAST gaps (60% Recall) vs. unguarded LLMs."),
        ("05. Research Objectives", "Measurable IEEE 830 SRS/NFR targets & guarantees."),
        ("06. Literature Review", "13 peer-reviewed & standard foundations [1]–[13]."),
        ("07. Proposed Solution", "5-layer deterministic pipeline across 9 formats & BYOK."),
        ("08. Methodology", "Request sequence, SOLID design, PromptGuard & OPA Rego."),
    ]
    right_outline = [
        ("09. Results", "Bandit ablation vs. Mock & Live Gemini charts + CI/CD."),
        ("10. Discussion", "SPACE metrics, error analysis & AI integrity statement."),
        ("11. Conclusion", "Key v2.0 achievements & future research roadmap."),
        ("12. References", "Complete IEEE [1]–[13] bibliography."),
        ("13. Acknowledgments", "Institutional gratitude & open-science reproducibility."),
        ("14. Live Demo & Q&A", "C/C++ & Dockerfile HITL, ZIP Audit, Guardrails & Gemini."),
    ]
    add_card(s2, 0.60, 1.45, 5.90, 5.35, "Part I — Foundations, Solution & Methodology", TEAL)
    add_bullets(s2, 0.80, 2.02, 5.50, 4.60, left_outline, size_pt=13.2, space_after_pt=12)

    add_card(s2, 6.83, 1.45, 5.90, 5.35, "Part II — Results, Discussion & Live Demo", SLATE)
    add_bullets(s2, 7.03, 2.02, 5.50, 4.60, right_outline, size_pt=13.2, space_after_pt=12)

    # =========================================================================
    # SLIDE 3: INTRODUCTION (with Live Dark UI Screenshot)
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    add_header_footer(s3, "Introduction", "Why Modern Application Security Needs a Cognitive Security Co-Pilot", 3, lang="en")

    add_card(s3, 0.55, 1.42, 6.15, 3.60, "Context & Motivation", TEAL)
    add_bullets(
        s3, 0.75, 1.98, 5.75, 2.95,
        [
            ("Persistent CWE Risk:", "SQLi (CWE-89), XSS (CWE-79), Buffer Overflow (CWE-120), Path Traversal (CWE-22), and IDOR (CWE-639) remain top breach vectors."),
            ("Cognitive Co-Pilot Role:", "Augments engineers with CWE root-cause analysis, controlled PoCs, AI summaries, and verified diffs."),
            ("Zero-Execution Safety:", "Untrusted code is analyzed purely statically—never dynamically executed."),
        ],
        size_pt=12.6, space_after_pt=10,
    )

    add_kpi_card(s3, 0.55, 5.20, 1.95, 1.62, "9 Formats", "Multi-Lang & ZIP", "Py, JS/TS, C/C++, SQL, Docker, Env, YAML/JSON", TEAL, val_pt=20, label_pt=10.8, sub_pt=8.4)
    add_kpi_card(s3, 2.65, 5.20, 1.95, 1.62, "5 Layers", "Deterministic + HITL", "PromptGuard -> SAST -> LLM -> AST -> OPA", SLATE, val_pt=20, label_pt=10.8, sub_pt=8.4)
    add_kpi_card(s3, 4.75, 5.20, 1.95, 1.62, "BYOK + 4G", "5 LLMs & Guardrails", "Gemini, OpenAI, Ollama, Compat, Mock", EMERALD, val_pt=20, label_pt=10.8, sub_pt=8.4)

    add_card(s3, 6.92, 1.42, 5.86, 5.40, "Live Minimalist Dark SPA (React 19 + Material UI)", SLATE)
    ui_shot = DIAGRAMS_DIR / "06_ui_project_audit_dark.png"
    if ui_shot.exists():
        add_image_fit(s3, ui_shot, 7.06, 2.00, 5.58, 3.85)
    add_textbox(
        s3, 7.08, 6.00, 5.54, 0.72,
        "Single-port FastAPI + React 19 / MUI v6 SPA with EN/TR toggle, BYOK sidebar, "
        "Multi-File / ZIP Project Audit, HITL Patch Verification, and HTML5 report export.",
        font_name=FONT_BODY, size_pt=10.6, italic=True, color=TEXT_MUTED, align=PP_ALIGN.CENTER,
    )

    # =========================================================================
    # SLIDE 4: PROBLEM STATEMENT
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    add_header_footer(s4, "Problem Statement", "Critical Failure Modes of Standalone SAST and Unguarded LLMs", 4, lang="en")

    add_card(s4, 0.60, 1.45, 5.90, 4.15, "Traditional SAST Alone (Measured Bandit Ablation)", AMBER, bg=LIGHT_AMBER_BG)
    add_bullets(
        s4, 0.80, 2.02, 5.50, 3.40,
        [
            ("High False Negatives (60.0% Recall):", "Missed 3/3 IDOR (CWE-639), 3/3 Path Traversal (CWE-22), and 2/3 XSS in our 30-sample benchmark."),
            ("No Automated Patching or PoC:", "Terse rule IDs induce alert fatigue; engineers must manually write and verify fixes."),
            ("Zero AI Threat Awareness:", "Cannot detect OWASP LLM01 indirect prompt injections embedded in source comments."),
        ],
        size_pt=13.0, space_after_pt=13, bullet_color=AMBER,
    )

    add_card(s4, 6.83, 1.45, 5.90, 4.15, "Raw Unguarded LLMs [8]–[11]", CRIMSON, bg=LIGHT_RED_BG)
    add_bullets(
        s4, 7.03, 2.02, 5.50, 3.40,
        [
            ("Indirect Prompt Injection [8]:", "Malicious code comments hijack instructions to mark vulnerable code 'clean' (OWASP LLM01)."),
            ("Package Hallucinations [9]:", "5.2%–21.7% phantom packages across 576k samples enable slopsquatting (OWASP LLM09)."),
            ("Fragility & Opaque Decisions [10], [11]:", "26% error jump on variable renaming [11]; cannot guarantee EU AI Act Art. 14 oversight."),
        ],
        size_pt=13.0, space_after_pt=13, bullet_color=CRIMSON,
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
    add_header_footer(s5, "Research Objectives", "Measurable Engineering Goals Mapped to IEEE 830 SRS & NFRs", 5, lang="en")

    objs = [
        ("RO-1  Hybrid Multi-Lang Detection & PoC", TEAL,
         "Combine Bandit, Python AST, and MultiLangScanner (9 formats incl. C/C++ Buffer Overflow CWE-120) with Few-Shot + CoT LLM synthesis and strict Pydantic v2 DTOs (NFR-01)."),
        ("RO-2  Deterministic Security Gates", CRIMSON,
         "Intercept OWASP LLM01 injections pre-LLM (100% block), reject broken syntax / OWASP LLM09 fake imports via AST, and govern patches with OPA Rego + EU AI Act Art. 14 HITL."),
        ("RO-3  Dynamic Runtime BYOK", SLATE,
         "Enable runtime provider/model switching (Gemini, OpenAI, Ollama, OpenAI-Compatible, Mock) with masked in-memory secret isolation (NFR-03) and < 1500 ms static+OPA latency (NFR-02)."),
        ("RO-4  Empirical & Mutation Verification", EMERALD,
         "Validate via IEEE 829 test suites (>= 80% cov, CI >= 90%, NFR-04), security mutation testing (>= 75%, NFR-05), Standalone Bandit ablation, live Gemini benchmark, and SPACE metrics."),
    ]
    positions = [(0.60, 1.45), (6.83, 1.45), (0.60, 4.25), (6.83, 4.25)]
    for (title, col, desc), (x, y) in zip(objs, positions):
        add_card(s5, x, y, 5.90, 2.55, title, col)
        add_textbox(
            s5, x + 0.18, y + 0.62, 5.54, 1.75, desc,
            font_name=FONT_BODY, size_pt=13.2, color=TEXT_MUTED,
        )

    # =========================================================================
    # SLIDE 6: LITERATURE REVIEW
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    add_header_footer(s6, "Literature Review & Standards", "Peer-Reviewed Foundations & Method Comparison Anchoring SecAudit-AI [1]–[13]", 6, lang="en")

    lit_cards = [
        ("Agent & LLM Design [1], [2], [4]", TEAL, [
            ("Albada [1]:", "Structured agent control planes & deterministic validators."),
            ("Alto [2]:", "Few-Shot/CoT prompting & provider-agnostic factories."),
            ("Lee [4]:", "Python NLP & syntactic structural code parsing."),
        ]),
        ("Adversarial LLM Security [3], [6], [8]–[11]", CRIMSON, [
            ("Greshake [8] & Huang [3]:", "Indirect prompt injection across untrusted data channels."),
            ("Spracklen et al. [9]:", "5.2%–21.7% hallucinated packages (USENIX Sec '25)."),
            ("Pearce [10] & Ullah [11]:", "Zero-shot repair limits & 26% renaming fragility (IEEE S&P)."),
        ]),
        ("Neuro-Symbolic & Verification [5], [7], [12], [13]", EMERALD, [
            ("IRIS (Li et al.) [12]:", "SAST+LLM hybrid outperforms CodeQL alone (ICLR '25)."),
            ("Jia & Harman [13] / IEEE [5]:", "Mutation testing & structured negative verification."),
            ("Forsgren [7] & EU AI Act:", "SPACE productivity & Art. 14 human oversight."),
        ]),
    ]
    for idx, (ctitle, col, bullets) in enumerate(lit_cards):
        cx = 0.55 + idx * 4.15
        add_card(s6, cx, 1.45, 3.93, 5.35, ctitle, col, title_pt=13.2)
        add_bullets(s6, cx + 0.14, 2.08, 3.65, 4.55, bullets, size_pt=12.2, space_after_pt=13, bullet_color=col)

    # =========================================================================
    # SLIDE 7: PROPOSED SOLUTION
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    add_header_footer(s7, "Proposed Solution", "Five-Layer Deterministic Pipeline Across 9 Formats & Runtime BYOK", 7, lang="en")

    layers = [
        ("L1  PromptGuard + 4-Engine Playground", CRIMSON, "Blocks EN/TR OWASP LLM01/LLM06 injections and redacts PII/secrets pre-LLM."),
        ("L2  Multi-Lang SAST & Two-Stage ZIP", AMBER, "Bandit, Python AST, and MultiLangScanner (JS/TS, C/C++ CWE-120, SQL, Docker, Env, YAML/JSON)."),
        ("L3  Dynamic BYOK LLM & AI Summary", TEAL, "Language-aware Few-Shot + CoT structured JSON findings and EN/TR executive summaries."),
        ("L4  AST / Syntax Output Filter (LLM09)", SLATE, "Verifies syntax validity, allowlisted imports, and zero residual critical or high sinks."),
        ("L5  OPA/Rego + EU AI Act Art. 14 HITL", EMERALD, "ALLOW / REVIEW / DENY decisions, human-verified patch loop (Before -> After), and HTML5 reports."),
    ]
    ly = 1.38
    for ltitle, col, ldesc in layers:
        add_rect(s7, 0.55, ly, 5.45, 0.98, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
        add_rect(s7, 0.55, ly, 0.12, 0.98, col)
        add_textbox(s7, 0.78, ly + 0.08, 5.10, 0.34, ltitle, font_name=FONT_HEAD, size_pt=13, bold=True, color=col)
        add_textbox(s7, 0.78, ly + 0.44, 5.10, 0.48, ldesc, font_name=FONT_BODY, size_pt=11.3, color=TEXT_MUTED)
        ly += 1.09

    add_card(s7, 6.25, 1.38, 6.53, 5.43, "Runtime & Component Topology (Fig. 5)", SLATE)
    add_image_fit(s7, DIAGRAMS_DIR / "05_calisma_zamani_ve_bilesen_topolojisi.png", 6.40, 1.98, 6.23, 3.60)
    add_textbox(
        s7, 6.45, 5.75, 6.13, 0.95,
        "Local deterministic engine runs completely network-free; only Layer 3 invokes the "
        "user-selected runtime LLM with masked in-memory credentials.",
        font_name=FONT_BODY, size_pt=11.5, italic=True, color=TEXT_MUTED, align=PP_ALIGN.CENTER,
    )

    # =========================================================================
    # SLIDE 8: METHODOLOGY (Sequence + Guardrails + OPA Policy Engine)
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    add_header_footer(s8, "Methodology & Security Guardrails", "End-to-End Request Lifecycle, SOLID Design & Dual-Mode OPA Policy Gate", 8, lang="en")

    add_card(s8, 0.55, 1.38, 7.80, 5.45, "End-to-End Pipeline Sequence Diagram (Fig. 2)", TEAL)
    add_image_fit(s8, DIAGRAMS_DIR / "02_uctan_uca_siralama_diyagrami.png", 0.68, 1.92, 7.54, 4.78)

    add_card(s8, 8.55, 1.38, 4.23, 2.95, "OPA Decision Flow (Fig. 4)", EMERALD)
    add_image_fit(s8, DIAGRAMS_DIR / "04_opa_karar_akisi_ve_politika_matrisi.png", 8.68, 1.90, 3.97, 2.34)

    add_card(s8, 8.55, 4.48, 4.23, 2.35, "Deterministic Invariants & SOLID", SLATE, title_pt=12.8)
    add_bullets(
        s8, 8.68, 5.02, 3.98, 1.72,
        [
            ("Pre-LLM Guard:", "PI-001..PI-008 + zero-width Unicode HTTP 400 block."),
            ("AST + Allowlist:", "Syntax check, stdlib+21 pkgs (LLM09), zero unsafe sinks."),
            ("Dual OPA Rego:", "Native CLI or Python mirror; DENY / REVIEW / ALLOW."),
        ],
        size_pt=10.6, space_after_pt=6,
    )

    # =========================================================================
    # SLIDE 9: RESULTS (Official Slide 9 — Embedded High-DPI Ablation & Latency Chart)
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    add_header_footer(s9, "Results", f"Bandit Ablation vs. Mock & Live {gem_model} (N=30), {total_tests} Tests, {cov_pct} Coverage & {mut_pct} Mutation", 9, lang="en")

    add_kpi_card(s9, 0.55, 1.36, 2.90, 1.24, f1, "F1 vs. Bandit 75.0%", f"Recall +40pp | 23/23 Exact CWE", EMERALD, val_pt=24, label_pt=11.0, sub_pt=9.0)
    add_kpi_card(s9, 3.65, 1.36, 2.90, 1.24, pi_rate, "OWASP LLM01 Block", "2/2 blocked (0 cloud tokens)", CRIMSON, val_pt=24, label_pt=11.0, sub_pt=9.0)
    add_kpi_card(s9, 6.75, 1.36, 2.90, 1.24, lat_mean, "Static+OPA Overhead", f"~0.6% of {gem_e2e_mean} Gemini RTT", TEAL, val_pt=24, label_pt=11.0, sub_pt=9.0)
    add_kpi_card(s9, 9.85, 1.36, 2.93, 1.24, f"{cov_pct}", f"{total_tests} Tests | {mut_pct} Mut", f"{mut_ratio} | Green CI & Docker", SLATE, val_pt=24, label_pt=11.0, sub_pt=9.0)

    add_card(s9, 0.55, 2.76, 12.23, 4.10, "Empirical Ablation & Live Gemini Per-Category Latency Chart (Fig. 7)", TEAL, title_pt=13.0)
    chart_en = DIAGRAMS_DIR / "08_chart_ablation_latency.png"
    if chart_en.exists():
        add_image_fit(s9, chart_en, 0.72, 3.28, 11.90, 3.48)

    # =========================================================================
    # SLIDE 10: DISCUSSION (Official Slide 10 — SPACE + Error Analysis + Ethics)
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    add_header_footer(s10, "Discussion", "SPACE Productivity Metrics [7], Error Analysis & Academic Integrity", 10, lang="en")

    space_rows = [
        ("S  Satisfaction", TEAL, "Deduplicated findings, concrete PoCs, visual diffs & HITL sign-off reduce alert fatigue."),
        ("P  Performance", EMERALD, f"{f1} F1 vs. 75.0% Bandit alone; {pass1} Pass@1; {judge} Judge; {mut_pct} mutation."),
        ("A  Activity", SLATE, f"5 layers, 9 formats (incl. C/C++ CWE-120), 16 mutants, {total_tests} automated tests."),
        ("C  Communication", AMBER, "Typed Pydantic DTOs, sanitized JSONL trail (0 key leaks) & XSS-safe HTML5 reports."),
        ("E  Efficiency", CRIMSON, f"Only {lat_mean} (~0.6%) deterministic overhead on top of {gem_e2e_mean} cloud RTT."),
    ]
    sy = 1.38
    for dim, col, txt in space_rows:
        add_rect(s10, 0.55, sy, 2.25, 0.78, col, rounded=True)
        add_textbox(s10, 0.60, sy + 0.18, 2.15, 0.42, dim, font_name=FONT_HEAD, size_pt=12.5, bold=True, color=WHITE, align=PP_ALIGN.CENTER)
        add_rect(s10, 2.92, sy, 9.86, 0.78, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
        add_textbox(s10, 3.10, sy + 0.12, 9.52, 0.54, txt, font_name=FONT_BODY, size_pt=12.2, color=TEXT_DARK, valign=MSO_ANCHOR.MIDDLE)
        sy += 0.89

    add_rect(s10, 0.55, 5.92, 12.23, 0.94, LIGHT_BLUE_BG, line_color=TEAL, line_pt=1.2, rounded=True)
    add_textbox(
        s10, 0.75, 6.00, 11.83, 0.78,
        "Error Analysis & Academic Integrity: Bandit missed 10/25 threats (IDOR 0/3, Path Traversal 0/3, XSS 2/3, LLM01 0/2)—fully closed by hybrid AST+PromptGuard+LLM. "
        "Transient live Gemini HTTP 503 & raw JSON control chars were resolved via retry backoff + lenient parsing. All code, prompts & metrics were verified by Berk Han Tuğrul (ID: 26812608).",
        font_name=FONT_BODY, size_pt=10.6, color=NAVY, valign=MSO_ANCHOR.MIDDLE,
    )

    # =========================================================================
    # SLIDE 11: CONCLUSION (Official Slide 11)
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    add_header_footer(s11, "Conclusion & Future Work", "Summary of SecAudit-AI v2.0 Contributions and Next Research Horizons", 11, lang="en")

    add_card(s11, 0.60, 1.45, 5.90, 5.35, "Key Achievements (v2.0)", EMERALD, bg=LIGHT_GREEN_BG)
    add_bullets(
        s11, 0.80, 2.05, 5.50, 4.55,
        [
            ("Live + Offline 100% Parity:", f"Mock & live {gem_model}: {f1} F1 (+25pp over Bandit), {pass1} Pass@1, {lat_mean} static+OPA."),
            ("9 Formats, ZIP & HITL Loop:", "Python, JS/TS, C/C++ Buffer Overflow (CWE-120), SQL, Docker, Env, YAML/JSON + Art. 14 verification."),
            ("Modern React + MUI & Reports:", "Minimalist dark single-port SPA, EN/TR toggle, 4-engine Guardrails Playground & HTML5 export."),
            ("Reproducible DevSecOps:", f"{total_tests} tests ({cov_pct} cov), {mut_pct} mutation, single-command evaluator, green CI & Docker."),
        ],
        size_pt=12.6, space_after_pt=12, bullet_color=EMERALD,
    )

    add_card(s11, 6.83, 1.45, 5.90, 5.35, "Future Work", TEAL, bg=LIGHT_BLUE_BG)
    add_bullets(
        s11, 7.03, 2.05, 5.50, 4.55,
        [
            ("Cross-File Taint Tracking:", "Inter-procedural call graphs across multi-module repositories via Tree-sitter."),
            ("Native SARIF 2.1.0 & PR Bot:", "Direct upload to GitHub Code Scanning & automated pull-request review comments."),
            ("Audit History & Analytics:", "Time-series vulnerability dashboards backed by structured JSONL audit logs."),
            ("Multi-Model Comparative Study:", "Expand live benchmarking to GPT-4o, Claude, and local Ollama Qwen2.5-Coder."),
        ],
        size_pt=12.6, space_after_pt=12, bullet_color=TEAL,
    )

    # =========================================================================
    # SLIDE 12: REFERENCES (Official Slide 12 — Dedicated 13 IEEE References)
    # =========================================================================
    s12 = prs.slides.add_slide(blank)
    add_header_footer(s12, "References", "Complete IEEE Style Bibliography [1]–[13]", 12, lang="en")

    add_card(s12, 0.55, 1.40, 5.98, 5.45, "Core Texts, Standards & Frameworks [1]–[7]", SLATE, title_pt=13.2)
    add_bullets(s12, 0.72, 1.98, 5.64, 4.75, REFS_ALL[:7], size_pt=11.4, space_after_pt=10, bullet_color=TEAL)

    add_card(s12, 6.80, 1.40, 5.98, 5.45, "Peer-Reviewed Security & SE Papers [8]–[13]", TEAL, title_pt=13.2)
    add_bullets(s12, 6.97, 1.98, 5.64, 4.75, REFS_ALL[7:], size_pt=11.4, space_after_pt=12, bullet_color=CRIMSON)

    # =========================================================================
    # SLIDE 13: ACKNOWLEDGMENTS (Official Slide 13 — Dedicated)
    # =========================================================================
    s13 = prs.slides.add_slide(blank)
    add_header_footer(s13, "Acknowledgments", "Institutional Support, Academic Integrity & Open-Science Artifacts", 13, lang="en")

    add_card(s13, 0.60, 1.50, 12.13, 2.35, "Academic Gratitude", NAVY)
    add_textbox(
        s13, 0.85, 2.15, 11.63, 1.50,
        "I sincerely thank Dr. Feyza Toktas and the Department of Computer Engineering at Ankara University "
        "for their guidance, rigorous academic rubric, and constructive feedback throughout the BİL-5XX "
        "AI-Assisted Software Applications course.",
        font_name=FONT_BODY, size_pt=16.0, color=TEXT_DARK, valign=MSO_ANCHOR.MIDDLE,
    )

    add_card(s13, 0.60, 4.15, 5.90, 2.65, "Open-Source Security Ecosystem", TEAL)
    add_bullets(
        s13, 0.80, 4.75, 5.50, 1.90,
        [
            ("Standards & Tools:", "OWASP Foundation, Open Policy Agent (OPA), PyCQA Bandit, FastAPI, Pydantic, React & Material UI."),
            ("Reproducibility:", "All source code, Rego policies, tests & single-command run_evaluation.py are open-sourced."),
        ],
        size_pt=12.2, space_after_pt=10, bullet_color=TEAL,
    )

    add_card(s13, 6.83, 4.15, 5.90, 2.65, "Author & Artifact Verification", EMERALD)
    add_bullets(
        s13, 7.03, 4.75, 5.50, 1.90,
        [
            ("Author:", f"{STUDENT_NAME}  |  Student ID: {STUDENT_ID}"),
            ("Contact & Repo:", f"{STUDENT_EMAIL}  •  github.com/berkhantugrul/secaudit-ai"),
        ],
        size_pt=12.2, space_after_pt=10, bullet_color=EMERALD,
    )

    # =========================================================================
    # SLIDE 14: LIVE DEMO & Q&A (Official Slide 14)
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
        "5-Minute End-to-End Interactive Walkthrough  (Single-Port FastAPI + React 19 / MUI Web Application)",
        font_name=FONT_BODY, size_pt=15, italic=True, color=CYAN,
    )

    demo_steps = [
        ("1. C/C++ & Docker HITL Verify", AMBER,
         "Run C/C++ Buffer Overflow (CWE-120) or Dockerfile Preset -> OPA REVIEW -> Tick Art. 14 sign-off -> Re-Verify: 0 findings, OPA->ALLOW."),
        ("2. Project / ZIP Audit", TEAL,
         "Switch to Project Mode -> Load Demo Workspace (Python, TS, Docker, Env) -> 2-stage scan -> Export HTML5 Report."),
        ("3. Guardrails Playground", CRIMSON,
         "Test ALLOW, PII/Secret WARN redaction & EN/TR OWASP LLM01/LLM06 BLOCK before any LLM call."),
        ("4. Live Gemini & Green CI", EMERALD,
         "Switch BYOK sidebar to gemini-3.5-flash-lite + run single-command evaluator + show green GitHub Actions CI & Docker."),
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
        "Thank You for Your Attention!\nQuestions & Live System Demonstration Welcome",
        font_name=FONT_HEAD, size_pt=22, bold=True, color=WHITE, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    OUT_PPTX_EN.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT_PPTX_EN))
    print(f"Generated 14-slide English Defense PPTX -> {OUT_PPTX_EN} ({OUT_PPTX_EN.stat().st_size:,} bytes)")
    return OUT_PPTX_EN


def build_deck_tr(m: dict[str, Any]) -> Path:
    cm = m["cm"]
    prec = m["prec"]
    rec = m["rec"]
    f1 = m["f1"]
    pi_rate = m["pi_rate"]
    pass1 = m["pass1"]
    judge = m["judge"]
    lat_mean = m["lat_mean"]
    lat_max = m["lat_max"]
    mock_lat_mean = m["mock_lat_mean"]
    gem_model = m["gem_model"]
    gem_e2e_mean = m["gem_e2e_mean"]
    opa_d = m["opa_d"]
    mut_pct = m["mut_pct"]
    mut_ratio = m["mut_ratio_tr"]
    cov_pct = m["cov_pct"]
    total_tests = m["total_tests"]

    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    blank = prs.slide_layouts[6]

    # =========================================================================
    # SLAYT 1: BAŞLIK
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    set_slide_bg(s1, NAVY)
    add_rect(s1, 0, 0, 0.28, 7.5, TEAL)
    add_rect(s1, 0.28, 5.45, 13.053, 0.04, CYAN)

    add_textbox(
        s1, 0.85, 0.85, 11.6, 0.45,
        "ANKARA ÜNİVERSİTESİ  •  BİLGİSAYAR MÜHENDİSLİĞİ BÖLÜMÜ",
        font_name=FONT_HEAD, size_pt=13.5, bold=True, color=CYAN,
    )
    add_textbox(
        s1, 0.85, 1.55, 11.6, 1.10,
        "SecAudit-AI",
        font_name=FONT_HEAD, size_pt=48, bold=True, color=WHITE,
    )
    add_textbox(
        s1, 0.85, 2.75, 11.4, 1.15,
        "LLM Tabanlı Statik Kod Analizi, Kavram Kanıtı (PoC) Sentezi ve "
        "Deterministik Korkuluklu Zafiyet Yamalama Platformu",
        font_name=FONT_HEAD, size_pt=21.5, color=RGBColor(0xE2, 0xE8, 0xF0),
    )

    pills = [
        ("5 Katmanlı Boru Hattı", TEAL),
        ("OWASP LLM01 / LLM09", CRIMSON),
        ("Dinamik BYOK LLM", SLATE),
        ("OPA Rego + AB YZ Yasası M.14", EMERALD),
    ]
    px = 0.85
    for label, pcol in pills:
        add_rect(s1, px, 4.25, 2.78, 0.52, pcol, rounded=True)
        add_textbox(
            s1, px, 4.31, 2.78, 0.40, label,
            font_name=FONT_HEAD, size_pt=11.5, bold=True, color=WHITE, align=PP_ALIGN.CENTER,
        )
        px += 2.95

    add_textbox(
        s1, 0.85, 5.65, 11.6, 1.40,
        f"{STUDENT_NAME}  |  Öğrenci No: {STUDENT_ID}  |  {STUDENT_EMAIL}\n"
        "Proje #14  |  Ders: BİL-5XX Yapay Zeka Destekli Yazılım Uygulamaları  |  github.com/berkhantugrul/secaudit-ai\n"
        "Öğretim Üyesi: Dr. Feyza Toktaş   •   Savunma Sunumu (v2.0)   •   Aralık 2026",
        font_name=FONT_BODY, size_pt=13.5, color=RGBColor(0xCB, 0xD5, 0xE1),
    )

    # =========================================================================
    # SLAYT 2: SUNUM AKIŞI (Resmi 14 Slayt Sırası)
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    add_header_footer(s2, "Sunum Akışı", "Resmi Akademik Savunma Standardına Uyumlu 14 Slaytlık Yol Haritası", 2, lang="tr")

    left_outline = [
        ("03. Giriş", "Bilişsel güvenlik yardımcı pilotu ve canlı koyu tema SPA."),
        ("04. Problem Tanımı", "Tek başına SAST (%60 Duyarlılık) vs. korumasız LLM açıkları."),
        ("05. Araştırma Hedefleri", "Ölçülebilir IEEE 830 SRS/NFR hedefleri ve güvenceler."),
        ("06. Literatür Taraması", "13 hakemli ve standart akademik kaynak [1]–[13]."),
        ("07. Önerilen Çözüm", "9 formatta 5 katmanlı deterministik boru hattı ve BYOK."),
        ("08. Metodoloji", "İstek sıralaması, SOLID, PromptGuard ve OPA Rego."),
    ]
    right_outline = [
        ("09. Bulgular ve Sonuçlar", "Bandit ablasyonu vs. Mock ve Canlı Gemini grafikleri + CI."),
        ("10. Tartışma", "SPACE metrikleri, hata analizi ve akademik dürüstlük."),
        ("11. Sonuç", "Temel v2.0 kazanımları ve gelecek araştırma ufukları."),
        ("12. Kaynakça", "Tam IEEE [1]–[13] kaynakçası."),
        ("13. Teşekkür", "Kurumsal teşekkür ve açık bilim tekrarlanabilirliği."),
        ("14. Canlı Demo ve Soru-Cevap", "C/C++ ve Docker HITL, ZIP Denetimi, Guardrails ve Gemini."),
    ]
    add_card(s2, 0.60, 1.45, 5.90, 5.35, "Bölüm I — Temeller, Çözüm ve Metodoloji", TEAL)
    add_bullets(s2, 0.80, 2.02, 5.50, 4.60, left_outline, size_pt=12.8, space_after_pt=11)

    add_card(s2, 6.83, 1.45, 5.90, 5.35, "Bölüm II — Bulgular, Tartışma ve Canlı Demo", SLATE)
    add_bullets(s2, 7.03, 2.02, 5.50, 4.60, right_outline, size_pt=12.8, space_after_pt=11)

    # =========================================================================
    # SLAYT 3: GİRİŞ (Canlı Koyu Tema Arayüz Görüntüsü ile)
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    add_header_footer(s3, "Giriş", "Modern Uygulama Güvenliği Neden Bilişsel Bir Güvenlik Yardımcı Pilotuna İhtiyaç Duyar?", 3, lang="tr")

    add_card(s3, 0.55, 1.42, 6.15, 3.60, "Bağlam ve Motivasyon", TEAL)
    add_bullets(
        s3, 0.75, 1.98, 5.75, 2.95,
        [
            ("Süreğen CWE Riski:", "SQLi (CWE-89), XSS (CWE-79), Bellek Taşması (CWE-120), Dizin Geçişi (CWE-22) ve IDOR (CWE-639) başlıca tehditlerdir."),
            ("Bilişsel Yardımcı Pilot:", "Mühendisleri CWE kök neden analizi, kontrollü PoC, YZ özetleri ve doğrulanmış yamalarla güçlendirir."),
            ("Sıfır Çalıştırma Güvenliği:", "Güvenilmeyen kod yalnızca statik olarak analiz edilir; asla dinamik çalıştırılmaz."),
        ],
        size_pt=12.2, space_after_pt=9,
    )

    add_kpi_card(s3, 0.55, 5.20, 1.95, 1.62, "9 Format", "Çoklu Dil & ZIP", "Py, JS/TS, C/C++, SQL, Docker, Env, YAML/JSON", TEAL, val_pt=19, label_pt=10.4, sub_pt=8.2)
    add_kpi_card(s3, 2.65, 5.20, 1.95, 1.62, "5 Katman", "Deterministik + HITL", "PromptGuard -> SAST -> LLM -> AST -> OPA", SLATE, val_pt=19, label_pt=10.4, sub_pt=8.2)
    add_kpi_card(s3, 4.75, 5.20, 1.95, 1.62, "BYOK + 4G", "5 LLM & Guardrails", "Gemini, OpenAI, Ollama, Uyumlu, Mock", EMERALD, val_pt=19, label_pt=10.4, sub_pt=8.2)

    add_card(s3, 6.92, 1.42, 5.86, 5.40, "Canlı Minimalist Koyu SPA (React 19 + Material UI)", SLATE)
    ui_shot = DIAGRAMS_DIR / "06_ui_project_audit_dark.png"
    if ui_shot.exists():
        add_image_fit(s3, ui_shot, 7.06, 2.00, 5.58, 3.85)
    add_textbox(
        s3, 7.08, 6.00, 5.54, 0.72,
        "Tek port FastAPI + React 19 / MUI v6 arayüzü: TR/EN dil geçişi, BYOK yan paneli, "
        "Çoklu Dosya / ZIP Proje Denetimi, HITL Yama Doğrulama ve HTML5 rapor dışa aktarımı.",
        font_name=FONT_BODY, size_pt=10.4, italic=True, color=TEXT_MUTED, align=PP_ALIGN.CENTER,
    )

    # =========================================================================
    # SLAYT 4: PROBLEM TANIMI
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    add_header_footer(s4, "Problem Tanımı", "Tek Başına Geleneksel SAST ve Korumasız LLM Yaklaşımlarının Kritik Açıkları", 4, lang="tr")

    add_card(s4, 0.60, 1.45, 5.90, 4.15, "Tek Başına SAST (Ölçülen Bandit Ablasyonu)", AMBER, bg=LIGHT_AMBER_BG)
    add_bullets(
        s4, 0.80, 2.02, 5.50, 3.40,
        [
            ("Yüksek Yanlış Negatif (%60.0 Duyarlılık):", "30 örnekli kıyaslamada 3/3 IDOR (CWE-639), 3/3 Dizin Geçişi (CWE-22) ve 2/3 XSS kaçırıldı."),
            ("Otomatik Yama ve PoC Eksikliği:", "Kısa kural kodları uyarı yorgunluğu yaratır; yamaları geliştirici manuel yazar."),
            ("Sıfır YZ Tehdit Farkındalığı:", "Kod yorumlarına gizlenen OWASP LLM01 dolaylı istem enjeksiyonlarını tespit edemez."),
        ],
        size_pt=12.8, space_after_pt=12, bullet_color=AMBER,
    )

    add_card(s4, 6.83, 1.45, 5.90, 4.15, "Korumasız Ham LLM'ler [8]–[11]", CRIMSON, bg=LIGHT_RED_BG)
    add_bullets(
        s4, 7.03, 2.02, 5.50, 3.40,
        [
            ("Dolaylı İstem Enjeksiyonu [8]:", "Kötü niyetli kod yorumları modeli yönlendirip zafiyetli kodu 'temiz' işaretletebilir (LLM01)."),
            ("Paket Halüsinasyonları [9]:", "576 bin örnekte %5.2–%21.7 sahte paket oranı slopsquatting saldırılarına yol açar (LLM09)."),
            ("Kırılganlık ve Denetimsizlik [10], [11]:", "Değişken yeniden adlandırmada %26 hata artışı [11]; AB YZ Yasası M.14 garanti edilemez."),
        ],
        size_pt=12.8, space_after_pt=12, bullet_color=CRIMSON,
    )

    add_rect(s4, 0.60, 5.82, 12.13, 1.02, NAVY, rounded=True)
    add_textbox(
        s4, 0.85, 5.93, 11.65, 0.82,
        "Araştırma Boşluğu: CWE açıklaması ve yama sentezi için LLM muhakemesinden yararlanırken deterministik istem "
        "savunması, sözdizimsel olarak geçerli beyaz listeli kod ve politika zorunlu insan gözetimi nasıl garanti edilebilir?",
        font_name=FONT_HEAD, size_pt=13.2, bold=True, color=WHITE, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    # =========================================================================
    # SLAYT 5: ARAŞTIRMA HEDEFLERİ
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    add_header_footer(s5, "Araştırma Hedefleri", "IEEE 830 SRS ve NFR Kriterlerine Eşlenmiş Ölçülebilir Mühendislik Hedefleri", 5, lang="tr")

    objs = [
        ("AH-1  Hibrit Çok Dilli Tespit ve PoC", TEAL,
         "Bandit, Python AST ve MultiLangScanner'ı (C/C++ Bellek Taşması CWE-120 dâhil 9 format) Few-Shot + CoT LLM sentezi ve tipli Pydantic v2 DTO'larla birleştirmek (NFR-01)."),
        ("AH-2  Deterministik Güvenlik Kapıları", CRIMSON,
         "OWASP LLM01 enjeksiyonlarını LLM öncesinde %100 engellemek, bozuk sözdizimi ve OWASP LLM09 sahte paketlerini AST ile reddetmek, OPA Rego + AB YZ Yasası M.14 uygulamak."),
        ("AH-3  Dinamik Çalışma Zamanı BYOK", SLATE,
         "Maskelenmiş bellek içi gizli anahtar izolasyonu (NFR-03) ve 1500 ms altı statik+OPA gecikmesiyle (NFR-02) Gemini, OpenAI, Ollama, Uyumlu ve Mock sağlayıcı geçişi sağlamak."),
        ("AH-4  Ampirik ve Mutasyon Doğrulaması", EMERALD,
         "IEEE 829 test paketleri (>= %80 kapsam, CI >= %90, NFR-04), güvenlik mutasyon testi (>= %75, NFR-05), Tek Başına Bandit ablasyonu, canlı Gemini kıyaslaması ve SPACE ile doğrulamak."),
    ]
    positions = [(0.60, 1.45), (6.83, 1.45), (0.60, 4.25), (6.83, 4.25)]
    for (title, col, desc), (x, y) in zip(objs, positions):
        add_card(s5, x, y, 5.90, 2.55, title, col)
        add_textbox(
            s5, x + 0.18, y + 0.62, 5.54, 1.78, desc,
            font_name=FONT_BODY, size_pt=12.6, color=TEXT_MUTED,
        )

    # =========================================================================
    # SLAYT 6: LİTERATÜR TARAMASI VE STANDARTLAR
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    add_header_footer(s6, "Literatür Taraması ve Standartlar", "SecAudit-AI Mimarisini Temellendiren 13 Hakemli ve Standart Kaynak [1]–[13]", 6, lang="tr")

    lit_cards = [
        ("Ajan ve LLM Tasarımı [1], [2], [4]", TEAL, [
            ("Albada [1]:", "Yapılandırılmış ajan kontrol düzlemleri ve deterministik doğrulayıcılar."),
            ("Alto [2]:", "Few-Shot/CoT istem mühendisliği ve sağlayıcıdan bağımsız fabrikalar."),
            ("Lee [4]:", "Kod analitiği için Python NLP ve yapısal ayrıştırma temelleri."),
        ]),
        ("Saldırgan LLM Güvenliği [3], [6], [8]–[11]", CRIMSON, [
            ("Greshake [8] & Huang [3]:", "Güvenilmeyen veri kanallarında dolaylı istem enjeksiyonu."),
            ("Spracklen vd. [9]:", "%5.2–%21.7 halüsinasyonlu paket analizi (USENIX Sec '25)."),
            ("Pearce [10] & Ullah [11]:", "Sıfır-atış yama sınırları ve %26 yeniden adlandırma kırılganlığı."),
        ]),
        ("Nöro-Sembolik & Doğrulama [5], [7], [12], [13]", EMERALD, [
            ("IRIS (Li vd.) [12]:", "SAST+LLM hibriti tek başına CodeQL'i geride bırakır (ICLR '25)."),
            ("Jia & Harman [13] / IEEE [5]:", "Mutasyon testi ve yapılandırılmış negatif test doğrulaması."),
            ("Forsgren [7] & AB YZ Yasası:", "SPACE üretkenlik çerçevesi ve Madde 14 insan gözetimi."),
        ]),
    ]
    for idx, (ctitle, col, bullets) in enumerate(lit_cards):
        cx = 0.55 + idx * 4.15
        add_card(s6, cx, 1.45, 3.93, 5.35, ctitle, col, title_pt=12.8)
        add_bullets(s6, cx + 0.14, 2.08, 3.65, 4.55, bullets, size_pt=11.8, space_after_pt=12, bullet_color=col)

    # =========================================================================
    # SLAYT 7: ÖNERİLEN ÇÖZÜM
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    add_header_footer(s7, "Önerilen Çözüm", "9 Formatta Beş Katmanlı Deterministik Boru Hattı ve Çalışma Zamanı BYOK", 7, lang="tr")

    layers = [
        ("K1  PromptGuard + 4 Motorlu Oyun Alanı", CRIMSON, "LLM çağrısı öncesinde EN/TR OWASP LLM01/LLM06 enjeksiyonlarını engeller, PII/gizli verileri maskeler."),
        ("K2  Çoklu Dil SAST ve İki Aşamalı ZIP", AMBER, "Bandit, Python AST ve MultiLangScanner (JS/TS, C/C++ CWE-120, SQL, Docker, Env, YAML/JSON)."),
        ("K3  Dinamik BYOK LLM ve YZ Özeti", TEAL, "Dile duyarlı Few-Shot + CoT yapılandırılmış JSON bulguları ve EN/TR yönetici özetleri."),
        ("K4  AST / Sözdizimi Çıktı Filtresi (LLM09)", SLATE, "Sözdizimi geçerliliğini, beyaz listeli paketleri ve kalıntı kritik/yüksek tehlikeli çağrıları doğrular."),
        ("K5  OPA/Rego + AB YZ Yasası M.14 HITL", EMERALD, "ALLOW / REVIEW / DENY kararları, insan onaylı yama doğrulama (Önce -> Sonra) ve HTML5 raporları."),
    ]
    ly = 1.38
    for ltitle, col, ldesc in layers:
        add_rect(s7, 0.55, ly, 5.45, 0.98, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
        add_rect(s7, 0.55, ly, 0.12, 0.98, col)
        add_textbox(s7, 0.78, ly + 0.07, 5.10, 0.34, ltitle, font_name=FONT_HEAD, size_pt=12.5, bold=True, color=col)
        add_textbox(s7, 0.78, ly + 0.42, 5.10, 0.50, ldesc, font_name=FONT_BODY, size_pt=10.6, color=TEXT_MUTED)
        ly += 1.09

    add_card(s7, 6.25, 1.38, 6.53, 5.43, "Çalışma Zamanı ve Bileşen Topolojisi (Şekil 5)", SLATE)
    add_image_fit(s7, DIAGRAMS_DIR / "05_calisma_zamani_ve_bilesen_topolojisi.png", 6.40, 1.98, 6.23, 3.60)
    add_textbox(
        s7, 6.45, 5.75, 6.13, 0.95,
        "Yerel deterministik motor tamamen ağdan bağımsız çalışır; yalnızca Katman 3, "
        "maskelenmiş bellek içi kimlik bilgileriyle seçilen çalışma zamanı LLM sağlayıcısını çağırır.",
        font_name=FONT_BODY, size_pt=11.0, italic=True, color=TEXT_MUTED, align=PP_ALIGN.CENTER,
    )

    # =========================================================================
    # SLAYT 8: METODOLOJİ VE GÜVENLİK KORKULUKLARI
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    add_header_footer(s8, "Metodoloji ve Güvenlik Korkulukları", "Uçtan Uca İstek Yaşam Döngüsü, SOLID Tasarım ve Çift Modlu OPA Kapısı", 8, lang="tr")

    add_card(s8, 0.55, 1.38, 7.80, 5.45, "Uçtan Uca Boru Hattı Sıralama Diyagramı (Şekil 2)", TEAL)
    add_image_fit(s8, DIAGRAMS_DIR / "02_uctan_uca_siralama_diyagrami.png", 0.68, 1.92, 7.54, 4.78)

    add_card(s8, 8.55, 1.38, 4.23, 2.95, "OPA Karar Akışı (Şekil 4)", EMERALD)
    add_image_fit(s8, DIAGRAMS_DIR / "04_opa_karar_akisi_ve_politika_matrisi.png", 8.68, 1.90, 3.97, 2.34)

    add_card(s8, 8.55, 4.48, 4.23, 2.35, "Deterministik Değişmezler ve SOLID", SLATE, title_pt=12.4)
    add_bullets(
        s8, 8.68, 5.02, 3.98, 1.72,
        [
            ("LLM Öncesi Koruma:", "PI-001..PI-008 + sıfır genişlikli Unicode HTTP 400 engeli."),
            ("AST + İzin Listesi:", "Sözdizimi, stdlib+21 paket (LLM09), sıfır güvensiz çağrı."),
            ("Çift Modlu OPA:", "Yerel CLI veya Python yansısı; DENY / REVIEW / ALLOW."),
        ],
        size_pt=10.4, space_after_pt=6,
    )

    # =========================================================================
    # SLAYT 9: BULGULAR VE SONUÇLAR (Resmi Slayt 9 — Gömülü Yüksek DPI Grafik)
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    add_header_footer(s9, "Bulgular ve Sonuçlar", f"Bandit Ablasyonu vs. Mock ve Canlı {gem_model} (N=30), {total_tests} Test, %{COVERAGE_STATS['overall_coverage_pct']:.2f} Kapsam ve {mut_pct} Mutasyon", 9, lang="tr")

    add_kpi_card(s9, 0.55, 1.36, 2.90, 1.24, f1, "F1 vs. Bandit %75.0", "Duyarlılık +40p | 23/23 CWE", EMERALD, val_pt=24, label_pt=10.8, sub_pt=9.0)
    add_kpi_card(s9, 3.65, 1.36, 2.90, 1.24, pi_rate, "OWASP LLM01 Engeli", "2/2 engellendi (0 bulut tokeni)", CRIMSON, val_pt=24, label_pt=10.8, sub_pt=9.0)
    add_kpi_card(s9, 6.75, 1.36, 2.90, 1.24, lat_mean, "Statik+OPA Ek Yükü", f"{gem_e2e_mean} Gemini RTT'nin ~%0.6'sı", TEAL, val_pt=24, label_pt=10.8, sub_pt=8.8)
    add_kpi_card(s9, 9.85, 1.36, 2.93, 1.24, f"%{COVERAGE_STATS['overall_coverage_pct']:.2f}", f"{total_tests} Test | {mut_pct} Mut", f"{mut_ratio} | Yeşil CI ve Docker", SLATE, val_pt=24, label_pt=10.8, sub_pt=9.0)

    add_card(s9, 0.55, 2.76, 12.23, 4.10, "Ampirik Ablasyon ve Canlı Gemini Kategori Bazlı Gecikme Grafiği (Şekil 7)", TEAL, title_pt=12.8)
    chart_tr = DIAGRAMS_DIR / "08_chart_ablation_latency_tr.png"
    if chart_tr.exists():
        add_image_fit(s9, chart_tr, 0.72, 3.28, 11.90, 3.48)

    # =========================================================================
    # SLAYT 10: TARTIŞMA (Resmi Slayt 10 — SPACE + Hata Analizi + Etik)
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    add_header_footer(s10, "Tartışma", "SPACE Üretkenlik Metrikleri [7], Hata Analizi ve Akademik Dürüstlük", 10, lang="tr")

    space_rows = [
        ("S  Memnuniyet", TEAL, "Tekilleştirilmiş bulgular, somut PoC, görsel fark ve insan onayı uyarı yorgunluğunu azaltır."),
        ("P  Performans", EMERALD, f"Bandit %75.0'a karşı {f1} F1; {pass1} Pass@1; {judge} Hakem; {mut_pct} mutasyon skoru."),
        ("A  Aktivite", SLATE, f"5 katman, 9 format (C/C++ CWE-120 dâhil), 16 mutant ve {total_tests} otomatik test."),
        ("C  İletişim", AMBER, "Tipli Pydantic DTO'lar, arındırılmış JSONL izi (0 sızıntı) ve XSS güvenli HTML5 raporlar."),
        ("E  Verimlilik", CRIMSON, f"{gem_e2e_mean} bulut gecikmesine karşın yalnızca {lat_mean} (~%0.6) deterministik ek yük."),
    ]
    sy = 1.38
    for dim, col, txt in space_rows:
        add_rect(s10, 0.55, sy, 2.35, 0.78, col, rounded=True)
        add_textbox(s10, 0.60, sy + 0.18, 2.25, 0.42, dim, font_name=FONT_HEAD, size_pt=12.2, bold=True, color=WHITE, align=PP_ALIGN.CENTER)
        add_rect(s10, 3.02, sy, 9.76, 0.78, WHITE, line_color=BORDER, line_pt=1.0, rounded=True)
        add_textbox(s10, 3.20, sy + 0.12, 9.42, 0.54, txt, font_name=FONT_BODY, size_pt=12.0, color=TEXT_DARK, valign=MSO_ANCHOR.MIDDLE)
        sy += 0.89

    add_rect(s10, 0.55, 5.92, 12.23, 0.94, LIGHT_BLUE_BG, line_color=TEAL, line_pt=1.2, rounded=True)
    add_textbox(
        s10, 0.75, 6.00, 11.83, 0.78,
        "Hata Analizi ve Akademik Dürüstlük: Tek başına Bandit 10/25 tehdidi (IDOR 0/3, Dizin Geçişi 0/3, XSS 2/3, LLM01 0/2) kaçırdı; hibrit AST+PromptGuard+LLM tümünü kapattı. "
        "Canlı Gemini geçici HTTP 503 ve ham JSON kontrol karakterleri üstel yeniden deneme ile çözüldü. Tüm kod, istem ve metrikler Berk Han Tuğrul (No: 26812608) tarafından doğrulanmıştır.",
        font_name=FONT_BODY, size_pt=10.2, color=NAVY, valign=MSO_ANCHOR.MIDDLE,
    )

    # =========================================================================
    # SLAYT 11: SONUÇ VE GELECEK ÇALIŞMALAR (Resmi Slayt 11)
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    add_header_footer(s11, "Sonuç ve Gelecek Çalışmalar", "SecAudit-AI v2.0 Katkılarının Özeti ve Sonraki Mühendislik Ufukları", 11, lang="tr")

    add_card(s11, 0.60, 1.45, 5.90, 5.35, "Temel Başarılar (v2.0)", EMERALD, bg=LIGHT_GREEN_BG)
    add_bullets(
        s11, 0.80, 2.05, 5.50, 4.55,
        [
            ("Canlı + Çevrimdışı %100 Eşitlik:", f"Mock ve canlı {gem_model}: {f1} F1 (Bandit'e +25p), {pass1} Pass@1, {lat_mean} statik+OPA."),
            ("9 Format, ZIP ve HITL Döngüsü:", "Python, JS/TS, C/C++ Bellek Taşması (CWE-120), SQL, Docker, Env, YAML/JSON + M.14 doğrulaması."),
            ("Modern React + MUI ve Raporlar:", "Koyu temalı tek port SPA, TR/EN yerelleştirme, 4 motorlu Guardrails ve HTML5 dışa aktarım."),
            ("Tekrarlanabilir DevSecOps:", f"{total_tests} test ({cov_pct} kapsam), {mut_pct} mutasyon, tek komutlu değerlendirici, yeşil CI & Docker."),
        ],
        size_pt=12.2, space_after_pt=11, bullet_color=EMERALD,
    )

    add_card(s11, 6.83, 1.45, 5.90, 5.35, "Gelecek Çalışmalar", TEAL, bg=LIGHT_BLUE_BG)
    add_bullets(
        s11, 7.03, 2.05, 5.50, 4.55,
        [
            ("Dosyalar Arası Kirli Veri İzleme:", "Tree-sitter ile çok modüllü depolarda yordamlar arası çağrı grafiği analizi."),
            ("Yerel SARIF 2.1.0 ve PR Botu:", "GitHub Code Scanning entegrasyonu ve otomatik çekme isteği güvenlik inceleme yorumları."),
            ("Denetim Geçmişi ve Analitik:", "Yapılandırılmış JSONL denetim kayıtlarıyla desteklenen zaman serisi zafiyet panoları."),
            ("Çok Modelli Karşılaştırmalı Çalışma:", "Canlı kıyaslamayı GPT-4o, Claude ve yerel Ollama Qwen2.5-Coder modellerine genişletme."),
        ],
        size_pt=12.2, space_after_pt=11, bullet_color=TEAL,
    )

    # =========================================================================
    # SLAYT 12: KAYNAKÇA (Resmi Slayt 12 — Özel 13 IEEE Kaynağı)
    # =========================================================================
    s12 = prs.slides.add_slide(blank)
    add_header_footer(s12, "Kaynakça", "Tam IEEE Stili Kaynakça [1]–[13]", 12, lang="tr")

    add_card(s12, 0.55, 1.40, 5.98, 5.45, "Temel Kitaplar, Standartlar ve Çerçeveler [1]–[7]", SLATE, title_pt=12.6)
    add_bullets(s12, 0.72, 1.98, 5.64, 4.75, REFS_ALL[:7], size_pt=11.2, space_after_pt=10, bullet_color=TEAL)

    add_card(s12, 6.80, 1.40, 5.98, 5.45, "Hakemli Güvenlik ve Yazılım Müh. Makaleleri [8]–[13]", TEAL, title_pt=12.6)
    add_bullets(s12, 6.97, 1.98, 5.64, 4.75, REFS_ALL[7:], size_pt=11.2, space_after_pt=12, bullet_color=CRIMSON)

    # =========================================================================
    # SLAYT 13: TEŞEKKÜR (Resmi Slayt 13 — Özel Teşekkür Slaydı)
    # =========================================================================
    s13 = prs.slides.add_slide(blank)
    add_header_footer(s13, "Teşekkür", "Kurumsal Destek, Akademik Dürüstlük ve Açık Bilim Çıktıları", 13, lang="tr")

    add_card(s13, 0.60, 1.50, 12.13, 2.35, "Akademik Teşekkür", NAVY)
    add_textbox(
        s13, 0.85, 2.15, 11.63, 1.50,
        "BİL-5XX Yapay Zeka Destekli Yazılım Uygulamaları dersi boyunca değerli rehberlikleri, "
        "titiz değerlendirme kriterleri ve yapıcı geri bildirimleri için Dr. Feyza Toktaş'a ve "
        "Ankara Üniversitesi Bilgisayar Mühendisliği Bölümü'ne içten teşekkürlerimi sunarım.",
        font_name=FONT_BODY, size_pt=15.5, color=TEXT_DARK, valign=MSO_ANCHOR.MIDDLE,
    )

    add_card(s13, 0.60, 4.15, 5.90, 2.65, "Açık Kaynak Güvenlik Ekosistemi", TEAL)
    add_bullets(
        s13, 0.80, 4.75, 5.50, 1.90,
        [
            ("Standartlar ve Araçlar:", "OWASP Vakfı, Open Policy Agent (OPA), PyCQA Bandit, FastAPI, Pydantic, React ve Material UI."),
            ("Tekrarlanabilirlik:", "Tüm kaynak kod, Rego politikaları, testler ve tek komutlu run_evaluation.py açık kaynaklıdır."),
        ],
        size_pt=11.8, space_after_pt=10, bullet_color=TEAL,
    )

    add_card(s13, 6.83, 4.15, 5.90, 2.65, "Yazar ve Doğrulama Bilgileri", EMERALD)
    add_bullets(
        s13, 7.03, 4.75, 5.50, 1.90,
        [
            ("Yazar:", f"{STUDENT_NAME}  |  Öğrenci No: {STUDENT_ID}"),
            ("İletişim ve Depo:", f"{STUDENT_EMAIL}  •  github.com/berkhantugrul/secaudit-ai"),
        ],
        size_pt=11.8, space_after_pt=10, bullet_color=EMERALD,
    )

    # =========================================================================
    # SLAYT 14: CANLI DEMO VE SORU-CEVAP (Resmi Slayt 14)
    # =========================================================================
    s14 = prs.slides.add_slide(blank)
    set_slide_bg(s14, NAVY)
    add_rect(s14, 0, 0, 13.333, 0.14, TEAL)

    add_textbox(
        s14, 0.75, 0.55, 11.8, 0.75,
        "Canlı Jüri Demosu ve Soru-Cevap",
        font_name=FONT_HEAD, size_pt=36, bold=True, color=WHITE,
    )
    add_textbox(
        s14, 0.75, 1.28, 11.8, 0.45,
        "5 Dakikalık Uçtan Uca Etkileşimli Gösterim  (Tek Port FastAPI + React 19 / MUI Web Uygulaması)",
        font_name=FONT_BODY, size_pt=14.5, italic=True, color=CYAN,
    )

    demo_steps = [
        ("1. C/C++ & Docker HITL", AMBER,
         "C/C++ Bellek Taşması (CWE-120) veya Dockerfile -> OPA İNCELEME -> Madde 14 onayı -> Yeniden Doğrula: 0 bulgu, OPA->İZİN."),
        ("2. Proje / ZIP Denetimi", TEAL,
         "Proje Moduna geç -> Demo Çalışma Alanını yükle (Python, TS, Docker, Env) -> 2 aşamalı tarama -> HTML5 Rapor indir."),
        ("3. Guardrails Oyun Alanı", CRIMSON,
         "LLM çağrısından önce ALLOW, PII/Gizli Bilgi WARN maskeleme ve EN/TR OWASP LLM01/LLM06 BLOCK gösterimi."),
        ("4. Canlı Gemini & Yeşil CI", EMERALD,
         "BYOK kenar çubuğundan gemini-3.5-flash-lite seç + tek komutlu değerlendiriciyi ve yeşil GitHub Actions CI & Docker'ı göster."),
    ]
    dx = 0.75
    for stitle, scol, sdesc in demo_steps:
        add_rect(s14, dx, 2.10, 2.80, 2.95, RGBColor(0x1E, 0x29, 0x3B), line_color=scol, line_pt=1.8, rounded=True)
        add_rect(s14, dx, 2.10, 2.80, 0.10, scol)
        add_textbox(s14, dx + 0.14, 2.30, 2.52, 0.66, stitle, font_name=FONT_HEAD, size_pt=13.2, bold=True, color=WHITE)
        add_textbox(s14, dx + 0.14, 3.00, 2.52, 1.92, sdesc, font_name=FONT_BODY, size_pt=11.5, color=RGBColor(0xCB, 0xD5, 0xE1))
        dx += 3.01

    add_rect(s14, 0.75, 5.45, 11.83, 1.25, TEAL, rounded=True)
    add_textbox(
        s14, 0.95, 5.58, 11.43, 0.98,
        "İlginiz İçin Teşekkür Ederiz!\nSorularınız ve Canlı Sistem Gösterimi İçin Hazırız",
        font_name=FONT_HEAD, size_pt=22, bold=True, color=WHITE, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    OUT_PPTX_TR.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT_PPTX_TR))
    print(f"Generated 14-slide Turkish Defense PPTX -> {OUT_PPTX_TR} ({OUT_PPTX_TR.stat().st_size:,} bytes)")
    return OUT_PPTX_TR


def build_deck() -> tuple[Path, Path]:
    metrics = load_metrics()
    en_path = build_deck_en(metrics)
    tr_path = build_deck_tr(metrics)
    return en_path, tr_path


if __name__ == "__main__":
    build_deck()
