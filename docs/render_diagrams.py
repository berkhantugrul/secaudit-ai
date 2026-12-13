"""Extract Mermaid blocks from Markdown docs and render high-res PNG + SVG files.

Uses only the Python standard library (zero external dependencies).
Primary renderer: mermaid.ink (pako-compressed, white background, 3x scale for IEEE/PPTX).
Automatic fallback: kroki.io (POST API).

Usage:
    python docs/render_diagrams.py
    python docs/render_diagrams.py --input docs/SDD_Architecture.md --out docs/diagrams --scale 3
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import urllib.error
import urllib.request
import zlib
from pathlib import Path

TR_MAP = str.maketrans(
    {
        "ç": "c",
        "Ç": "c",
        "ğ": "g",
        "Ğ": "g",
        "ı": "i",
        "İ": "i",
        "ö": "o",
        "Ö": "o",
        "ş": "s",
        "Ş": "s",
        "ü": "u",
        "Ü": "u",
    }
)

MERMAID_BLOCK_RE = re.compile(r"```mermaid\s*\r?\n(.*?)```", re.DOTALL)
HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$", re.MULTILINE)


def slugify(text: str, max_len: int = 48) -> str:
    cleaned = text.translate(TR_MAP).lower()
    cleaned = re.sub(r"^\d+[\.\)\-\s]+", "", cleaned)
    cleaned = re.sub(r"\([^)]*\)", "", cleaned)
    cleaned = re.sub(r"[^a-z0-9]+", "_", cleaned).strip("_")
    return cleaned[:max_len].strip("_") or "diagram"


def extract_mermaid_blocks(md_path: Path) -> list[tuple[str, str]]:
    """Return list of (heading_slug, mermaid_source) pairs from a markdown file."""
    content = md_path.read_text(encoding="utf-8")
    blocks: list[tuple[str, str]] = []
    for idx, match in enumerate(MERMAID_BLOCK_RE.finditer(content), start=1):
        prefix = content[: match.start()]
        headings = HEADING_RE.findall(prefix)
        heading_slug = slugify(headings[-1]) if headings else f"{slugify(md_path.stem)}_{idx}"
        code = match.group(1).strip()
        if code:
            blocks.append((heading_slug, code))
    return blocks


def _pako_encode(mermaid_code: str, theme: str = "default") -> str:
    payload = json.dumps(
        {
            "code": mermaid_code,
            "mermaid": {
                "theme": theme,
                "themeVariables": {
                    "fontFamily": "Arial, Helvetica, sans-serif",
                    "fontSize": "14px",
                },
            },
        },
        ensure_ascii=False,
    ).encode("utf-8")
    compressed = zlib.compress(payload, level=9)
    return "pako:" + base64.urlsafe_b64encode(compressed).decode("ascii")


def _http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SecAudit-AI-DiagramRenderer/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _http_post(url: str, body: bytes, content_type: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": content_type,
            "User-Agent": "SecAudit-AI-DiagramRenderer/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def render_via_mermaid_ink(mermaid_code: str, fmt: str, scale: int, theme: str) -> bytes:
    encoded = _pako_encode(mermaid_code, theme=theme)
    if fmt == "png":
        url = f"https://mermaid.ink/img/{encoded}?type=png&bgColor=white&scale={scale}"
    elif fmt == "svg":
        url = f"https://mermaid.ink/svg/{encoded}?bgColor=white"
    else:
        raise ValueError(f"Unsupported format: {fmt}")
    return _http_get(url)


def render_via_kroki(mermaid_code: str, fmt: str) -> bytes:
    url = f"https://kroki.io/mermaid/{fmt}"
    return _http_post(url, mermaid_code.encode("utf-8"), "text/plain; charset=utf-8")


def render_diagram(mermaid_code: str, fmt: str, scale: int, theme: str) -> tuple[bytes, str]:
    errors: list[str] = []
    try:
        data = render_via_mermaid_ink(mermaid_code, fmt=fmt, scale=scale, theme=theme)
        if fmt == "png" and data.startswith(b"\x89PNG"):
            return data, "mermaid.ink"
        if fmt == "svg" and (b"<svg" in data[:512]):
            return data, "mermaid.ink"
        errors.append("mermaid.ink returned unexpected payload")
    except Exception as exc:
        errors.append(f"mermaid.ink error: {exc}")

    try:
        data = render_via_kroki(mermaid_code, fmt=fmt)
        if fmt == "png" and data.startswith(b"\x89PNG"):
            return data, "kroki.io"
        if fmt == "svg" and (b"<svg" in data[:512]):
            return data, "kroki.io"
        errors.append("kroki.io returned unexpected payload")
    except Exception as exc:
        errors.append(f"kroki.io error: {exc}")

    raise RuntimeError(" | ".join(errors))


def collect_markdown_files(input_path: Path) -> list[Path]:
    if input_path.is_file():
        return [input_path]
    return sorted(
        p
        for p in input_path.glob("*.md")
        if p.is_file()
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Mermaid diagrams in Markdown docs to PNG and SVG.")
    parser.add_argument(
        "--input",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Markdown file or docs directory (default: docs/)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "diagrams",
        help="Output directory for .mmd, .svg, and .png files (default: docs/diagrams/)",
    )
    parser.add_argument(
        "--scale",
        type=int,
        default=3,
        help="PNG scale factor for mermaid.ink (default: 3 for high-DPI IEEE/PPTX)",
    )
    parser.add_argument(
        "--theme",
        type=str,
        default="default",
        choices=["default", "neutral", "forest", "dark"],
        help="Mermaid theme (default: default; use neutral for grayscale IEEE print)",
    )
    args = parser.parse_args()

    md_files = collect_markdown_files(args.input)
    if not md_files:
        print(f"No Markdown files found in {args.input}", file=sys.stderr)
        return 1

    args.out.mkdir(parents=True, exist_ok=True)

    counter = 0
    failures = 0
    for md_file in md_files:
        blocks = extract_mermaid_blocks(md_file)
        if not blocks:
            continue
        print(f"Scanning {md_file.name}: found {len(blocks)} Mermaid diagram(s)")
        for slug, code in blocks:
            counter += 1
            base_name = f"{counter:02d}_{slug}"
            mmd_path = args.out / f"{base_name}.mmd"
            mmd_path.write_text(code + "\n", encoding="utf-8")

            for fmt in ("svg", "png"):
                out_path = args.out / f"{base_name}.{fmt}"
                try:
                    data, engine = render_diagram(code, fmt=fmt, scale=args.scale, theme=args.theme)
                    out_path.write_bytes(data)
                    print(f"  [OK] {out_path.name} ({len(data):,} bytes via {engine})")
                except Exception as exc:
                    failures += 1
                    print(f"  [FAIL] {out_path.name}: {exc}", file=sys.stderr)

    print(f"\nDone. Diagrams processed: {counter}, Failures: {failures}")
    print(f"Output folder: {args.out}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
