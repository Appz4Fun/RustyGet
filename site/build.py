#!/usr/bin/env python3
"""Build the documentation site.

Reads Markdown pages from site/content, renders them with the Jinja templates
in site/templates, and writes a static site that GitHub Pages can serve.
The configuration reference is generated from the repository's rustyget.conf,
and the Rust port status from rust/PORTING.md.

    python3 site/build.py --out build/site
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markdown_it import MarkdownIt
from markdown_it.token import Token
from mdit_py_plugins.deflist import deflist_plugin
from mdit_py_plugins.tasklists import tasklists_plugin

SITE = Path(__file__).resolve().parent
ROOT = SITE.parent

ALERTS = {
    "NOTE": "note",
    "TIP": "help",
    "IMPORTANT": "important",
    "WARNING": "warning",
    "CAUTION": "caution",
}


@dataclass
class Page:
    slug: str
    source: str
    meta: dict
    body: str = ""
    toc: list = field(default_factory=list)
    sections: list = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"{self.slug}.html"

    @property
    def title(self) -> str:
        return self.meta["title"]


def slugify(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text).lower()
    text = re.sub(r"[`'\"’]", "", text)
    text = re.sub(r"[^a-z0-9]+", "-", text)
    return text.strip("-") or "section"


def split_front_matter(text: str, name: str) -> tuple[dict, str]:
    if not text.startswith("+++\n"):
        raise SystemExit(f"{name}: missing +++ front matter")
    end = text.index("\n+++\n", 4)
    return tomllib.loads(text[4:end]), text[end + 5 :]


def markdown() -> MarkdownIt:
    md = MarkdownIt("commonmark", {"html": True, "typographer": False})
    md.enable(["table", "strikethrough"])
    md.use(deflist_plugin)
    md.use(tasklists_plugin)

    def fence(renderer, tokens, idx, options, env):
        token = tokens[idx]
        lang = token.info.strip().split(" ")[0]
        label = html.escape(lang or "text")
        code = html.escape(token.content)
        return (
            f'<div class="code"><div class="code-head"><span>{label}</span>'
            f'<button class="copy" type="button" hidden>Copy</button></div>'
            f'<pre><code class="language-{label}">{code}</code></pre></div>\n'
        )

    md.add_render_rule("fence", fence)
    md.add_render_rule("table_open", lambda *a: '<div class="table-wrap"><table>\n')
    md.add_render_rule("table_close", lambda *a: "</table></div>\n")
    return md


def rewrite_links(tokens: list[Token]) -> None:
    for token in tokens:
        if token.children:
            rewrite_links(token.children)
        if token.type == "link_open":
            href = token.attrGet("href") or ""
            if not re.match(r"^[a-z]+:", href):
                href = re.sub(r"\.md(#|$)", r".html\1", href)
                token.attrSet("href", href)
            else:
                token.attrSet("class", "ext")


def convert_alerts(tokens: list[Token]) -> list[Token]:
    """Turn GitHub alert blockquotes into compiler-style diagnostics."""
    out: list[Token] = []
    closers: dict[int, str] = {}
    for i, token in enumerate(tokens):
        if token.type == "blockquote_open" and i + 2 < len(tokens):
            inline = tokens[i + 2]
            first = inline.children[0] if inline.children else None
            match = first and re.match(r"^\[!(\w+)\]\s*(.*)$", first.content)
            if match and match.group(1) in ALERTS:
                level = ALERTS[match.group(1)]
                title = match.group(2)
                first.content = ""
                if len(inline.children) > 1 and inline.children[1].type == "softbreak":
                    inline.children[1].type = "text"
                    inline.children[1].content = ""
                token.tag = "aside"
                token.attrSet("class", f"diag diag-{level}")
                closers[token.level] = "aside"
                head = Token("html_block", "", 0)
                head.content = (
                    f'<p class="diag-head"><span class="diag-level">{level}</span>'
                    + (f'<span class="diag-title">: {html.escape(title)}</span>' if title else "")
                    + '</p><div class="diag-body">\n'
                )
                out.append(token)
                out.append(head)
                continue
        if token.type == "blockquote_close" and closers.get(token.level):
            del closers[token.level]
            tail = Token("html_block", "", 0)
            tail.content = "</div>\n"
            token.tag = "aside"
            out.append(tail)
        out.append(token)
    # Drop paragraphs that only held the alert marker.
    cleaned: list[Token] = []
    i = 0
    while i < len(out):
        if (
            out[i].type == "paragraph_open"
            and i + 2 < len(out)
            and out[i + 1].type == "inline"
            and not "".join(c.content for c in out[i + 1].children or []).strip()
            and out[i + 2].type == "paragraph_close"
        ):
            i += 3
            continue
        cleaned.append(out[i])
        i += 1
    return cleaned


def render(md: MarkdownIt, page: Page) -> None:
    env: dict = {}
    tokens = md.parse(page.source, env)
    tokens = convert_alerts(tokens)
    rewrite_links(tokens)
    seen: dict[str, int] = {}
    for i, token in enumerate(tokens):
        if token.type == "heading_open":
            text = tokens[i + 1].content
            slug = slugify(text)
            if slug in seen:
                seen[slug] += 1
                slug = f"{slug}-{seen[slug]}"
            else:
                seen[slug] = 0
            token.attrSet("id", slug)
            plain = re.sub(r"[`*_]", "", text)
            if token.tag in ("h2", "h3"):
                page.toc.append({"level": int(token.tag[1]), "id": slug, "text": plain})
    page.body = md.renderer.render(tokens, md.options, env)
    page.sections = search_sections(page)


def search_sections(page: Page) -> list[dict]:
    """Split the rendered page at h2 headings for the search index."""
    parts = re.split(r'(<h2 id="[^"]+">.*?</h2>)', page.body)
    sections = [{"s": "", "u": page.url, "x": parts[0]}]
    for i in range(1, len(parts), 2):
        hid = re.search(r'id="([^"]+)"', parts[i]).group(1)
        heading = re.sub(r"<[^>]+>", "", parts[i])
        sections.append({"s": html.unescape(heading), "u": f"{page.url}#{hid}", "x": parts[i + 1]})
    for section in sections:
        text = re.sub(r"<[^>]+>", " ", section["x"])
        section["x"] = re.sub(r"\s+", " ", html.unescape(text)).strip()
        section["t"] = page.title
    return [s for s in sections if s["x"] or s["s"]]


# ---------------------------------------------------------------------------
# Generated pages


def section_title(header: str) -> str:
    """"NEWS-SERVERS" -> "News servers", "RSS FEEDS" -> "RSS feeds"."""
    words = header.replace("-", " ").lower().split()
    fixed = {"rss": "RSS", "nzbs": "NZBs"}
    words = [fixed.get(w, w) for w in words]
    words[0] = words[0][0].upper() + words[0][1:]
    return " ".join(words)


RESTART_REQUIRED_OPTIONS = {
    "ControlIP",
    "ControlPort",
    "SecureControl",
    "SecureCert",
    "SecureKey",
    "QueueDir",
    "TempDir",
    "LockFile",
    "DaemonUsername",
    "OutputMode",
    "CrashTrace",
    "CrashDump",
}


def parse_webui_prefs(index_js: Path) -> list[dict]:
    """Extract browser-local Web interface preferences and descriptions from webui/index.js."""
    if not index_js.exists():
        return []
    text = index_js.read_text(encoding="utf-8")
    pattern = re.compile(
        r"this\.description\['(?P<key>[A-Za-z0-9_]+)'\]\s*=\s*(?P<desc>.*?);?\s*\n\s*this\.(?P=key)\s*=\s*(?P<default>[^;\n]+);?",
        re.S,
    )
    options: list[dict] = []
    for m in pattern.finditer(text):
        raw_key = m.group("key")
        name = raw_key[0].upper() + raw_key[1:]
        chunks = re.findall(r"'((?:\\.|[^'])*)'", m.group("desc"))
        desc_text = "".join(chunks).replace("\\n", "\n").replace("\\'", "'").replace("\\\\", "\\")
        lines = desc_text.splitlines()
        blank = lines.index("") if "" in lines else len(lines)
        summary = " ".join(c.strip() for c in lines[:blank])
        values = re.search(r"\(([^()]*)\)\.?$", summary)
        raw_def = m.group("default").strip()
        if raw_def == "true":
            default = "yes"
        elif raw_def == "false":
            default = "no"
        elif len(raw_def) >= 2 and raw_def[0] in ("'", '"') and raw_def[-1] == raw_def[0]:
            default = raw_def[1:-1]
        else:
            default = raw_def
        options.append(
            {
                "name": name,
                "id": slugify(name),
                "default": default,
                "summary": summary,
                "values": values.group(1) if values else "",
                "details": "\n".join(lines[blank + 1 :]).strip() + ("\n\n" if blank < len(lines) else "") + "Stored locally in your browser (not in rustyget.conf).",
                "new": False,
                "changed": False,
                "restart_required": False,
                "webui_pref": True,
            }
        )
    return options


def parse_synthetic_controls(config_js: Path) -> dict[str, list[dict]]:
    """Return synthetic WebUI controls grouped by rustyget.conf section title."""
    if not config_js.exists():
        return {}
    text = config_js.read_text(encoding="utf-8")
    if "Renaming" not in text:
        return {}
    return {
        "Check and repair": [
            {
                "name": "Renaming",
                "id": slugify("Renaming"),
                "default": "After download",
                "summary": "When to restore the original file names from par2 and RAR files (While downloading, After download, Off, Custom).",
                "values": "While downloading, After download, Off, Custom",
                "details": "Sets <DirectRename>, <ParRename>, and <RarRename> together in Simple and Advanced modes. Switch to Expert mode to configure each option individually.",
                "new": True,
                "changed": False,
                "restart_required": False,
                "webui_pref": False,
            }
        ]
    }


def extract_config_js_option_refs(config_js: Path) -> list[str]:
    """Extract option names referenced by LAYOUT cards and OPTION_REQUIRES in webui/config.js."""
    text = config_js.read_text(encoding="utf-8")
    names: list[str] = []
    layout_m = re.search(r"var\s+LAYOUT\s*=\s*\{(.*?)\n\t\};", text, re.S)
    if layout_m:
        for arr_m in re.finditer(r"\b(?:options|advanced)\s*:\s*\[(.*?)\]", layout_m.group(1), re.S):
            names.extend(re.findall(r"'([A-Za-z0-9_.]+)'", arr_m.group(1)))
    req_m = re.search(r"var\s+OPTION_REQUIRES\s*=\s*\[(.*?)\n\t\];", text, re.S)
    if req_m:
        names.extend(re.findall(r"\b(?:option|name)\s*:\s*'([A-Za-z0-9_.]+)'", req_m.group(1)))
    return names


def validate_config_js_options(config_js: Path, known: set[str]) -> None:
    """Fail the build if webui/config.js exposes or wires an option missing from options.html."""
    missing: list[str] = []
    for raw_name in extract_config_js_option_refs(config_js):
        generic = re.sub(r"(\D)\d+\.", r"\1N.", raw_name)
        if generic not in known and raw_name not in missing:
            missing.append(raw_name)
    if missing:
        raise SystemExit(
            "webui/config.js references undocumented option(s) missing from rustyget.conf: "
            + ", ".join(missing)
        )


def parse_conf(path: Path, upstream: dict[str, str], index_js: Path | None = None, config_js: Path | None = None) -> list[dict]:
    """Parse rustyget.conf (plus WebUI preferences and synthetic controls) into documented option sections.

    A comment block directly above an option line documents that option.
    Its first line is the summary, which may end with the allowed values in
    parentheses. Numbered options such as Server1.Host are listed once, as
    ServerN.Host.
    """
    sections: list[dict] = []
    comment: list[str] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        header = re.match(r"^### (.+?)\s+###$", line)
        if header:
            sections.append({"title": section_title(header.group(1)), "options": []})
            comment = []
        elif line.startswith("####") or not line.strip():
            comment = []
        elif option := re.match(r"^#?([A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)?)=(.*)$", line):
            name, value = option.groups()
            generic = re.sub(r"(\D)\d+\.", r"\1N.", name)
            if sections and comment and generic not in seen:
                seen.add(generic)
                blank = comment.index("") if "" in comment else len(comment)
                summary = " ".join(c.strip() for c in comment[:blank])
                values = re.search(r"\(([^()]*)\)\.?$", summary)
                sections[-1]["options"].append(
                    {
                        "name": generic,
                        "id": slugify(generic),
                        "default": value,
                        "summary": summary,
                        "values": values.group(1) if values else "",
                        "details": "\n".join(comment[blank + 1 :]).strip(),
                        "new": generic not in upstream,
                        "changed": generic in upstream and upstream[generic] != summary,
                        "restart_required": generic in RESTART_REQUIRED_OPTIONS,
                        "webui_pref": False,
                    }
                )
            comment = []
        elif line.startswith("#"):
            text = line[1:]
            comment.append(text[1:] if text.startswith(" ") else text)
        else:
            comment = []
    sections = [s for s in sections if s["options"]]
    if config_js is not None:
        synthetic = parse_synthetic_controls(config_js)
        for sec in sections:
            extra = synthetic.get(sec["title"])
            if extra:
                for opt in extra:
                    if opt["name"] not in seen:
                        seen.add(opt["name"])
                        sec["options"].append(opt)
    if index_js is not None:
        webui_opts = [o for o in parse_webui_prefs(index_js) if o["name"] not in seen]
        if webui_opts:
            seen.update(o["name"] for o in webui_opts)
            sections.insert(0, {"title": "Web interface", "options": webui_opts})
    if config_js is not None:
        validate_config_js_options(config_js, seen)
    return sections


def conf_details_html(text: str, known: set[str]) -> str:
    """Render an option's comment block as paragraphs and preformatted lists."""
    blocks = re.split(r"\n\s*\n", text.strip())
    out = []
    for block in blocks:
        lines = [l for l in block.splitlines()]
        if not "".join(lines).strip():
            continue
        body = html.escape("\n".join(lines))

        def link(m: re.Match) -> str:
            name = m.group(1)
            generic = re.sub(r"(\D)\d+\.", r"\1N.", name)
            if generic in known:
                return f'<a href="#{slugify(generic)}"><code>{name}</code></a>'
            return f"<code>{name}</code>"

        body = re.sub(r"&lt;([A-Za-z][A-Za-z0-9.]*)&gt;", link, body)
        if any(l.startswith((" ", "\t")) for l in lines[1:]) or re.search(r"^\s+\w+\s+-", "\n".join(lines), re.M):
            out.append(f'<pre class="conf-pre">{body}</pre>')
        else:
            out.append(f"<p>{' '.join(body.splitlines())}</p>")
    return "\n".join(out)


def options_search(sections: list, url: str, title: str) -> list[dict]:
    entries = []
    for section in sections:
        entries.append({
            "t": title,
            "s": section["title"],
            "u": f"{url}#{section['id']}",
            "x": "Options: " + ", ".join(o["name"] for o in section["options"]),
        })
        for o in section["options"]:
            text = " ".join([o["summary"], o["values"], o["details"]])
            entries.append({
                "t": title,
                "s": o["name"],
                "u": f"{url}#{o['id']}",
                "x": re.sub(r"\s+", " ", text).strip(),
            })
    return entries


def options_page(conf: Path, upstream_file: Path, index_js: Path | None = None, config_js: Path | None = None) -> tuple[str, list, list]:
    upstream = {}
    if upstream_file.exists():
        upstream = dict(l.split("\t", 1) for l in upstream_file.read_text(encoding="utf-8").splitlines() if "\t" in l)
    sections = parse_conf(conf, upstream, index_js=index_js, config_js=config_js)
    known = {o["name"] for s in sections for o in s["options"]}
    parts = []
    toc = []
    total = sum(len(s["options"]) for s in sections)
    new = sum(o["new"] for s in sections for o in s["options"])
    changed = sum(o["changed"] for s in sections for o in s["options"])
    restart_req = sum(o.get("restart_required", False) for s in sections for o in s["options"])
    parts.append(
        f'<p class="lede-sm">{total} options in {len(sections)} sections. '
        f'<span class="tag tag-new">new</span> marks the {new} options that RustyGet added, '
        f'<span class="tag tag-ref">changed</span> marks the {changed} option{"s" if changed != 1 else ""} whose values or meaning RustyGet changed, and '
        f'<span class="tag tag-warn">restart required</span> marks the {restart_req} structural options that need a daemon restart (all others apply live on save). '
        "This page is generated from <code>rustyget.conf</code> and the web interface sources on every build, "
        "so it always matches the code.</p>"
    )
    parts.append(
        '<div class="filter"><label for="opt-filter">Filter options</label>'
        '<input id="opt-filter" type="search" placeholder="Type an option name, like Dupe" autocomplete="off">'
        '<label class="check"><input id="opt-new" type="checkbox"> Only new and changed options</label></div>'
    )
    for section in sections:
        sid = slugify(section["title"])
        if sid in {o["id"] for s2 in sections for o in s2["options"]}:
            sid += "-options"
        section["id"] = sid
        toc.append({"level": 2, "id": sid, "text": section["title"]})
        parts.append(f'<section class="conf-section" data-section><h2 id="{sid}">{html.escape(section["title"])}</h2>')
        for o in section["options"]:
            tag = '<span class="tag tag-new">new</span>' if o["new"] else ""
            if o["changed"]:
                tag += '<span class="tag tag-ref" title="RustyGet changed the values or meaning of this option">changed</span>'
            if o.get("restart_required"):
                tag += '<span class="tag tag-warn" title="Changing this option requires a daemon restart to take effect">restart required</span>'
            if o.get("webui_pref"):
                tag += '<span class="tag tag-ok" title="Saved per browser and applied live">browser preference</span>'
            default = html.escape(o["default"]) if o["default"] else "<em>empty</em>"
            values = f'<span class="conf-values">{html.escape(o["values"])}</span>' if o["values"] else ""
            parts.append(
                f'<article class="conf-option" id="{o["id"]}" data-name="{html.escape(o["name"].lower())}" data-new="{int(o["new"] or o["changed"])}">'
                f'<header><h3><a href="#{o["id"]}">{html.escape(o["name"])}</a></h3>{tag}{values}</header>'
                f'<p class="conf-summary">{html.escape(o["summary"])}</p>'
                f'<p class="conf-default">default <code>{default}</code></p>'
                f'{conf_details_html(o["details"], known)}</article>'
            )
        parts.append("</section>")
    return "\n".join(parts), toc, sections


def rust_modules(src: Path) -> str:
    """A table of the crate's modules, from each file's leading //! comment."""
    rows = []
    for path in sorted(src.glob("*.rs")):
        if path.stem == "lib":
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        doc = []
        for line in lines:
            if not line.startswith("//!"):
                break
            text = line[3:].strip()
            if not text and doc:
                break
            doc.append(text)
        summary = " ".join(doc)
        first = re.match(r"(.+?\.)(\s|$)", summary)
        summary = first.group(1) if first else summary
        if len(summary) > 200:
            summary = summary[:200].rsplit(" ", 1)[0].rstrip(",;:-(") + "…"
        summary = summary.replace("|", "\\|")
        rows.append(f"| `{path.stem}` | {summary} | {len(lines):,} |")
    head = "| Module | What it does | Lines |\n|---|---|---|\n"
    return head + "\n".join(rows) + "\n"


def _fmt_ms_ns(ns: int | None) -> str:
    if ns is None:
        return "—"
    if ns >= 1_000_000:
        return f"{ns / 1_000_000:.2f} ms"
    if ns >= 1_000:
        return f"{ns / 1_000:.1f} us"
    return f"{ns} ns"


def _drift_tag(state: str, reason: str = "") -> str:
    cls, label = {
        "within_baseline": ("tag-ok", "within baseline"),
        "faster": ("tag-ok", "faster"),
        "baseline_forming": ("tag-ref", "baseline forming"),
        "drift_warning": ("tag-warn", "drift warning"),
        "drastic_regression": ("tag-bad", "drastic regression"),
        "no_data": ("tag-warn", "no data"),
    }.get(state, ("tag-ref", state or "unknown"))
    title_attr = f' title="{html.escape(reason)}"' if reason else ""
    return f'<span class="tag {cls}"{title_attr}>{html.escape(label)}</span>'


def _health_tag(state: str) -> str:
    cls, label = {
        "healthy": ("tag-ok", "healthy"),
        "incomplete_legs": ("tag-warn", "incomplete legs"),
        "broken_test": ("tag-bad", "broken test"),
    }.get(state, ("tag-ref", state or "unknown"))
    return f'<span class="tag {cls}">{html.escape(label)}</span>'


def _platform_bar_svg(drift: dict[str, dict], expected_legs: list[str]) -> str:
    rows = []
    max_ms = 5.0
    for leg in expected_legs:
        entry = drift.get(leg) or {}
        latest = entry.get("latest") or {}
        p50 = (latest.get("p50_upper_ns") or 0) / 1_000_000.0
        p99 = (latest.get("p99_upper_ns") or 0) / 1_000_000.0
        base = (entry.get("baseline_p99_ns") or 0) / 1_000_000.0
        max_ms = max(max_ms, p99, base)
        rows.append((leg, entry.get("state", "no_data"), p50, p99, base))

    axis_max = max(5.0, round(max_ms * 1.18 + 0.5, 1))
    left_pad, right_pad, row_h, top_pad = 152, 92, 46, 24
    chart_w = 760
    plot_w = chart_w - left_pad - right_pad
    chart_h = top_pad + len(rows) * row_h + 44

    def x_pos(ms: float) -> float:
        return left_pad + min(1.0, max(0.0, ms / axis_max)) * plot_w

    parts = [
        '<div class="bench-chart">',
        f'<svg viewBox="0 0 {chart_w} {chart_h}" role="img" aria-labelledby="bench-platform-chart-title">',
        '<title id="bench-platform-chart-title">Latest passing callback latency (p50 and p99) per runner leg against prior median baseline</title>',
    ]
    for step_idx in range(5):
        val = axis_max * step_idx / 4.0
        x = x_pos(val)
        parts.append(
            f'<line x1="{x:.1f}" y1="{top_pad}" x2="{x:.1f}" y2="{top_pad + len(rows) * row_h}" '
            'stroke="var(--line)" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x:.1f}" y="{top_pad + len(rows) * row_h + 16}" text-anchor="middle" '
            f'fill="var(--muted)" font-size="11" font-family="var(--font-mono)">{val:.1f} ms</text>'
        )

    ceil_x = x_pos(250.0)
    if 250.0 <= axis_max:
        parts.append(
            f'<line x1="{ceil_x:.1f}" y1="{top_pad}" x2="{ceil_x:.1f}" y2="{top_pad + len(rows) * row_h}" '
            'stroke="var(--ember)" stroke-width="1.2" stroke-dasharray="4 3"/>'
        )

    for idx, (leg, state, p50, p99, base) in enumerate(rows):
        y = top_pad + idx * row_h + 10
        color = {
            "drastic_regression": "var(--ember)",
            "drift_warning": "var(--amber)",
            "faster": "var(--patina)",
            "within_baseline": "var(--patina)",
        }.get(state, "var(--steel)")
        parts.append(
            f'<text x="{left_pad - 10}" y="{y + 15}" text-anchor="end" fill="var(--ink)" '
            f'font-size="12" font-family="var(--font-mono)">{html.escape(leg)}</text>'
        )
        if p99 > 0:
            w99 = max(2.0, x_pos(p99) - left_pad)
            parts.append(
                f'<rect x="{left_pad}" y="{y}" width="{w99:.1f}" height="12" rx="3" fill="{color}" fill-opacity="0.88"/>'
            )
            if p50 > 0:
                w50 = max(2.0, x_pos(p50) - left_pad)
                parts.append(
                    f'<rect x="{left_pad}" y="{y + 14}" width="{w50:.1f}" height="7" rx="2" fill="var(--steel)" fill-opacity="0.9"/>'
                )
            if base > 0:
                bx = x_pos(base)
                parts.append(
                    f'<line x1="{bx:.1f}" y1="{y - 2}" x2="{bx:.1f}" y2="{y + 22}" '
                    'stroke="var(--ink)" stroke-width="1.6"/>'
                )
            label_x = left_pad + plot_w + 10
            parts.append(
                f'<text x="{label_x:.1f}" y="{y + 11}" fill="var(--ink)" font-size="11" '
                f'font-family="var(--font-mono)">{p99:.2f} ms</text>'
            )
        else:
            parts.append(
                f'<text x="{left_pad + 6}" y="{y + 13}" fill="var(--muted)" font-size="11">no passing sample</text>'
            )

    ly = chart_h - 8
    parts.append(
        f'<rect x="{left_pad}" y="{ly - 9}" width="10" height="9" rx="2" fill="var(--patina)"/>'
        f'<text x="{left_pad + 14}" y="{ly - 1}" fill="var(--muted)" font-size="11">p99 upper bound</text>'
        f'<rect x="{left_pad + 126}" y="{ly - 8}" width="10" height="7" rx="2" fill="var(--steel)"/>'
        f'<text x="{left_pad + 140}" y="{ly - 1}" fill="var(--muted)" font-size="11">p50 upper bound</text>'
        f'<line x1="{left_pad + 256}" y1="{ly - 10}" x2="{left_pad + 256}" y2="{ly + 1}" stroke="var(--ink)" stroke-width="1.6"/>'
        f'<text x="{left_pad + 264}" y="{ly - 1}" fill="var(--muted)" font-size="11">prior median</text>'
    )
    parts.append("</svg>")
    parts.append(
        '<p class="bench-chart-cap">Headline <code>ram_part40</code> coordinator callback latency across runner architectures; vertical tick marks prior median p99.</p>'
    )
    parts.append("</div>")
    return "\n".join(parts)


def _marker_svg(kind: str, cx: float, cy: float, col: str, r: float = 3.5) -> str:
    if kind == "square":
        return f'<rect x="{cx - r:.1f}" y="{cy - r:.1f}" width="{2 * r:.1f}" height="{2 * r:.1f}" fill="{col}"/>'
    if kind == "diamond":
        return (
            f'<polygon points="{cx:.1f},{cy - r - 0.8:.1f} {cx + r + 0.8:.1f},{cy:.1f} '
            f'{cx:.1f},{cy + r + 0.8:.1f} {cx - r - 0.8:.1f},{cy:.1f}" fill="{col}"/>'
        )
    if kind == "triangle":
        return (
            f'<polygon points="{cx:.1f},{cy - r - 0.8:.1f} {cx + r + 0.8:.1f},{cy + r:.1f} '
            f'{cx - r - 0.8:.1f},{cy + r:.1f}" fill="{col}"/>'
        )
    if kind == "ring":
        return f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="var(--surface)" stroke="{col}" stroke-width="1.8"/>'
    return f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{col}"/>'


def _trend_chart_svg(runs: list[dict], expected_legs: list[str]) -> str:
    ordered = list(reversed(runs[:12]))
    if not ordered:
        return ""
    # Encode platform identity with non-state Oxide tokens, dash patterns, and marker shapes
    # so outcome colors (--patina, --amber, --ember) stay reserved for run health bands.
    series_styles: dict[str, tuple[str, str, str]] = {
        "ubuntu-24.04": ("var(--rust)", "", "circle"),
        "ubuntu-26.04": ("var(--steel)", "", "square"),
        "ubuntu-24.04-arm": ("var(--ink)", "6 3", "diamond"),
        "ubuntu-26.04-arm": ("var(--muted)", "4 3", "triangle"),
        "macos-15": ("var(--steel)", "2 2.5", "ring"),
    }
    max_ms = 5.0
    series: dict[str, list[tuple[int, float]]] = {leg: [] for leg in expected_legs}
    for idx, run in enumerate(ordered):
        for leg in expected_legs:
            rec = ((run.get("legs") or {}).get(leg) or {}).get("cases", {}).get("ram_part40") or {}
            cb = rec.get("callback_metrics") or {}
            p99 = cb.get("p99_upper_ns")
            if rec.get("passed") and cb.get("valid") and isinstance(p99, int) and p99 > 0:
                ms = p99 / 1_000_000.0
                max_ms = max(max_ms, ms)
                series[leg].append((idx, ms))

    axis_max = max(5.0, round(max_ms * 1.15 + 0.5, 1))
    chart_w, chart_h = 760, 240
    left_pad, right_pad, top_pad, bottom_pad = 60, 24, 20, 60
    plot_w = chart_w - left_pad - right_pad
    plot_h = chart_h - top_pad - bottom_pad
    denom = max(1, len(ordered) - 1)

    def x_of(i: int) -> float:
        return left_pad + (i / denom) * plot_w if len(ordered) > 1 else left_pad + plot_w / 2.0

    def y_of(ms: float) -> float:
        return top_pad + plot_h - min(1.0, max(0.0, ms / axis_max)) * plot_h

    parts = [
        '<div class="bench-chart">',
        f'<svg viewBox="0 0 {chart_w} {chart_h}" role="img" aria-labelledby="bench-trend-chart-title">',
        '<title id="bench-trend-chart-title">Commit-by-commit p99 coordinator callback latency trend across CI runners</title>',
    ]
    for step_idx in range(4):
        val = axis_max * step_idx / 3.0
        y = y_of(val)
        parts.append(
            f'<line x1="{left_pad}" y1="{y:.1f}" x2="{chart_w - right_pad}" y2="{y:.1f}" '
            'stroke="var(--line)" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{left_pad - 8}" y="{y + 3:.1f}" text-anchor="end" fill="var(--muted)" '
            f'font-size="11" font-family="var(--font-mono)">{val:.1f}</text>'
        )

    for idx, run in enumerate(ordered):
        x = x_of(idx)
        th_state = (run.get("test_health") or {}).get("state", "healthy")
        if th_state != "healthy":
            band_col = "var(--ember)" if th_state == "broken_test" else "var(--amber)"
            parts.append(
                f'<line x1="{x:.1f}" y1="{top_pad}" x2="{x:.1f}" y2="{top_pad + plot_h}" '
                f'stroke="{band_col}" stroke-opacity="0.35" stroke-width="6"/>'
            )
        sha = html.escape(str(run.get("head_short") or "")[:7])
        parts.append(
            f'<text x="{x:.1f}" y="{top_pad + plot_h + 20}" text-anchor="middle" fill="var(--muted)" '
            f'font-size="10" font-family="var(--font-mono)">{sha}</text>'
        )

    for leg in expected_legs:
        pts = series[leg]
        if not pts:
            continue
        col, dash, marker = series_styles.get(leg, ("var(--ink)", "", "circle"))
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        coords = " ".join(f"{x_of(i):.1f},{y_of(ms):.1f}" for i, ms in pts)
        if len(pts) >= 2:
            parts.append(
                f'<polyline fill="none" stroke="{col}" stroke-width="2"{dash_attr} points="{coords}"/>'
            )
        for i, ms in pts:
            parts.append(_marker_svg(marker, x_of(i), y_of(ms), col, 3.5))

    lx = left_pad
    ly = chart_h - 10
    for leg in expected_legs:
        col, dash, marker = series_styles.get(leg, ("var(--ink)", "", "circle"))
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        parts.append(
            f'<line x1="{lx}" y1="{ly - 4}" x2="{lx + 16}" y2="{ly - 4}" '
            f'stroke="{col}" stroke-width="2"{dash_attr}/>'
            f'{_marker_svg(marker, lx + 8, ly - 4, col, 3.2)}'
            f'<text x="{lx + 21}" y="{ly}" fill="var(--muted)" font-size="10.5" '
            f'font-family="var(--font-mono)">{html.escape(leg)}</text>'
        )
        lx += len(leg) * 6.8 + 36
    parts.append("</svg>")
    parts.append(
        '<p class="bench-chart-cap">Chronological p99 callback trend (ms, lower is better). Vertical tinted bands highlight incomplete or broken CI runs.</p>'
    )
    parts.append("</div>")
    return "\n".join(parts)


def benchmarks_page(bench_path: Path, nativeness_path: Path) -> tuple[str, list[dict], dict]:
    """Generate the GitHub Pages benchmark and CI health dashboard HTML."""
    if bench_path.is_file():
        data = json.loads(bench_path.read_text(encoding="utf-8"))
    else:
        data = {
            "schema_version": 1,
            "expected_legs": ["ubuntu-24.04", "ubuntu-26.04", "ubuntu-24.04-arm", "ubuntu-26.04-arm", "macos-15"],
            "suite_cases": ["ram_part40", "live_fallback", "live_off", "manual", "repair_off"],
            "case_meta": {},
            "overall_banner": {
                "level": "warning",
                "title": "No benchmark data file provided",
                "summary": "Run site/tools/collect_ci_benchmarks.py to populate benchmark metrics.",
            },
            "platform_drift": {},
            "local_verification": None,
            "runs": [],
        }

    expected_legs: list[str] = list(data.get("expected_legs") or [])
    suite_cases: list[str] = list(data.get("suite_cases") or ["ram_part40", "live_fallback", "live_off", "manual", "repair_off"])
    case_meta: dict[str, dict] = data.get("case_meta") or {}
    runs: list[dict] = data.get("runs") or []
    drift: dict[str, dict] = data.get("platform_drift") or {}
    local_ver: dict | None = data.get("local_verification")
    banner: dict = data.get("overall_banner") or {}

    nativeness_score = "—"
    nativeness_sub = "Rust nativeness baseline unavailable"
    if nativeness_path.is_file():
        nat = json.loads(nativeness_path.read_text(encoding="utf-8"))
        hl = nat.get("headline") or {}
        tot = nat.get("totals") or {}
        if isinstance(hl.get("score"), (int, float)):
            nativeness_score = f"{hl['score']:.1f}%"
            nativeness_sub = f"{hl.get('code_lines', 0):,} Rust lines · {tot.get('fn_count', 0):,} fns"

    level = banner.get("level", "warning")
    if level not in ("note", "help", "important", "warning", "caution"):
        level = "warning"
    banner_label = {"help": "healthy", "warning": "attention", "caution": "alert"}.get(level, level)

    parts: list[str] = [
        f'<aside class="diag diag-{level}">',
        f'<p class="diag-head"><span class="diag-level">{html.escape(banner_label)}</span>'
        f'<span class="diag-title">: {html.escape(str(banner.get("title") or "CI status"))}</span></p>',
        f'<div class="diag-body"><p>{html.escape(str(banner.get("summary") or ""))}</p></div>',
        "</aside>",
    ]

    if isinstance(local_ver, dict) and local_ver.get("cases"):
        l_cases = local_ver["cases"]
        l_pass = "passed" if local_ver.get("all_passed") else "failed"
        l_live_off = (l_cases.get("live_off") or {}).get("repair_summary") or "—"
        l_fb = (l_cases.get("live_fallback") or {}).get("repair_summary") or "—"
        l_cls = "diag-help" if local_ver.get("all_passed") else "diag-caution"
        parts.append(
            f'<aside class="diag {l_cls}">'
            f'<p class="diag-head"><span class="diag-level">local verification</span>'
            f'<span class="diag-title">: {html.escape(str(local_ver.get("label") or "Local run"))} '
            f'(<code>{html.escape(str(local_ver.get("commit_short") or ""))}</code>, '
            f'{html.escape(str(local_ver.get("suite_mode") or "5-case"))})</span></p>'
            f'<div class="diag-body"><p>All {len(l_cases)} suite cases {html.escape(l_pass)} locally: '
            f'<code>live_off</code> logged <code>{html.escape(l_live_off)}</code> and '
            f'<code>live_fallback</code> logged <code>{html.escape(l_fb)}</code>.</p></div>'
            "</aside>"
        )

    latest_run = runs[0] if runs else None
    latest_th = (latest_run.get("test_health") or {}) if latest_run else {}
    kpi_health_val = f"{latest_th.get('legs_succeeded', 0)}/{latest_th.get('legs_total', len(expected_legs))} legs" if latest_run else "0 runs"
    kpi_health_sub = (
        f"Latest main run {latest_run.get('head_short', '')}: {latest_th.get('state', 'unknown')}"
        if latest_run
        else "No runs loaded"
    )

    p99_vals = [
        d["latest"]["p99_upper_ns"]
        for d in drift.values()
        if isinstance(d.get("latest"), dict) and d["latest"].get("p99_upper_ns")
    ]
    p50_vals = [
        d["latest"]["p50_upper_ns"]
        for d in drift.values()
        if isinstance(d.get("latest"), dict) and d["latest"].get("p50_upper_ns")
    ]
    if p99_vals:
        lo99, hi99 = min(p99_vals), max(p99_vals)
        kpi_p99_val = _fmt_ms_ns(lo99) if lo99 == hi99 else f"{lo99 / 1e6:.2f}–{hi99 / 1e6:.2f} ms"
        kpi_p99_sub = f"Median p50 range: {min(p50_vals) / 1e6:.2f}–{max(p50_vals) / 1e6:.2f} ms" if p50_vals else "Across CI runners"
    else:
        kpi_p99_val = "—"
        kpi_p99_sub = "No valid callback samples"

    src_reads = [
        d["latest"]["source_bytes_read"]
        for d in drift.values()
        if isinstance(d.get("latest"), dict) and d["latest"].get("source_bytes_read") is not None
    ]
    zero_reads = src_reads and all(v == 0 for v in src_reads)
    kpi_io_val = "0 B read" if zero_reads else (f"{max(src_reads):,} B" if src_reads else "—")
    kpi_io_sub = "100/100 PAR2 slices verified in RAM on ram_part40" if zero_reads else "Source disk bytes read during live repair"

    parts.extend(
        [
            '<div class="bench-kpis">',
            f'<article class="bench-kpi"><p class="bench-kpi-label">Latest CI health</p><p class="bench-kpi-val">{html.escape(kpi_health_val)}</p><p class="bench-kpi-sub">{html.escape(kpi_health_sub)}</p></article>',
            f'<article class="bench-kpi"><p class="bench-kpi-label">Callback p99 (ram_part40)</p><p class="bench-kpi-val">{html.escape(kpi_p99_val)}</p><p class="bench-kpi-sub">{html.escape(kpi_p99_sub)}</p></article>',
            f'<article class="bench-kpi"><p class="bench-kpi-label">Live PAR source reads</p><p class="bench-kpi-val">{html.escape(kpi_io_val)}</p><p class="bench-kpi-sub">{html.escape(kpi_io_sub)}</p></article>',
            f'<article class="bench-kpi"><p class="bench-kpi-label">Rust codebase share</p><p class="bench-kpi-val">{html.escape(nativeness_score)}</p><p class="bench-kpi-sub">{html.escape(nativeness_sub)}</p></article>',
            "</div>",
        ]
    )

    toc = [
        {"level": 2, "id": "scenario-matrix", "text": "Scenario matrix"},
        {"level": 2, "id": "platform-latency", "text": "Platform callback latency and drift"},
        {"level": 2, "id": "run-history", "text": "Recent main-branch CI runs"},
        {"level": 2, "id": "raw-data", "text": "Machine-readable feed"},
    ]

    # 1. Scenario matrix
    parts.append('<h2 id="scenario-matrix">Scenario matrix</h2>')
    parts.append(
        '<div class="table-wrap bench-table"><table><thead><tr>'
        '<th>Scenario</th><th>Expected</th>'
        '<th>Latest main CI</th><th>Local 5-case</th><th>p50 / p99</th><th>What it verifies</th>'
        '</tr></thead><tbody>'
    )
    local_cases = (local_ver or {}).get("cases") or {}
    # Pick representative CI leg with this case (prefer ubuntu-24.04, then any leg).
    def _pick_ci_case(case_name: str) -> tuple[str, dict | None]:
        if not latest_run:
            return ("", None)
        legs = latest_run.get("legs") or {}
        for lname in expected_legs:
            c = ((legs.get(lname) or {}).get("cases") or {}).get(case_name)
            if isinstance(c, dict) and c.get("state") != "not_in_suite":
                return (lname, c)
        for lname in expected_legs:
            c = ((legs.get(lname) or {}).get("cases") or {}).get(case_name)
            if isinstance(c, dict):
                return (lname, c)
        return ("", None)

    for cname in suite_cases:
        meta = case_meta.get(cname) or {}
        guard = bool(meta.get("policy_guard"))
        role_html = '<span class="tag tag-ref">policy guard</span>' if guard else '<span class="tag tag-ok">repair path</span>'
        exp_status = str(meta.get("expected_status") or "—")

        ci_leg_name, ci_rec = _pick_ci_case(cname)
        if not ci_rec:
            ci_cell = '<span class="tag tag-warn">missing</span>'
        elif ci_rec.get("state") == "not_in_suite":
            ci_cell = '<span class="tag tag-ref">not in legacy run</span>'
        else:
            ok_tag = '<span class="tag tag-ok">PASS</span>' if ci_rec.get("passed") else '<span class="tag tag-bad">FAIL</span>'
            ci_rs = ci_rec.get("repair_summary") or ci_rec.get("status") or ""
            anomaly = '<br><span class="tag tag-warn">legacy summary bug</span>' if ci_rec.get("accounting_anomaly") else ""
            ci_cell = f"{ok_tag} <small>({html.escape(ci_leg_name)})</small><br><code>{html.escape(str(ci_rs))}</code>{anomaly}"

        loc_rec = local_cases.get(cname)
        if not loc_rec:
            loc_cell = "—"
        else:
            lok = '<span class="tag tag-ok">PASS</span>' if loc_rec.get("passed") else '<span class="tag tag-bad">FAIL</span>'
            loc_rs = loc_rec.get("repair_summary") or loc_rec.get("status") or ""
            loc_cell = f"{lok}<br><code>{html.escape(str(loc_rs))}</code>"

        cb_source = ci_rec if (ci_rec and isinstance(ci_rec.get("callback_metrics"), dict)) else loc_rec
        cb_obj = (cb_source or {}).get("callback_metrics") or {}
        pct = cb_obj.get("percentiles") or {}
        p50_ns = pct["p50"][1] if isinstance(pct.get("p50"), list) and len(pct["p50"]) == 2 else None
        p99_ns = cb_obj.get("p99_upper_ns")
        cb_cell = f"{_fmt_ms_ns(p50_ns)} / {_fmt_ms_ns(p99_ns)}"

        parts.append(
            f"<tr><td><code>{html.escape(cname)}</code><br>{role_html}</td>"
            f"<td><code>{html.escape(exp_status)}</code></td>"
            f'<td class="bench-code-wrap">{ci_cell}</td>'
            f'<td class="bench-code-wrap">{loc_cell}</td>'
            f'<td class="bench-num">{html.escape(cb_cell)}</td>'
            f'<td>{html.escape(str(meta.get("summary") or ""))}</td></tr>'
        )
    parts.append("</tbody></table></div>")

    # 2. Platform callback latency and drift
    parts.append('<h2 id="platform-latency">Platform callback latency and drift</h2>')
    parts.append(_platform_bar_svg(drift, expected_legs))
    parts.append(
        '<div class="table-wrap bench-table"><table><thead><tr>'
        '<th>Runner leg</th><th class="bench-num">p50</th><th class="bench-num">p95</th>'
        '<th class="bench-num">p99</th><th class="bench-num">Median</th>'
        '<th class="bench-num">Delta</th><th class="bench-num">Decode / call</th><th>Drift</th>'
        '</tr></thead><tbody>'
    )
    for leg in expected_legs:
        d = drift.get(leg) or {"state": "no_data", "reason": "No data"}
        lat = d.get("latest") or {}
        delta_ns = d.get("delta_ns")
        delta_pct = d.get("delta_pct")
        if isinstance(delta_ns, int) and delta_pct is not None:
            delta_html = f"{delta_ns / 1e6:+.2f} ms<br><small>({delta_pct:+.1f}%)</small>"
        else:
            delta_html = "—"
        dec_call = f"{_fmt_ms_ns(lat.get('decode_ns'))}<br><small>{_fmt_ms_ns(lat.get('repair_call_ns'))}</small>"
        parts.append(
            f"<tr><td><code>{html.escape(leg)}</code></td>"
            f'<td class="bench-num">{html.escape(_fmt_ms_ns(lat.get("p50_upper_ns")))}</td>'
            f'<td class="bench-num">{html.escape(_fmt_ms_ns(lat.get("p95_upper_ns")))}</td>'
            f'<td class="bench-num">{html.escape(_fmt_ms_ns(lat.get("p99_upper_ns")))}</td>'
            f'<td class="bench-num">{html.escape(_fmt_ms_ns(d.get("baseline_p99_ns")))}</td>'
            f'<td class="bench-num">{delta_html}</td>'
            f'<td class="bench-num">{dec_call}</td>'
            f'<td>{_drift_tag(d.get("state", "no_data"), d.get("reason", ""))}</td></tr>'
        )
    parts.append("</tbody></table></div>")

    # 3. Run history
    parts.append('<h2 id="run-history">Recent main-branch CI runs</h2>')
    parts.append(_trend_chart_svg(runs, expected_legs))
    parts.append(
        '<div class="table-wrap bench-table"><table><thead><tr>'
        '<th>Commit</th><th>Health</th><th>Suite</th><th>Runner legs</th>'
        '<th>Post-PAR summary (<code>live_off</code>)</th><th>Run</th>'
        '</tr></thead><tbody>'
    )
    for run in runs:
        th = run.get("test_health") or {}
        legs_map = run.get("legs") or {}
        pill_bits = []
        live_off_summary = "—"
        for lname in expected_legs:
            lentry = legs_map.get(lname) or {}
            conc = (lentry.get("conclusion") or "missing").lower()
            tcls = {
                "success": "tag-ok",
                "cancelled": "tag-warn",
                "skipped": "tag-ref",
            }.get(conc, "tag-bad")
            pill_bits.append(f'<span class="tag {tcls}">{html.escape(lname)}: {html.escape(conc)}</span>')
            lo = (lentry.get("cases") or {}).get("live_off") or {}
            if live_off_summary == "—" and lo.get("repair_summary"):
                live_off_summary = str(lo["repair_summary"])

        msg = str(run.get("head_message") or "")
        if len(msg) > 68:
            msg = msg[:67].rstrip() + "…"
        run_url = html.escape(str(run.get("html_url") or "#"))
        short_sha = html.escape(str(run.get("head_short") or ""))
        run_id = html.escape(str(run.get("run_id") or ""))
        anomaly_note = (
            '<br><span class="tag tag-warn">legacy post-PAR summary bug</span>'
            if th.get("accounting_anomalies")
            else ""
        )
        parts.append(
            f"<tr><td><code>{short_sha}</code><br><small>{html.escape(msg)}</small></td>"
            f'<td>{_health_tag(th.get("state", "unknown"))}</td>'
            f'<td><code>{html.escape(str(th.get("suite_mode") or ""))}</code></td>'
            f'<td><div class="bench-legs">{"".join(pill_bits)}</div></td>'
            f'<td class="bench-code-wrap"><code>{html.escape(live_off_summary)}</code>{anomaly_note}</td>'
            f'<td><a class="ext" href="{run_url}">#{run_id}</a></td></tr>'
        )
    parts.append("</tbody></table></div>")

    # 4. Machine-readable feed
    parts.extend(
        [
            '<h2 id="raw-data">Machine-readable feed</h2>',
            '<p>The static site build exports the full normalized JSON dataset at '
            '<a href="benchmarks.json"><code>benchmarks.json</code></a>. Regenerate or refresh it from GitHub Actions artifacts with:</p>',
            '<div class="code"><div class="code-head"><span>sh</span>'
            '<button class="copy" type="button" hidden>Copy</button></div>'
            '<pre><code class="language-sh">python3 site/tools/collect_ci_benchmarks.py --repo Appz4Fun/RustyGet --branch main --limit 12 --seed site/data/benchmarks-seed.json --out site/data/benchmarks-seed.json\n'
            "</code></pre></div>",
        ]
    )

    return "\n".join(parts), toc, data


# ---------------------------------------------------------------------------


MARKER = ".rustyget-site"


def prepare_output(out: Path) -> None:
    """Empty the output directory, refusing anything that isn't ours to delete.

    Only a directory that an earlier build marked as its output, or an empty
    one, is cleared. The repository, its parents and the site sources never are.
    """
    if out == ROOT or out in ROOT.parents or out == SITE or SITE in out.parents or out in SITE.parents:
        raise SystemExit(f"refusing to write the site into {out}: choose a separate directory, such as build/site")
    if out.exists():
        if not out.is_dir():
            raise SystemExit(f"{out} exists and isn't a directory")
        if (out / MARKER).exists():
            shutil.rmtree(out)
        elif any(out.iterdir()):
            raise SystemExit(f"{out} isn't empty and wasn't made by this script; remove it or choose another directory")
    out.mkdir(parents=True, exist_ok=True)
    (out / MARKER).write_text("Output of site/build.py. The next build deletes this directory.\n")


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def build(out: Path, bench_data: Path | None = None) -> None:
    config = tomllib.loads((SITE / "site.toml").read_text(encoding="utf-8"))
    md = markdown()
    pages: dict[str, Page] = {}
    nav = []
    for group in config["nav"]:
        items = []
        for slug in group["pages"]:
            source = SITE / "content" / f"{slug}.md"
            meta, body = split_front_matter(source.read_text(encoding="utf-8"), source.name)
            page = Page(slug=slug, source=body, meta=meta)
            pages[slug] = page
            items.append(page)
        nav.append({"title": group["title"], "pages": items})

    for page in pages.values():
        if page.meta.get("generated") == "options":
            body, toc, conf_sections = options_page(
                ROOT / "rustyget.conf",
                SITE / "data" / "upstream-options.txt",
                index_js=ROOT / "webui" / "index.js",
                config_js=ROOT / "webui" / "config.js",
            )
            render(md, page)
            page.sections = search_sections(page) + options_search(conf_sections, page.url, page.title)
            page.body = page.body + body
            page.toc = page.toc + toc
        elif page.meta.get("generated") == "porting":
            porting = (ROOT / "rust" / "PORTING.md").read_text(encoding="utf-8")
            porting = re.sub(r"^# .*\n", "", porting, count=1)
            porting = re.sub(r"^## ", "### ", porting, flags=re.M)
            page.source = page.source.replace("<!-- modules -->", rust_modules(ROOT / "rust" / "src"))
            page.source = page.source.replace("<!-- porting -->", porting)
            render(md, page)
        elif page.meta.get("generated") == "benchmarks":
            bench_path = (bench_data or (SITE / "data" / "benchmarks-seed.json")).resolve()
            body, toc, bench_payload = benchmarks_page(bench_path, ROOT / "docs" / "nativeness" / "baseline.json")
            render(md, page)
            page.body = page.body + "\n" + body
            page.toc = page.toc + toc
            page.sections = search_sections(page)
        else:
            render(md, page)

    order = [p for group in nav for p in group["pages"]]
    # links to the source follow the branch this build came from (GitHub
    # Actions sets GITHUB_REF_NAME), so a deploy from main links to main
    site_config = dict(config["site"])
    site_config["branch"] = os.environ.get("GITHUB_REF_NAME") or site_config["branch"]
    sha = git("rev-parse", "--short=8", "HEAD")
    built = git("log", "-1", "--format=%cs")

    jenv = Environment(
        loader=FileSystemLoader(SITE / "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    prepare_output(out)
    shutil.copytree(SITE / "assets", out / "assets")
    (out / ".nojekyll").write_text("")
    if "benchmarks" in pages:
        (out / "benchmarks.json").write_text(
            json.dumps(bench_payload, indent=2) + "\n", encoding="utf-8"
        )

    index = []
    for i, page in enumerate(order):
        template = jenv.get_template(page.meta.get("template", "page") + ".html")
        rendered = template.render(
            site=site_config,
            nav=nav,
            page=page,
            prev=order[i - 1] if i > 0 else None,
            next=order[i + 1] if i + 1 < len(order) else None,
            sha=sha,
            built=built,
            root="",
        )
        (out / page.url).write_text(rendered, encoding="utf-8")
        for section in page.sections:
            index.append(section)

    # GitHub Pages serves 404.html at whatever path was missing, so its links
    # start at the site's base path instead of being relative
    base_path = urlsplit(config["site"]["base_url"]).path or "/"
    not_found = Page(slug="404", source="", meta={"title": "Page not found", "description": "The page does not exist."})
    not_found.body = (
        '<p class="lede-sm">This page does not exist. It may have moved when the documentation was reorganized.</p>'
        f'<p><a class="button primary" href="{base_path}index.html">Go to the overview</a></p>'
    )
    (out / "404.html").write_text(
        jenv.get_template("page.html").render(
            site=site_config, nav=nav, page=not_found, prev=None, next=None, sha=sha, built=built,
            root=base_path,
        ),
        encoding="utf-8",
    )
    (out / "search.json").write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")

    base = config["site"]["base_url"].rstrip("/") + "/"
    urls = "".join(f"<url><loc>{base}{p.url}</loc></url>" for p in order)
    (out / "sitemap.xml").write_text(
        f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>\n'
    )
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base}sitemap.xml\n")
    print(f"built {len(order)} pages into {out}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=ROOT / "build" / "site", help="output directory")
    parser.add_argument(
        "--bench-data",
        type=Path,
        default=SITE / "data" / "benchmarks-seed.json",
        help="CI benchmark JSON path for the benchmarks dashboard",
    )
    args = parser.parse_args()
    build(args.out.resolve(), bench_data=args.bench_data.resolve())


if __name__ == "__main__":
    main()
