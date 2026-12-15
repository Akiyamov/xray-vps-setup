#!/usr/bin/env python3
"""Generate a unique, non-fingerprinted static camouflage website and robots.txt."""

import html
import os
import random
import secrets
import sys

FIRST_PARTS = [
    "North", "South", "East", "West", "Red", "Blue", "Green", "Silver", "Iron",
    "Oak", "Pine", "Cedar", "River", "Stone", "Clear", "Bright", "Quiet", "Swift",
    "Harbor", "Summit", "Valley", "Meadow", "Canyon", "Timber", "Amber", "Slate",
]
SECOND_PARTS = [
    "Point", "Field", "Ridge", "Creek", "Works", "Group", "Press", "Craft",
    "Bench", "House", "Notes", "Archive", "Journal", "Desk", "Lane", "Port",
    "Harbor", "Bridge", "Forge", "Garden", "Anchor", "Scale", "Track", "Loop",
]
DOMAINS_TOPICS = [
    ("software architecture", "distributed storage", "build tooling", "CI pipelines"),
    ("urban planning", "public transit", "mapping tools", "civic datasets"),
    ("industrial design", "material testing", "CAD workflows", "prototyping"),
    ("audio engineering", "acoustic modeling", "signal filters", "studio notes"),
    ("botanical surveys", "climate records", "soil telemetry", "field logs"),
    ("financial accounting", "ledger audits", "tax compliance", "reporting"),
]
VERBS = ["tracks", "organizes", "maintains", "documents", "measures", "publishes", "reviews", "indexes"]
ADJECTIVES = ["small", "independent", "internal", "regional", "minimal", "open", "practical", "quarterly"]

LIGHT_THEMES = [
    ("#ffffff", "#f8fafc", "#0f172a", "#475569", "#2563eb", "#e2e8f0"),
    ("#fafaf9", "#f5f5f4", "#1c1917", "#57534e", "#b45309", "#e7e5e4"),
    ("#f8fafc", "#ffffff", "#1e293b", "#64748b", "#0d9488", "#cbd5e1"),
]
DARK_THEMES = [
    ("#0f172a", "#1e293b", "#f1f5f9", "#94a3b8", "#38bdf8", "#334155"),
    ("#18181b", "#27272a", "#fafafa", "#a1a1aa", "#a78bfa", "#3f3f46"),
    ("#0c0a09", "#1c1917", "#fafaf9", "#a8a29e", "#f59e0b", "#292524"),
]
FONTS = [
    "system-ui, -apple-system, BlinkMacSystemFont, sans-serif",
    "Georgia, 'Times New Roman', serif",
    "'Segoe UI', Roboto, Helvetica, Arial, sans-serif",
    "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
]


def _rand_ident(prefix: str) -> str:
    style = random.choice(["hex", "word", "short"])
    if style == "hex":
        return f"{prefix}-{secrets.token_hex(3)}"
    if style == "word":
        return f"{prefix}_{random.choice(['box', 'wrap', 'item', 'main', 'sec', 'hdr'])}_{random.randint(10, 99)}"
    return f"{prefix}{secrets.token_hex(2)}"


def _make_sentence(topics) -> str:
    t1, t2 = random.sample(topics, 2)
    return (
        f"A {random.choice(ADJECTIVES)} workspace that {random.choice(VERBS)} "
        f"{t1} and {t2} for ongoing reference."
    )


def _layout_minimal_blog(name, topics, palette, font) -> str:
    bg, card, fg, muted, accent, border = palette
    width = random.randint(620, 780)
    c_main = _rand_ident("p")
    c_post = _rand_ident("a")
    year = random.randint(2023, 2026)
    posts = "\n".join(
        f'    <article class="{c_post}"><h2>{html.escape(t.title())}</h2>'
        f'<p>{html.escape(_make_sentence(topics))}</p></article>'
        for t in random.sample(topics, k=3)
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(name)}</title>
  <style>
    body {{ margin: 0; background: {bg}; color: {fg}; font-family: {font}; line-height: 1.65; }}
    .{c_main} {{ max-width: {width}px; margin: {random.randint(40, 72)}px auto; padding: 0 20px; }}
    h1 {{ font-size: 1.9rem; margin: 0 0 8px; }}
    .sub {{ color: {muted}; margin: 0 0 36px; }}
    .{c_post} {{ padding: 18px 0; border-top: 1px solid {border}; }}
    .{c_post} h2 {{ font-size: 1.1rem; margin: 0 0 6px; color: {accent}; }}
    .{c_post} p {{ margin: 0; color: {muted}; font-size: 0.96rem; }}
    footer {{ margin-top: 40px; font-size: 0.85rem; color: {muted}; }}
  </style>
</head>
<body>
  <main class="{c_main}">
    <h1>{html.escape(name)}</h1>
    <p class="sub">{html.escape(_make_sentence(topics))}</p>
{posts}
    <footer>&copy; {year} {html.escape(name)}</footer>
  </main>
</body>
</html>
"""


def _layout_two_col_docs(name, topics, palette, font) -> str:
    bg, card, fg, muted, accent, border = palette
    width = random.randint(880, 1080)
    c_grid = _rand_ident("lay")
    c_nav = _rand_ident("nav")
    nav_items = "\n".join(
        f'        <li><a href="#{_rand_ident("s")}">{html.escape(t.title())}</a></li>'
        for t in topics
    )
    blocks = "\n".join(
        f'      <section><h2>{html.escape(t.title())}</h2><p>{html.escape(_make_sentence(topics))}</p></section>'
        for t in random.sample(topics, k=random.randint(2, 4))
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(name)} — Reference</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: {bg}; color: {fg}; font-family: {font}; line-height: 1.6; }}
    .{c_grid} {{ max-width: {width}px; margin: 0 auto; padding: 40px 24px; display: grid; grid-template-columns: 220px 1fr; gap: 32px; }}
    .{c_nav} {{ border-right: 1px solid {border}; padding-right: 16px; }}
    .{c_nav} ul {{ list-style: none; padding: 0; margin: 16px 0 0; }}
    .{c_nav} li {{ margin-bottom: 10px; }}
    .{c_nav} a {{ color: {muted}; text-decoration: none; font-size: 0.92rem; }}
    section {{ background: {card}; border: 1px solid {border}; border-radius: 8px; padding: 20px; margin-bottom: 16px; }}
    h2 {{ margin: 0 0 8px; font-size: 1.05rem; color: {accent}; }}
    p {{ margin: 0; color: {muted}; font-size: 0.94rem; }}
    @media (max-width: 700px) {{ .{c_grid} {{ grid-template-columns: 1fr; }} .{c_nav} {{ border-right: 0; border-bottom: 1px solid {border}; padding-bottom: 16px; }} }}
  </style>
</head>
<body>
  <div class="{c_grid}">
    <aside class="{c_nav}">
      <strong>{html.escape(name)}</strong>
      <ul>
{nav_items}
      </ul>
    </aside>
    <div>
{blocks}
    </div>
  </div>
</body>
</html>
"""


def _layout_centered_notice(name, topics, palette, font) -> str:
    bg, card, fg, muted, accent, border = palette
    c_card = _rand_ident("panel")
    headline = random.choice([
        f"{name} is updating",
        f"{name} — Maintenance",
        f"Welcome to {name}",
        f"{name} Portal",
    ])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(headline)}</title>
  <style>
    body {{ margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: {bg}; color: {fg}; font-family: {font}; padding: 20px; }}
    .{c_card} {{ max-width: 520px; width: 100%; background: {card}; border: 1px solid {border}; border-radius: 12px; padding: 36px; }}
    h1 {{ margin: 0 0 12px; font-size: 1.6rem; }}
    p {{ margin: 0 0 16px; color: {muted}; line-height: 1.6; }}
    .tag {{ display: inline-block; font-size: 0.8rem; padding: 4px 10px; border-radius: 999px; border: 1px solid {border}; color: {accent}; }}
  </style>
</head>
<body>
  <div class="{c_card}">
    <span class="tag">{html.escape(random.choice(topics).title())}</span>
    <h1>{html.escape(headline)}</h1>
    <p>{html.escape(_make_sentence(topics))}</p>
  </div>
</body>
</html>
"""


def _layout_cards_grid(name, topics, palette, font) -> str:
    bg, card, fg, muted, accent, border = palette
    width = random.randint(860, 1080)
    c_wrap = _rand_ident("wrap")
    c_grid = _rand_ident("grid")
    c_box = _rand_ident("tile")
    cards = "\n".join(
        f'      <div class="{c_box}"><h3>{html.escape(t.title())}</h3><p>{html.escape(_make_sentence(topics))}</p></div>'
        for t in random.sample(topics, k=random.randint(3, 4))
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(name)}</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: {bg}; color: {fg}; font-family: {font}; line-height: 1.6; }}
    .{c_wrap} {{ max-width: {width}px; margin: 0 auto; padding: 56px 24px; }}
    header {{ margin-bottom: 36px; }}
    h1 {{ margin: 0 0 10px; font-size: 2rem; }}
    .lead {{ margin: 0; color: {muted}; max-width: 600px; }}
    .{c_grid} {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 18px; }}
    .{c_box} {{ background: {card}; border: 1px solid {border}; border-radius: 10px; padding: 22px; }}
    .{c_box} h3 {{ margin: 0 0 8px; font-size: 1rem; color: {accent}; }}
    .{c_box} p {{ margin: 0; color: {muted}; font-size: 0.93rem; }}
  </style>
</head>
<body>
  <div class="{c_wrap}">
    <header>
      <h1>{html.escape(name)}</h1>
      <p class="lead">{html.escape(_make_sentence(topics))}</p>
    </header>
    <div class="{c_grid}">
{cards}
    </div>
  </div>
</body>
</html>
"""


def generate_html() -> str:
    name = f"{random.choice(FIRST_PARTS)} {random.choice(SECOND_PARTS)}"
    topics = random.choice(DOMAINS_TOPICS)
    palette = random.choice(LIGHT_THEMES + DARK_THEMES)
    font = random.choice(FONTS)
    layout_fn = random.choice([
        _layout_minimal_blog,
        _layout_two_col_docs,
        _layout_centered_notice,
        _layout_cards_grid,
    ])
    return layout_fn(name, topics, palette, font)


def generate_robots_txt() -> str:
    if random.random() < 0.5:
        return "User-agent: *\nDisallow:\n"
    hidden = random.choice(["/admin/", "/private/", "/internal/", "/tmp/"])
    return f"User-agent: *\nDisallow: {hidden}\n"


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "/opt/xray-vps-setup/site"
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(generate_html())
    with open(os.path.join(out_dir, "robots.txt"), "w", encoding="utf-8") as f:
        f.write(generate_robots_txt())


if __name__ == "__main__":
    main()
