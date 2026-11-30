"""Self-contained HTML report. Standard library only; ASCII output.

No external fonts, scripts or images - the file opens offline and prints
cleanly (browser Print to PDF). Colours match the Invoke-WinHealthCheck report
so the two tools look like one toolkit.
"""
from __future__ import annotations

import datetime
import html

from .findings import Finding
from .rank import is_quick_win, priority, rank, summarize

_BAND_COLOR = {"Critical": "crit", "High": "high", "Medium": "med", "Low": "low"}
_MAX_AFFECTED = 40


def _e(s) -> str:
    return html.escape(str(s), quote=True)


def _affected_block(f: Finding) -> str:
    if not f.affected:
        return ""
    shown = f.affected[:_MAX_AFFECTED]
    extra = len(f.affected) - len(shown)
    items = "".join(f"<li>{_e(x)}</li>" for x in shown)
    more = f"<li class='more'>+ {extra} more</li>" if extra > 0 else ""
    return (f"<details class='aff'><summary>{len(f.affected)} affected</summary>"
            f"<ul>{items}{more}</ul></details>")


def _chips(f: Finding) -> str:
    c = "".join(f"<span class='ctrl'>{_e(x)}</span>" for x in f.controls)
    return f"<div class='ctrls'>{c}</div>" if c else ""


def _card(n: int, f: Finding) -> str:
    qw = " qw" if is_quick_win(f) else ""
    return f"""<article class="card {_BAND_COLOR[f.band]}{qw}" id="{_e(f.id)}">
 <div class="chead">
  <span class="rk">#{n}</span>
  <h3>{_e(f.title)}</h3>
  <span class="band {_BAND_COLOR[f.band]}">{f.band}</span>
 </div>
 <div class="tags">
  <span>Impact {f.impact}</span><span>Effort {_e(f.effort)}</span>
  <span>Priority {priority(f):g}</span><span class="tech">{_e(f.technique)}</span>
  {"<span class='qwt'>Quick win</span>" if is_quick_win(f) else ""}
 </div>
 <p class="sum">{_e(f.summary)}</p>
 <p><b>Attack&nbsp;path.</b> {_e(f.attack)}</p>
 <p class="fix"><b>Fix.</b> {_e(f.fix)}</p>
 {_chips(f)}
 {_affected_block(f)}
</article>"""


def _spray_panel(budget: dict | None) -> str:
    if budget is None:
        return ""
    if budget.get("unlimited"):
        w = budget.get("window_min")
        body = ("Lockout threshold is <b>0</b> - no account lockout. Password spraying is "
                "effectively unlimited" + (f"; observation window {w} min." if w else "."))
    else:
        w = budget.get("window_min")
        body = (f"Lockout threshold is <b>{budget['threshold']}</b>. Safe budget: "
                f"<b>{budget['attempts_per_window']}</b> attempt(s) per account per "
                f"{('%d-minute' % w) if w else 'observation'} window "
                f"(threshold minus a margin of 2).")
    return (f"<section class='spray'><h2>Password-spray safety</h2><p>{body}</p>"
            f"<p class='muted'>Operational guide only. Confirm the live policy before spraying "
            f"and watch for fine-grained password policies on privileged accounts.</p></section>")


def render(findings: list[Finding], *, engagement: str, budget: dict | None,
           sources: list, generated: str | None = None) -> str:
    ordered = rank(findings)
    s = summarize(ordered)
    quick = [f for f in ordered if is_quick_win(f)]
    gen = generated or datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    src = "".join(f"<li>{_e(x.tool)}: {_e(x.path)} <span class='muted'>{_e(x.note)}</span></li>"
                  for x in sources)

    tiles = "".join(
        f"<div class='tile {cls}'><b>{s['bands'][band]}</b><span>{band}</span></div>"
        for band, cls in _BAND_COLOR.items())

    quick_rows = "".join(
        f"<li><a href='#{_e(f.id)}'><span class='qn'>{i+1}</span>"
        f"<span class='qt'>{_e(f.title)}</span>"
        f"<span class='qb {_BAND_COLOR[f.band]}'>{f.band}</span></a></li>"
        for i, f in enumerate(quick)) or "<li class='muted'>No quick wins - review the full list.</li>"

    cards = "\n".join(_card(i + 1, f) for i, f in enumerate(ordered)) \
        or "<p class='muted'>No findings were derived from the supplied inputs.</p>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vantage Triage</title>
<style>
:root{{--bg:#fff;--ink:#13262e;--soft:#51666c;--line:#dde6e8;--tint:#f1f6f7;--petrol:#0b5563;
--crit:#c8322f;--high:#e2711d;--med:#e39a0b;--low:#1e8a3c;}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,Arial,sans-serif}}
h1,h2,h3{{font-family:"Bahnschrift","Segoe UI Semibold","Arial Narrow",sans-serif;line-height:1.1}}
.wrap{{max-width:1080px;margin:0 auto;padding:0 20px}}
header{{background:var(--petrol);color:#fff;padding:26px 0}}
header h1{{margin:0 0 4px;font-size:34px}}
header .meta{{color:#d6ecef;font-size:14px}}
header details{{margin-top:10px;color:#eaf5f6;font-size:14px}}
header summary{{cursor:pointer}}
header ul{{margin:6px 0 0;padding-left:18px}}
.tiles{{display:flex;flex-wrap:wrap;gap:10px;margin:20px 0}}
.tile{{flex:1 1 110px;border:1px solid var(--line);border-radius:8px;padding:12px 14px;border-top:4px solid var(--soft)}}
.tile b{{display:block;font-size:30px;font-family:"Bahnschrift",sans-serif}}
.tile span{{font-size:13px;color:var(--soft)}}
.tile.crit{{border-top-color:var(--crit)}}.tile.high{{border-top-color:var(--high)}}
.tile.med{{border-top-color:var(--med)}}.tile.low{{border-top-color:var(--low)}}
.total{{border-top-color:var(--petrol)}}
.spray{{background:var(--tint);border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:16px 0}}
.spray h2{{margin:0 0 6px;font-size:19px}}
.board{{border:1px solid var(--line);border-radius:8px;padding:6px 0;margin:16px 0}}
.board h2{{margin:8px 16px;font-size:19px}}
.board ul{{list-style:none;margin:0;padding:0}}
.board a{{display:flex;align-items:center;gap:12px;padding:9px 16px;border-top:1px solid var(--line);color:var(--ink);text-decoration:none}}
.board a:hover{{background:var(--tint)}}
.qn{{font-family:"Bahnschrift",sans-serif;font-weight:700;color:var(--petrol);min-width:20px}}
.qt{{flex:1}}
.qb{{font-size:12px;padding:2px 8px;border-radius:10px;color:#fff}}
.card{{border:1px solid var(--line);border-left:5px solid var(--soft);border-radius:8px;padding:14px 16px;margin:12px 0}}
.card.crit{{border-left-color:var(--crit)}}.card.high{{border-left-color:var(--high)}}
.card.med{{border-left-color:var(--med)}}.card.low{{border-left-color:var(--low)}}
.card.qw{{background:linear-gradient(90deg,var(--tint),#fff 60%)}}
.chead{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
.chead h3{{margin:0;font-size:20px;flex:1}}
.rk{{font-family:"Bahnschrift",sans-serif;font-weight:700;color:var(--soft)}}
.band{{font-size:12px;padding:2px 9px;border-radius:10px;color:#fff}}
.band.crit,.qb.crit{{background:var(--crit)}}.band.high,.qb.high{{background:var(--high)}}
.band.med,.qb.med{{background:var(--med)}}.band.low,.qb.low{{background:var(--low)}}
.tags{{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}}
.tags span{{font-size:12px;background:var(--tint);border:1px solid var(--line);border-radius:4px;padding:2px 8px;color:var(--soft)}}
.tags .tech{{color:var(--ink)}}
.tags .qwt{{background:var(--low);color:#fff;border-color:var(--low)}}
.card p{{margin:7px 0}}.sum{{font-weight:600}}
.fix{{background:var(--tint);border-radius:6px;padding:8px 10px}}
.ctrls{{display:flex;flex-wrap:wrap;gap:5px;margin-top:8px}}
.ctrl{{font-size:12px;border:1px solid var(--petrol);color:var(--petrol);border-radius:10px;padding:1px 8px}}
.aff{{margin-top:8px;font-size:14px}}.aff summary{{cursor:pointer;color:var(--petrol)}}
.aff ul{{columns:2;margin:8px 0 0;font-family:"Consolas",monospace;font-size:13px}}
.aff .more{{color:var(--soft);list-style:none}}
.muted{{color:var(--soft);font-size:13px}}
footer{{color:var(--soft);font-size:13px;padding:24px 0;border-top:1px solid var(--line);margin-top:24px}}
@media(max-width:640px){{.aff ul{{columns:1}}}}
@media print{{header{{background:#fff;color:#000;border-bottom:2px solid #000}}header .meta,header details{{color:#333}}.board a:hover,.card.qw{{background:none}}.card{{break-inside:avoid}}}}
</style></head><body>
<header><div class="wrap">
 <h1>Vantage &mdash; internal triage</h1>
 <div class="meta">{_e(engagement)} &nbsp;&middot;&nbsp; generated {_e(gen)} &nbsp;&middot;&nbsp;
   {s['total']} findings, {s['quick_wins']} quick wins</div>
 <details><summary>Sources</summary><ul>{src}</ul>
   <p class="muted">Read-only analysis of collected output. No live action was taken.</p></details>
</div></header>
<main class="wrap">
 <div class="tiles">
  <div class="tile total"><b>{s['total']}</b><span>Findings</span></div>
  {tiles}
  <div class="tile"><b>{s['quick_wins']}</b><span>Quick wins</span></div>
 </div>
 {_spray_panel(budget)}
 <div class="board"><h2>Quick wins &mdash; start here</h2><ul>{quick_rows}</ul></div>
 <h2 style="margin:22px 0 4px">All findings, by priority</h2>
 {cards}
</main>
<footer><div class="wrap">Vantage. Findings are derived only from the supplied tool output and
 are a starting point, not a substitute for manual validation. Control references map to the UAE
 compliance crosswalk (UAE IA, CBUAE, DFSA).</div></footer>
</body></html>"""
