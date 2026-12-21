"""Text, JSON and self-contained HTML renderings of analysis results."""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Optional

from .analysis import CoverageReport, DivergenceReport, TailThread, ThreadDiff, stream_window
from .formats import Key, Run, ThreadStream
from .regions import tally
from .symbols import Namer


def _hex(v: int) -> str:
    return f"{v:X}"


def _key_json(key: Key) -> Any:
    return f"{key:08X}" if isinstance(key, int) else key


# --------------------------------------------------------------------------- coverage


def _region_rows(rep: CoverageReport, namer: Namer) -> List[Dict[str, Any]]:
    """Frontier / missing / extra counts per region label, busiest first."""
    if namer.regions is None:
        return []
    groups = {
        "frontier": [m.key for m in rep.frontier],
        "missing": [m.key for m in rep.missing if not m.frontier],
        "extra": [m.key for m in rep.extra],
    }
    rows: Dict[str, Dict[str, Any]] = {}
    for what, keys in groups.items():
        for label, n in tally(namer.regions, keys):
            row = rows.setdefault(label, {"region": label, "frontier": 0, "missing": 0, "extra": 0})
            row[what] = n
    return sorted(rows.values(), key=lambda r: (-r["frontier"], -(r["missing"] + r["extra"]), r["region"]))


def _callers(m, namer: Namer, n: int = 3) -> str:
    if not m.callers:
        return "?"
    text = ", ".join(namer.key(c) for c in m.callers[:n])
    if len(m.callers) > n:
        text += f" +{len(m.callers) - n}"
    return text + (" [static]" if m.caller_source == "static" else "")


def coverage_text(rep: CoverageReport, namer: Namer, top: int) -> str:
    out: List[str] = []
    w = out.append
    w(f"reference : {rep.ref_label}  ({rep.ref_total} functions ran)")
    w(f"target    : {rep.target_label}  ({rep.target_total} functions ran)")
    w(f"common    : {rep.common}")
    if rep.unresolved_ref or rep.unresolved_target:
        w(
            f"note      : {rep.unresolved_ref + rep.unresolved_target} named functions have no "
            "address; pass --symbols <codegen output dir> to match them"
        )
    for label, crashed in (("target", rep.target_crashed), ("reference", rep.ref_crashed)):
        if crashed:
            w(f"note      : the {label} run crashed, so everything after the crash is missing too. "
              f"`rexdiff tail` on it shows where it stopped")
    if rep.ignored_callers:
        w(f"note      : {rep.ignored_callers} recorded caller values were outside guest code and were "
          "ignored (Xenia's caller history is not guest addresses); callers come from the codegen "
          "call graph instead, marked [static]")
    w("")
    region_rows = _region_rows(rep, namer)
    if region_rows:
        w("BY REGION - where the differences sit (frontier / missing / extra)")
        for r in region_rows[:top]:
            w(f"  {r['region']:<40} {r['frontier']:>6} {r['missing']:>8} {r['extra']:>8}")
        w("")
    frontier = rep.frontier
    w(f"FRONTIER - ran in reference, never in target, but a caller did run in target ({len(frontier)})")
    w("  This is where control flow split. Start here.")
    if not frontier:
        w("  (none)" + ("" if namer.symbols else "  - pass --symbols <codegen output dir> for static callers"))
    for m in frontier[:top]:
        w(f"  {namer.key(m.key):<40} ref calls {m.ref_calls:>8}   called from {_callers(m, namer)}")
    rest = [m for m in rep.missing if not m.frontier]
    w("")
    w(f"MISSING - ran in reference only, downstream of the frontier ({len(rest)})")
    for m in rest[:top]:
        w(f"  {namer.key(m.key):<40} ref calls {m.ref_calls:>8}")
    if len(rest) > top:
        w(f"  ... {len(rest) - top} more")
    w("")
    w(f"EXTRA - ran in target only ({len(rep.extra)})")
    for m in rep.extra[:top]:
        w(f"  {namer.key(m.key):<40} target calls {m.ref_calls:>6}   called from {_callers(m, namer)}")
    if len(rep.extra) > top:
        w(f"  ... {len(rep.extra) - top} more")
    w("")
    if rep.boundaries:
        w(f"BOUNDARY DIFFERENCES - same code, different function start ({len(rep.boundaries)})")
        w("  Not counted as missing. Reference start -> target start.")
        for b in rep.boundaries[:top]:
            w(f"  {namer.key(b.ref_key):<40} -> {namer.key(b.target_key):<28} calls {b.ref_calls} / {b.target_calls}")
        if len(rep.boundaries) > top:
            w(f"  ... {len(rep.boundaries) - top} more")
        w("")
    if rep.imports:
        w(f"IMPORT THUNKS - seen on one side only ({len(rep.imports)})")
        w("  Kernel/XAM thunks are SDK code in a ReXGlue port and are not instrumented.")
        for m in rep.imports[:min(top, 8)]:
            w(f"  {namer.key(m.key):<40} calls {m.ref_calls:>8}")
        if len(rep.imports) > min(top, 8):
            w(f"  ... {len(rep.imports) - min(top, 8)} more")
        w("")
    w(f"CALL COUNT SHIFTS - largest ratio first ({len(rep.shifts)})")
    for s in rep.shifts[:top]:
        w(f"  {namer.key(s.key):<40} {s.ref_calls:>10} -> {s.target_calls:<10} (x{2 ** s.log2_ratio:.2f})")
    return "\n".join(out) + "\n"


def coverage_json(rep: CoverageReport, namer: Namer) -> Dict[str, Any]:
    def miss(m):
        return {
            "function": _key_json(m.key),
            "name": namer.key(m.key),
            "calls": m.ref_calls,
            "callers": [_key_json(c) for c in m.callers],
            "caller_source": m.caller_source,
            "frontier": m.frontier,
            "region": namer.region(m.key),
        }

    return {
        "reference": rep.ref_label,
        "target": rep.target_label,
        "reference_functions": rep.ref_total,
        "target_functions": rep.target_total,
        "common": rep.common,
        "regions": _region_rows(rep, namer),
        "missing": [miss(m) for m in rep.missing],
        "imports": [miss(m) for m in rep.imports],
        "boundaries": [
            {"reference": _key_json(b.ref_key), "target": _key_json(b.target_key),
             "reference_calls": b.ref_calls, "target_calls": b.target_calls}
            for b in rep.boundaries
        ],
        "ignored_callers": rep.ignored_callers,
        "extra": [miss(m) for m in rep.extra],
        "shifts": [
            {
                "function": _key_json(s.key),
                "name": namer.key(s.key),
                "reference_calls": s.ref_calls,
                "target_calls": s.target_calls,
            }
            for s in rep.shifts
        ],
    }


# --------------------------------------------------------------------------- divergence


def _event_line(namer: Namer, s: ThreadStream, k: int, mark: str = " ") -> str:
    return (
        f" {mark} #{k:<7} {namer.key(s.keys[k]):<40} from {namer.site(s.lr[k]):<34}"
        f" r3={_hex(s.r3[k])} r4={_hex(s.r4[k])} r5={_hex(s.r5[k])}"
    )


def _thread_title(td: ThreadDiff) -> str:
    r = f"T{td.ref_tidx}" if td.ref_tidx is not None else "-"
    t = f"T{td.target_tidx}" if td.target_tidx is not None else "-"
    return f"thread ref {r} / target {t}  ({td.ref_len} vs {td.target_len} calls)"


def divergence_text(
    rep: DivergenceReport, ref: Run, target: Run, namer: Namer, context: int, show_equal: bool
) -> str:
    out: List[str] = []
    w = out.append
    w(f"reference : {rep.ref_label}")
    w(f"target    : {rep.target_label}")
    w(f"compare   : function sequence{' + r3/r4/r5' if rep.compare_args else ''}")
    diverging = [td for td in rep.threads if td.first]
    w(f"threads   : {len(rep.threads)} paired, {len(diverging)} diverge")
    w("")
    for td in rep.threads:
        if not td.first:
            if show_equal:
                w(f"== {_thread_title(td)}: identical")
            continue
        w(f"== {_thread_title(td)}")
        a = ref.threads.get(td.ref_tidx) if td.ref_tidx is not None else None
        b = target.threads.get(td.target_tidx) if td.target_tidx is not None else None
        for n, d in enumerate(td.divergences):
            label = "FIRST DIVERGENCE" if n == 0 else f"divergence {n + 1}"
            if d.kind == "target-ended":
                w(f"  {label}: target stops after {d.target_index} calls; reference continues")
            elif d.kind == "ref-ended":
                w(f"  {label}: reference stops after {d.ref_index} calls; target continues")
            elif d.kind == "args":
                w(f"  {label} at call #{d.ref_index}/#{d.target_index}: same function, different arguments")
            else:
                w(f"  {label} at call #{d.ref_index} (ref) / #{d.target_index} (target)")
            if a is not None and b is not None and n == 0:
                common_from = max(0, d.ref_index - context)
                if d.ref_index:
                    w("  last common calls:")
                    for k in range(common_from, d.ref_index):
                        w(_event_line(namer, a, k))
            if a is not None and d.ref_index < len(a):
                w("  reference continues:")
                for k in stream_window(a, d.ref_index, 0, context):
                    w(_event_line(namer, a, k, ">" if k == d.ref_index else " "))
            if b is not None and d.target_index < len(b):
                w("  target continues:")
                for k in stream_window(b, d.target_index, 0, context):
                    w(_event_line(namer, b, k, ">" if k == d.target_index else " "))
            if d.resync:
                skipped_a = d.resync[0] - d.ref_index
                skipped_b = d.resync[1] - d.target_index
                w(f"  streams match again at #{d.resync[0]}/#{d.resync[1]} "
                  f"(reference skipped {skipped_a}, target skipped {skipped_b})")
            elif d.kind in ("call", "args"):
                w("  no resync inside the window: the threads went separate ways")
            w("")
    if not diverging:
        w("No divergence: every paired thread made the same calls.")
    return "\n".join(out) + "\n"


def divergence_json(rep: DivergenceReport, ref: Run, target: Run, namer: Namer, context: int) -> Dict[str, Any]:
    def events(s: Optional[ThreadStream], center: int, before: int, after: int):
        if s is None:
            return []
        return [
            {
                "index": k,
                "function": _key_json(s.keys[k]),
                "name": namer.key(s.keys[k]),
                "lr": f"{s.lr[k]:08X}",
                "site": namer.site(s.lr[k]),
                "r3": _hex(s.r3[k]),
                "r4": _hex(s.r4[k]),
                "r5": _hex(s.r5[k]),
            }
            for k in stream_window(s, center, before, after)
        ]

    threads = []
    for td in rep.threads:
        a = ref.threads.get(td.ref_tidx) if td.ref_tidx is not None else None
        b = target.threads.get(td.target_tidx) if td.target_tidx is not None else None
        threads.append(
            {
                "reference_thread": td.ref_tidx,
                "target_thread": td.target_tidx,
                "reference_calls": td.ref_len,
                "target_calls": td.target_len,
                "matched_prefix": td.matched_prefix,
                "divergences": [
                    {
                        "kind": d.kind,
                        "reference_index": d.ref_index,
                        "target_index": d.target_index,
                        "resync": list(d.resync) if d.resync else None,
                        "reference_events": events(a, d.ref_index, context, context),
                        "target_events": events(b, d.target_index, context, context),
                    }
                    for d in td.divergences
                ],
            }
        )
    return {
        "reference": rep.ref_label,
        "target": rep.target_label,
        "compare_args": rep.compare_args,
        "threads": threads,
    }


# --------------------------------------------------------------------------- tail


def tail_text(run: Run, threads: List[TailThread], namer: Namer) -> str:
    out: List[str] = []
    w = out.append
    w(f"run   : {run.label}")
    if run.crashed:
        w(f"crash : signal {run.meta['crash_signal']} (dumped by REXDIFF_FAULT_HANDLER)")
    w(f"mode  : {run.seq_mode} capture")
    w("")
    for t in threads:
        w(f"== thread T{t.tidx}: last {len(t.events)} of {t.total} recorded calls (newest last)")
        for key, lr, r3, r4, r5 in t.events:
            w(f"    {namer.key(key):<40} from {namer.site(lr):<34} r3={_hex(r3)} r4={_hex(r4)} r5={_hex(r5)}")
        w("")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- html

_CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:24px auto;max-width:1200px;
 padding:0 16px;color:#1d1d1f;background:#fafafa}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}
.meta{color:#666;margin-bottom:16px}.meta code{background:#eee;padding:1px 4px;border-radius:3px}
table{border-collapse:collapse;width:100%;background:#fff;margin:6px 0 12px;font-size:13px}
th,td{border-bottom:1px solid #e5e5e5;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#f0f0f2;font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.tag{display:inline-block;padding:1px 7px;border-radius:9px;font-size:12px;font-weight:600}
.bad{background:#fde2e1;color:#a1150c}.ok{background:#dff3e4;color:#16632f}.warn{background:#fff1d6;color:#8a5a00}
tr.hit td{background:#fff4e5}.cols{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.card{background:#fff;border:1px solid #e5e5e5;border-radius:8px;padding:12px 14px;margin:10px 0}
.hint{color:#555;font-size:13px}
@media (prefers-color-scheme:dark){body{background:#151517;color:#e8e8ea}table,.card{background:#1e1e21}
th{background:#26262a}th,td{border-color:#333}.meta code{background:#2a2a2e}tr.hit td{background:#3a2c12}
.hint,.meta{color:#aaa}}
"""


def _page(title: str, body: str) -> str:
    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{html.escape(title)}</title>"
        f"<style>{_CSS}</style></head><body>{body}"
        "<p class=\"hint\">Generated by rexdiff.</p></body></html>"
    )


def _e(s: Any) -> str:
    return html.escape(str(s))


def coverage_html(rep: CoverageReport, namer: Namer, top: int) -> str:
    b: List[str] = []
    b.append("<h1>rexdiff &middot; coverage</h1>")
    b.append(
        f"<div class=meta>reference <code>{_e(rep.ref_label)}</code> ({rep.ref_total} functions) &nbsp;vs&nbsp; "
        f"target <code>{_e(rep.target_label)}</code> ({rep.target_total} functions) &middot; {rep.common} in common</div>"
    )

    def table(rows, cols):
        h = "".join(f"<th>{c}</th>" for c in cols)
        return f"<table><tr>{h}</tr>{''.join(rows)}</table>"

    region_rows = _region_rows(rep, namer)
    if region_rows:
        b.append("<h2>By region</h2>")
        b.append(table(
            [f"<tr><td>{_e(r['region'])}</td><td class=n>{r['frontier']}</td><td class=n>{r['missing']}</td>"
             f"<td class=n>{r['extra']}</td></tr>" for r in region_rows[:top]],
            ["region", "frontier", "missing", "extra"],
        ))
    fr = rep.frontier
    b.append(f"<h2>Frontier <span class='tag bad'>{len(fr)}</span></h2>")
    b.append("<p class=hint>Ran in the reference, never in the target, although a caller did run in the target. "
             "Control flow split at these call sites.</p>")
    b.append(table(
        [f"<tr><td class=mono>{_e(namer.key(m.key))}</td><td class=n>{m.ref_calls}</td>"
         f"<td class=mono>{_e(_callers(m, namer, 4))}</td></tr>" for m in fr[:top]]
        or ["<tr><td colspan=3>none</td></tr>"],
        ["function", "reference calls", "called from (reference)"],
    ))
    rest = [m for m in rep.missing if not m.frontier]
    b.append(f"<h2>Missing downstream <span class='tag warn'>{len(rest)}</span></h2>")
    b.append(table(
        [f"<tr><td class=mono>{_e(namer.key(m.key))}</td><td class=n>{m.ref_calls}</td></tr>" for m in rest[:top]]
        or ["<tr><td colspan=2>none</td></tr>"],
        ["function", "reference calls"],
    ))
    b.append(f"<h2>Target only <span class='tag warn'>{len(rep.extra)}</span></h2>")
    b.append(table(
        [f"<tr><td class=mono>{_e(namer.key(m.key))}</td><td class=n>{m.ref_calls}</td>"
         f"<td class=mono>{_e(', '.join(namer.key(c) for c in m.callers[:4]))}</td></tr>" for m in rep.extra[:top]]
        or ["<tr><td colspan=3>none</td></tr>"],
        ["function", "target calls", "called from (target)"],
    ))
    if rep.boundaries:
        b.append(f"<h2>Boundary differences <span class='tag'>{len(rep.boundaries)}</span></h2>")
        b.append("<p class=hint>Same code under a different function start; not counted as missing.</p>")
        b.append(table(
            [f"<tr><td class=mono>{_e(namer.key(x.ref_key))}</td><td class=mono>{_e(namer.key(x.target_key))}</td>"
             f"<td class=n>{x.ref_calls}</td><td class=n>{x.target_calls}</td></tr>" for x in rep.boundaries[:top]],
            ["reference start", "target start", "reference calls", "target calls"],
        ))
    if rep.imports:
        b.append(f"<h2>Import thunks, one side only <span class='tag'>{len(rep.imports)}</span></h2>")
        b.append("<p class=hint>Kernel/XAM thunks are SDK code in a ReXGlue port and are not instrumented.</p>")
    b.append(f"<h2>Call count shifts <span class='tag'>{len(rep.shifts)}</span></h2>")
    b.append(table(
        [f"<tr><td class=mono>{_e(namer.key(s.key))}</td><td class=n>{s.ref_calls}</td><td class=n>{s.target_calls}</td>"
         f"<td class=n>&times;{2 ** s.log2_ratio:.2f}</td></tr>" for s in rep.shifts[:top]]
        or ["<tr><td colspan=4>none</td></tr>"],
        ["function", "reference", "target", "ratio"],
    ))
    return _page("rexdiff coverage", "".join(b))


def _events_table(namer: Namer, s: Optional[ThreadStream], idx: range, hit: int) -> str:
    if s is None:
        return "<p class=hint>no stream</p>"
    rows = []
    for k in idx:
        cls = " class=hit" if k == hit else ""
        rows.append(
            f"<tr{cls}><td class=n>{k}</td><td class=mono>{_e(namer.key(s.keys[k]))}</td>"
            f"<td class=mono>{_e(namer.site(s.lr[k]))}</td><td class=mono>{_hex(s.r3[k])}</td></tr>"
        )
    return ("<table><tr><th>#</th><th>function</th><th>called from</th><th>r3</th></tr>"
            + "".join(rows) + "</table>") if rows else "<p class=hint>stream ended</p>"


def divergence_html(rep: DivergenceReport, ref: Run, target: Run, namer: Namer, context: int) -> str:
    b: List[str] = ["<h1>rexdiff &middot; first divergence</h1>"]
    diverging = [td for td in rep.threads if td.first]
    b.append(
        f"<div class=meta>reference <code>{_e(rep.ref_label)}</code> vs target <code>{_e(rep.target_label)}</code>"
        f" &middot; {len(rep.threads)} threads paired &middot; "
        + (f"<span class='tag bad'>{len(diverging)} diverge</span>" if diverging else "<span class='tag ok'>identical</span>")
        + "</div>"
    )
    for td in rep.threads:
        if not td.first:
            continue
        a = ref.threads.get(td.ref_tidx) if td.ref_tidx is not None else None
        bb = target.threads.get(td.target_tidx) if td.target_tidx is not None else None
        b.append(f"<div class=card><h2>{_e(_thread_title(td))}</h2>")
        for n, d in enumerate(td.divergences):
            what = {"call": "different call", "args": "same call, different arguments",
                    "target-ended": "target stream ends", "ref-ended": "reference stream ends"}[d.kind]
            b.append(f"<p><b>{'First divergence' if n == 0 else f'Divergence {n + 1}'}</b>: {what} at "
                     f"#{d.ref_index} / #{d.target_index}"
                     + (f"; streams match again at #{d.resync[0]} / #{d.resync[1]}" if d.resync else "")
                     + "</p>")
            ra = range(max(0, d.ref_index - context), min(td.ref_len, d.ref_index + context))
            rb = range(max(0, d.target_index - context), min(td.target_len, d.target_index + context))
            b.append("<div class=cols><div><b>reference</b>" + _events_table(namer, a, ra, d.ref_index)
                     + "</div><div><b>target</b>" + _events_table(namer, bb, rb, d.target_index) + "</div></div>")
        b.append("</div>")
    if not diverging:
        b.append("<p>No divergence: every paired thread made the same calls.</p>")
    return _page("rexdiff divergence", "".join(b))


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2) + "\n"
