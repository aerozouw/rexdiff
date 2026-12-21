"""Command line entry point: ``rexdiff <command> ...``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, analysis, report
from .formats import FormatError, Run, load_run
from .regions import Regions
from .symbols import Namer, Symbols, resolve_run


def _symbols(paths: Optional[List[str]]) -> Optional[Symbols]:
    if not paths:
        return None
    sym = Symbols.load(Path(p) for p in paths)
    if not len(sym):
        print(f"rexdiff: warning: no symbols found in {', '.join(paths)}", file=sys.stderr)
    return sym


def _regions(args) -> Optional[Regions]:
    paths = getattr(args, "regions", None)
    if not paths:
        return None
    reg = Regions.load(Path(p) for p in paths)
    if not len(reg):
        print(f"rexdiff: warning: no regions found in {', '.join(paths)}", file=sys.stderr)
    return reg


def _load(path: str, kind: str, sym: Optional[Symbols]) -> Run:
    run = load_run(path, kind)
    resolve_run(run, sym)
    return run


def _write(text: str, dest: Optional[str]) -> None:
    if dest in (None, "-"):
        sys.stdout.write(text)
    else:
        Path(dest).write_text(text, encoding="utf-8")
        print(f"rexdiff: wrote {dest}", file=sys.stderr)


def cmd_cov(args) -> int:
    sym = _symbols(args.symbols)
    ref = _load(args.reference, args.ref_kind, sym)
    target = _load(args.target, args.target_kind, sym)
    namer = Namer(sym, ref, target, regions=_regions(args))
    rep = analysis.coverage(ref, target, namer, min_calls=args.min_calls)
    if args.json:
        _write(report.dumps(report.coverage_json(rep, namer)), args.json)
    if args.html:
        _write(report.coverage_html(rep, namer, args.top), args.html)
    if not args.quiet:
        sys.stdout.write(report.coverage_text(rep, namer, args.top))
    return 1 if rep.frontier and args.fail_on_frontier else 0


def cmd_seq(args) -> int:
    sym = _symbols(args.symbols)
    ref = _load(args.reference, "auto", sym)
    target = _load(args.target, "auto", sym)
    namer = Namer(sym, ref, target, regions=_regions(args))
    rep = analysis.divergence(
        ref, target, compare_args=args.args, window=args.window, anchor=args.anchor,
        max_divergences=args.max,
    )
    if args.json:
        _write(report.dumps(report.divergence_json(rep, ref, target, namer, args.context)), args.json)
    if args.html:
        _write(report.divergence_html(rep, ref, target, namer, args.context), args.html)
    if not args.quiet:
        sys.stdout.write(report.divergence_text(rep, ref, target, namer, args.context, args.show_equal))
    return 1 if any(td.first for td in rep.threads) and args.fail_on_divergence else 0


def cmd_tail(args) -> int:
    sym = _symbols(args.symbols)
    run = _load(args.run, "auto", sym)
    namer = Namer(sym, run, regions=_regions(args))
    threads = analysis.tail(run, args.count)
    if args.thread is not None:
        threads = [t for t in threads if t.tidx == args.thread]
    sys.stdout.write(report.tail_text(run, threads, namer))
    return 0


def cmd_info(args) -> int:
    sym = _symbols(args.symbols)
    run = _load(args.run, args.kind, sym)
    reg = _regions(args)
    namer = Namer(sym, run, regions=reg) if sym or reg else None
    calls = sum(s.calls for s in run.funcs.values())
    ran = sum(1 for s in run.funcs.values() if s.calls)
    print(f"run        : {run.label}")
    print(f"format     : {run.kind}")
    print(f"functions  : {ran} ran ({len(run.funcs)} recorded)")
    print(f"calls      : {calls}")
    if run.seq_mode:
        print(f"sequence   : {run.seq_mode}, {len(run.threads)} threads, "
              f"{sum(len(t) for t in run.threads.values())} events")
    for k, v in sorted(run.meta.items()):
        print(f"meta.{k:<6}: {v}")
    if run.funcs:
        print("busiest    :")
        for key, s in sorted(run.funcs.items(), key=lambda kv: -kv[1].calls)[: args.top]:
            print(f"  {s.calls:>12}  {namer.key(key) if namer else s.name}")
    return 0


def cmd_symbols(args) -> int:
    sym = Symbols.load(Path(p) for p in args.sources)
    if not len(sym):
        print("rexdiff: no symbols found", file=sys.stderr)
        return 1
    sym.write_tsv(Path(args.output))
    print(f"rexdiff: {len(sym)} symbols -> {args.output}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rexdiff",
        description="Find where a statically recompiled Xbox 360 build stops behaving like its reference.",
    )
    p.add_argument("--version", action="version", version=f"rexdiff {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def regions(sp):
        sp.add_argument("-r", "--regions", action="append", metavar="FILE",
                        help="address ranges to label functions with (CSV start,end,label or "
                             "text 'START-END LABEL'), e.g. a .text map from reverse engineering (repeatable)")

    def common(sp, symbols=True):
        regions(sp)
        if symbols:
            sp.add_argument("-s", "--symbols", action="append", metavar="PATH",
                            help="codegen output dir, <project>_init.cpp, ppc_func_mapping.cpp, symbols.tsv, or a Ghidra .csv/.txt export (repeatable)")
        sp.add_argument("--json", metavar="FILE", help="also write JSON ('-' for stdout)")
        sp.add_argument("--html", metavar="FILE", help="also write a self-contained HTML report")
        sp.add_argument("-q", "--quiet", action="store_true", help="no text report on stdout")

    c = sub.add_parser("cov", help="compare which functions ran and how often (works with Xenia traces)")
    c.add_argument("reference", help="known-good run: rexdiff output dir or Xenia trace (stem, chunk or dir)")
    c.add_argument("target", help="run to check")
    c.add_argument("--ref-kind", choices=("auto", "rexdiff", "xenia"), default="auto")
    c.add_argument("--target-kind", choices=("auto", "rexdiff", "xenia"), default="auto")
    c.add_argument("--top", type=int, default=25, help="rows per section (default 25)")
    c.add_argument("--min-calls", type=int, default=8, help="ignore count shifts below this (default 8)")
    c.add_argument("--fail-on-frontier", action="store_true", help="exit 1 if a frontier function exists")
    common(c)
    c.set_defaults(func=cmd_cov)

    s = sub.add_parser("seq", help="first divergence between two ordered call streams (REXDIFF_SEQ=head)")
    s.add_argument("reference")
    s.add_argument("target")
    s.add_argument("--args", action="store_true", help="also compare r3/r4/r5 (pointers usually differ between runs)")
    s.add_argument("--context", type=int, default=8, help="calls shown around a divergence (default 8)")
    s.add_argument("--window", type=int, default=64, help="resync search window (default 64)")
    s.add_argument("--anchor", type=int, default=4, help="matching calls needed to resync (default 4)")
    s.add_argument("--max", type=int, default=1, help="divergences to report per thread (default 1)")
    s.add_argument("--show-equal", action="store_true", help="list threads that match too")
    s.add_argument("--fail-on-divergence", action="store_true", help="exit 1 if any thread diverges")
    common(s)
    s.set_defaults(func=cmd_seq)

    t = sub.add_parser("tail", help="last calls of every thread (crash triage, REXDIFF_SEQ=tail)")
    t.add_argument("run")
    t.add_argument("-n", "--count", type=int, default=30)
    t.add_argument("-t", "--thread", type=int, help="only this thread index")
    t.add_argument("-s", "--symbols", action="append", metavar="PATH")
    regions(t)
    t.set_defaults(func=cmd_tail)

    i = sub.add_parser("info", help="summary of one run")
    i.add_argument("run")
    i.add_argument("--kind", choices=("auto", "rexdiff", "xenia"), default="auto")
    i.add_argument("--top", type=int, default=10)
    i.add_argument("-s", "--symbols", action="append", metavar="PATH",
                   help="codegen output dir, symbols.tsv or a Ghidra export, for names (repeatable)")
    regions(i)
    i.set_defaults(func=cmd_info)

    y = sub.add_parser("symbols", help="extract an address/name table from recompiler output")
    y.add_argument("sources", nargs="+", help="codegen output dirs or files, Ghidra .csv/.txt exports")
    y.add_argument("-o", "--output", default="symbols.tsv")
    y.set_defaults(func=cmd_symbols)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (FormatError, ValueError, FileNotFoundError) as e:
        print(f"rexdiff: error: {e}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
