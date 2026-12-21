import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from helpers import write_rexdiff_run, write_xenia_trace, xenia_record  # noqa: E402
from rexdiff import analysis  # noqa: E402
from rexdiff.cli import main  # noqa: E402
from rexdiff.formats import FormatError, load_run, parse_xenia_chunk, xenia_chunks  # noqa: E402
from rexdiff.regions import Regions  # noqa: E402
from rexdiff.symbols import Namer, Symbols, resolve_run  # noqa: E402

SLOTS = [(0x82000100, "sub_82000100"), (0x82000200, "sub_82000200"),
         (0x82000300, "sub_82000300"), (0x82000400, "sub_82000400"), (0, "GameMain")]


def ev(slot, r3=0, lr=0):
    return (slot, lr, r3, 0, 0)


def run_cli(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(list(argv))
    return rc, buf.getvalue()


class Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()


class FormatTests(Tmp):
    def test_counts_and_sequence_roundtrip(self):
        threads = {0: [ev(0, 1), ev(1, 2, 0x82000110), ev(2, 0xFFFFFFFF12345678)], 3: [ev(3), ev(3)]}
        write_rexdiff_run(self.tmp / "r", SLOTS, threads=threads, callers={1: [0x82000110]})
        run = load_run(self.tmp / "r")
        self.assertEqual(run.kind, "rexdiff")
        self.assertEqual(run.seq_mode, "head")
        self.assertEqual(run.funcs[0x82000200].calls, 1)
        self.assertEqual(run.funcs[0x82000200].callers, [0x82000110])
        self.assertIn("name:GameMain", run.funcs)
        t0 = run.threads[0]
        self.assertEqual(t0.keys, [0x82000100, 0x82000200, 0x82000300])
        self.assertEqual(t0.r3[2], 0xFFFFFFFF12345678)
        self.assertEqual(t0.lr[1], 0x82000110)
        self.assertEqual(len(run.threads[3]), 2)

    def test_counts_file_path_and_truncated_sequence(self):
        d = write_rexdiff_run(self.tmp / "r", SLOTS, threads={0: [ev(0)] * 5}, block=5)
        seq = d / "seq.rxs"
        seq.write_bytes(seq.read_bytes()[:-10])  # killed mid-write
        run = load_run(d / "counts.tsv")
        self.assertEqual(len(run.threads[0]), 4)

    def test_tail_mode_and_meta(self):
        write_rexdiff_run(self.tmp / "r", SLOTS, threads={0: [ev(1)]}, mode="tail",
                          meta={"crash_signal": "11"})
        run = load_run(self.tmp / "r")
        self.assertEqual(run.seq_mode, "tail")
        self.assertTrue(run.crashed)

    def test_crashed_run_without_counts(self):
        # The runtime died before its first dump: names come from the v2 sequence file.
        threads = {0: [ev(0, lr=0x82000010), ev(1, lr=0x82000110), ev(1, lr=0x82000114)]}
        write_rexdiff_run(self.tmp / "r", SLOTS, threads=threads, counts_file=False)
        run = load_run(self.tmp / "r")
        self.assertEqual(run.funcs[0x82000200].calls, 2)
        self.assertEqual(run.funcs[0x82000200].callers, [0x82000110, 0x82000114])
        self.assertEqual(run.threads[0].keys, [0x82000100, 0x82000200, 0x82000200])
        self.assertIn("note", run.meta)

    def test_v1_sequence_without_counts_is_an_error(self):
        write_rexdiff_run(self.tmp / "r", SLOTS, threads={0: [ev(0)]}, counts_file=False, version=1)
        with self.assertRaises(FormatError):
            load_run(self.tmp / "r")

    def test_bad_sequence_magic(self):
        d = write_rexdiff_run(self.tmp / "r", SLOTS, threads={0: [ev(0)]})
        (d / "seq.rxs").write_bytes(b"NOPE" + b"\0" * 20)
        with self.assertRaises(FormatError):
            load_run(d)

    def test_xenia_chunks_zero_tail_and_merge(self):
        stem = self.tmp / "x" / "trace"
        write_xenia_trace(stem, [
            [xenia_record(0x82000100, 3, [0x82000010]), xenia_record(0x82000200, 0),
             xenia_record(0x82000300, 9, coverage_insns=5)],
            [xenia_record(0x82000100, 2)],  # retranslated in a later chunk
        ])
        self.assertEqual([p.name for p in xenia_chunks(stem)], ["trace.0", "trace.1"])
        self.assertEqual(len(xenia_chunks(self.tmp / "x" / "trace.1")), 2)
        self.assertEqual(len(xenia_chunks(self.tmp / "x")), 2)
        run = load_run(stem.parent / "trace.0")
        self.assertEqual(run.kind, "xenia")
        self.assertEqual(run.funcs[0x82000100].calls, 5)
        self.assertNotIn(0x82000200, run.funcs)  # never called
        self.assertEqual(run.funcs[0x82000300].calls, 9)

    def test_xenia_corrupt_record(self):
        data = xenia_record(0x82000100, 1)
        bad = b"\x08\x00\x00\x00" + data[4:]  # size smaller than the header
        with self.assertRaises(FormatError):
            parse_xenia_chunk(bad)


class SymbolTests(Tmp):
    def test_sources(self):
        out = self.tmp / "out"
        out.mkdir()
        (out / "game_init.cpp").write_text(
            "const PPCFuncMapping m[] = {\n\t{ 0x82000100, sub_82000100 },\n\t{ 0x82000500, GameMain },\n\t{ 0, nullptr }\n};")
        (out / "game_register.cpp").write_text("  registrar->SetFunction(0x82000600, XamLoaderStuff);\n")
        sym = Symbols.load([out])
        self.assertEqual(sym.name_to_addr["GameMain"], 0x82000500)
        self.assertEqual(sym.name(0x82000600), "XamLoaderStuff")
        self.assertEqual(sym.containing(0x82000530), 0x82000500)
        self.assertIsNone(sym.containing(0x80000000))
        tsv = self.tmp / "s.tsv"
        sym.write_tsv(tsv)
        self.assertEqual(len(Symbols.load([tsv])), 3)

    def test_resolve_named_function(self):
        write_rexdiff_run(self.tmp / "r", SLOTS, threads={0: [ev(4), ev(0)]})
        run = load_run(self.tmp / "r")
        sym = Symbols()
        sym.add(0x82000900, "GameMain")
        resolve_run(run, sym)
        self.assertIn(0x82000900, run.funcs)
        self.assertEqual(run.threads[0].keys[0], 0x82000900)
        self.assertEqual(Namer(sym, run).key(0x82000900), "GameMain (82000900)")


class GhidraSymbolTests(Tmp):
    def test_symbol_table_csv(self):
        # Symbol Table window, File > Export > CSV (default columns).
        csv_text = (
            '\ufeff"Name","Location","Type","Namespace","Source","Reference Count","Offcut Ref Count"\n'
            '"init","82a75558","Function","FMOD::System","USER_DEFINED","3","0"\n'
            '"FUN_82000100","82000100","Function","Global","DEFAULT","1","0"\n'
            '"thunk_FUN_82000200","ram:82000200","Function","Global","DEFAULT","1","0"\n'
            '"GameMain","82000500","Function","Global","USER_DEFINED","1","0"\n'
            '"LAB_82000510","82000510","Label","Global","DEFAULT","1","0"\n'
            '"s_hello","82100000","Data Label","Global","DEFAULT","1","0"\n'
        )
        path = self.tmp / "ghidra_symbols.csv"
        path.write_text(csv_text, encoding="utf-8")
        sym = Symbols.load([path])
        self.assertEqual(sym.name(0x82A75558), "FMOD::System::init")
        self.assertEqual(sym.name(0x82000500), "GameMain")
        self.assertEqual(sym.name(0x82000100), "sub_82000100")
        self.assertEqual(sym.name(0x82000200), "sub_82000200")
        self.assertIsNone(sym.name(0x82000510))  # labels are not function starts
        self.assertIsNone(sym.name(0x82100000))
        self.assertEqual(len(sym), 4)

    def test_functions_window_csv_and_generic_columns(self):
        path = self.tmp / "functions.csv"
        path.write_text('"Name","Location","Function Signature","Function Size"\n'
                        '"FMODInit","82a75558","undefined FMODInit(void)","120"\n', encoding="utf-8")
        self.assertEqual(Symbols.load([path]).name(0x82A75558), "FMODInit")
        other = self.tmp / "custom.csv"
        other.write_text("entry_point,function_name\n0x82000300,Render\n", encoding="utf-8")
        self.assertEqual(Symbols.load([other]).name(0x82000300), "Render")
        junk = self.tmp / "junk.csv"
        junk.write_text("a,b\n1,2\n", encoding="utf-8")
        self.assertEqual(len(Symbols.load([junk])), 0)

    def test_ghidra_names_do_not_replace_real_names(self):
        out = self.tmp / "out"
        out.mkdir()
        (out / "game_init.cpp").write_text("{ 0x82000100, sub_82000100 },\n{ 0x82000500, GameMain },\n")
        path = self.tmp / "ghidra.csv"
        path.write_text('"Name","Location"\n"FUN_82000500","82000500"\n"PlayerUpdate","82000100"\n',
                        encoding="utf-8")
        sym = Symbols.load([out, path])
        self.assertEqual(sym.name(0x82000500), "GameMain")     # FUN_ never wins over a real name
        self.assertEqual(sym.name(0x82000100), "PlayerUpdate")  # a real name wins over sub_
        self.assertEqual(Namer(sym).site(0x82000108), "PlayerUpdate (82000100)+0x8")

    def test_import_symbols_txt(self):
        path = self.tmp / "symbols.txt"
        path.write_text("# name address type\nFMOD::System::init 82A75558 f\nloop_top 82A75560 l\n"
                        "GameMain 0x82000500\n", encoding="utf-8")
        sym = Symbols.load([path])
        self.assertEqual(sym.name(0x82A75558), "FMOD::System::init")
        self.assertEqual(sym.name(0x82000500), "GameMain")
        self.assertIsNone(sym.name(0x82A75560))

    def test_cli_symbols_merges_ghidra_csv(self):
        src = self.tmp / "ppc_func_mapping.cpp"
        src.write_text("{ 0x82000100, sub_82000100 },\n")
        gh = self.tmp / "ghidra.csv"
        gh.write_text('"Name","Location","Type","Namespace"\n"update","82000100","Function","Player"\n',
                      encoding="utf-8")
        rc, _ = run_cli("symbols", str(src), str(gh), "-o", str(self.tmp / "sym.tsv"))
        self.assertEqual(rc, 0)
        self.assertEqual((self.tmp / "sym.tsv").read_text(), "82000100\tPlayer::update\n")


    def test_analysis_tables_are_not_symbol_exports(self):
        # Layouts of CSVs written by RE scripts (call-graph tables, vtable dumps, packet sites).
        # They carry addresses but no function names and must not produce symbols; a "function"
        # column holding addresses is not a name column.
        tables = {
            "callers.csv": "d3d_function,size,engine_callers,caller_list\n"
                           "0x829E39E0,340,2,0x82488580 0x8248B3B8\n",
            "vtable.csv": "slot,offset,RenderDevice_base,XenonRenderDevice,overridden\n"
                          "0,0x000,0x8247CAA8,0x82496E50,Y\n",
            "sites.csv": "site,function,header_value,pm4_opcode,count_field,region\n"
                         "0x824A399C,0x824A3840,0xC0004600,PM4_EVENT_WRITE,0,render backend\n",
        }
        for name, text in tables.items():
            path = self.tmp / name
            path.write_text(text, encoding="utf-8")
            self.assertEqual(len(Symbols.load([path])), 0, name)

    def test_address_valued_name_column_is_skipped(self):
        path = self.tmp / "addr_names.csv"
        path.write_text("address,function\n0x82000100,0x82000200\n0x82000300,Render\n", encoding="utf-8")
        sym = Symbols.load([path])
        self.assertIsNone(sym.name(0x82000100))
        self.assertEqual(sym.name(0x82000300), "Render")


class RegionTests(Tmp):
    MAP_CSV = (
        "Rentang,Isi,Ukuran\n"
        "0x82170000\u20130x822F4E97,Engine + game (blok A),1556 KiB\n"
        "0x82A5A020\u20130x82AFBDF7,**Audio middleware**,647 KiB\n"
        "0x82D0CACC\u20130x82D0FFFF,Kernel/XAM import thunks,13 KiB\n"
        "not a range,ignored,0\n"
    )

    def test_csv_with_range_column_and_markdown_labels(self):
        path = self.tmp / "text_map.csv"
        path.write_text(self.MAP_CSV, encoding="utf-8")
        reg = Regions.load([path])
        self.assertEqual(len(reg), 3)
        self.assertEqual(reg.label(0x82A6A200), "Audio middleware")
        self.assertEqual(reg.label(0x82AFBDF7), "Audio middleware")  # inclusive end
        self.assertIsNone(reg.label(0x82AFBDF8))
        self.assertEqual(reg.label(0x82170000), "Engine + game (blok A)")

    def test_csv_start_end_columns_and_ghidra_addresses(self):
        path = self.tmp / "regions.csv"
        path.write_text("start,end,label\nram:82000000,ram:820FFFFF,game\n82080000,8208FFFF,renderer\n",
                        encoding="utf-8")
        reg = Regions.load([path])
        self.assertEqual(reg.label(0x82000100), "game")
        self.assertEqual(reg.label(0x82080010), "renderer")  # narrowest wins

    def test_text_format(self):
        path = self.tmp / "regions.txt"
        path.write_text("# start end label\n0x82000000 0x8200FFFF  game code\n"
                        "82010000-8201FFFF middleware  # trailing comment\n"
                        "0x82020000 \u2013 0x8202FFFF CRT\nbad line\n", encoding="utf-8")
        reg = Regions.load([path])
        self.assertEqual([r.label for r in reg], ["game code", "middleware", "CRT"])
        self.assertEqual(reg.label(0x82025000), "CRT")

    def test_markdown_report_table(self):
        # A whole RE report can be passed: only table rows with a range are read.
        path = self.tmp / "code_map.md"
        path.write_text(
            "# Code map\n\nThe audio block is 0x82A5A020-0x82AFBDF7 (prose, ignored).\n\n"
            "| Range | Contents | Size |\n|---|---|---|\n"
            "| 0x82170000\u20130x822F4E97 | Engine + game (block A) | 1556 KiB |\n"
            "| `0x82A5A020 - 0x82AFBDF7` | **Audio middleware** | 647 KiB |\n"
            "| Address range | **0x82A5A020 \u2013 0x82AFBDF7** |\n"  # no label cell after it
            "| Category | Count |\n", encoding="utf-8")
        reg = Regions.load([path])
        self.assertEqual([r.label for r in reg], ["Engine + game (block A)", "Audio middleware"])

    def test_cov_reports_regions(self):
        regions = self.tmp / "regions.txt"
        regions.write_text("82000000-820002FF game\n82000300-820004FF middleware\n")
        ref = write_rexdiff_run(self.tmp / "ref", SLOTS, calls={0: 1, 1: 1, 2: 1, 3: 1},
                                callers={2: [0x82000110], 3: [0x82000310]})
        tgt = write_rexdiff_run(self.tmp / "tgt", SLOTS, calls={0: 1, 1: 1})
        rc, out = run_cli("cov", str(ref), str(tgt), "--regions", str(regions),
                          "--json", str(self.tmp / "c.json"), "--html", str(self.tmp / "c.html"))
        self.assertEqual(rc, 0)
        self.assertIn("BY REGION", out)
        self.assertIn("sub_82000300 [middleware]", out)
        data = json.loads((self.tmp / "c.json").read_text())
        by_region = {r["region"]: r for r in data["regions"]}
        self.assertEqual(by_region["middleware"]["frontier"] + by_region["middleware"]["missing"], 2)
        self.assertEqual({m["region"] for m in data["missing"]}, {"middleware"})
        self.assertIn("By region", (self.tmp / "c.html").read_text())

    def test_tail_and_info_accept_regions(self):
        regions = self.tmp / "regions.txt"
        regions.write_text("82000000-820004FF game\n")
        run = write_rexdiff_run(self.tmp / "r", SLOTS, threads={0: [ev(0), ev(1)]}, mode="tail")
        rc, out = run_cli("tail", str(run), "-r", str(regions))
        self.assertEqual(rc, 0)
        self.assertIn("sub_82000200 [game]", out)
        rc, out = run_cli("info", str(run), "-r", str(regions))
        self.assertIn("[game]", out)

    def test_empty_regions_file_warns(self):
        path = self.tmp / "none.csv"
        path.write_text("a,b\n1,2\n")
        run = write_rexdiff_run(self.tmp / "r", SLOTS, calls={0: 1})
        rc, out = run_cli("info", str(run), "-r", str(path))
        self.assertEqual(rc, 0)
        self.assertNotIn("[", out.split("busiest")[1])


class DivergenceTests(Tmp):
    def runs(self, ref_threads, target_threads):
        a = load_run(write_rexdiff_run(self.tmp / "a", SLOTS, threads=ref_threads))
        b = load_run(write_rexdiff_run(self.tmp / "b", SLOTS, threads=target_threads))
        return a, b

    def test_identical(self):
        t = {0: [ev(0), ev(1), ev(2)]}
        rep = analysis.divergence(*self.runs(t, t))
        self.assertIsNone(rep.threads[0].first)

    def test_first_divergence_and_resync(self):
        common = [ev(0), ev(1), ev(2), ev(3)]
        a = {0: common + [ev(1)] + common}
        b = {0: common + [ev(2), ev(2)] + common}
        rep = analysis.divergence(*self.runs(a, b), max_divergences=3)
        d = rep.threads[0].first
        self.assertEqual((d.ref_index, d.target_index, d.kind), (4, 4, "call"))
        self.assertEqual(d.resync, (5, 6))
        self.assertEqual(len(rep.threads[0].divergences), 1)

    def test_target_ends_early(self):
        rep = analysis.divergence(*self.runs({0: [ev(0)] * 10}, {0: [ev(0)] * 6}))
        d = rep.threads[0].first
        self.assertEqual((d.kind, d.target_index), ("target-ended", 6))

    def test_args_only_with_flag(self):
        a, b = self.runs({0: [ev(0, 1), ev(1, 5)]}, {0: [ev(0, 1), ev(1, 6)]})
        self.assertIsNone(analysis.divergence(a, b).threads[0].first)
        d = analysis.divergence(a, b, compare_args=True).threads[0].first
        self.assertEqual((d.kind, d.ref_index), ("args", 1))

    def test_threads_paired_by_signature_not_index(self):
        main = [ev(4), ev(0), ev(1)]
        worker = [ev(3), ev(3), ev(3)]
        # Thread indices swapped between runs (start-up race).
        a, b = self.runs({0: main, 1: worker}, {0: worker, 1: main + [ev(2)]})
        rep = analysis.divergence(a, b)
        diverging = [td for td in rep.threads if td.first]
        self.assertEqual(len(diverging), 1)
        self.assertEqual((diverging[0].ref_tidx, diverging[0].target_tidx), (0, 1))
        self.assertEqual(diverging[0].first.kind, "ref-ended")

    def test_unmatched_thread(self):
        rep = analysis.divergence(*self.runs({0: [ev(0)]}, {0: [ev(0)], 1: [ev(3)]}))
        self.assertTrue(any(td.ref_tidx is None and td.first for td in rep.threads))

    def test_requires_sequence(self):
        a = load_run(write_rexdiff_run(self.tmp / "a", SLOTS, calls={0: 1}))
        with self.assertRaises(ValueError):
            analysis.divergence(a, a)


class CoverageTests(Tmp):
    def test_frontier_against_xenia(self):
        stem = self.tmp / "xenia" / "trace"
        write_xenia_trace(stem, [[
            xenia_record(0x82000100, 1),
            xenia_record(0x82000200, 50, [0x82000140]),
            xenia_record(0x82000300, 50, [0x82000214]),
            xenia_record(0x82000400, 40, [0x82000318]),   # missed by target, caller ran: frontier
            xenia_record(0x82000800, 40, [0x82000410]),   # only reachable through 400: downstream
        ]])
        target = write_rexdiff_run(self.tmp / "t", SLOTS[:4] + [(0x82000500, "sub_82000500")],
                                   calls={0: 1, 1: 50, 2: 50, 4: 50}, callers={4: [0x82000328]})
        rc, out = run_cli("cov", str(stem), str(target), "--json", str(self.tmp / "c.json"), "--html",
                          str(self.tmp / "c.html"), "--fail-on-frontier")
        self.assertEqual(rc, 1)
        rep = json.loads((self.tmp / "c.json").read_text())
        frontier = [m for m in rep["missing"] if m["frontier"]]
        self.assertEqual([m["function"] for m in frontier], ["82000400"])
        self.assertEqual(frontier[0]["callers"], ["82000300"])
        downstream = [m["function"] for m in rep["missing"] if not m["frontier"]]
        self.assertEqual(downstream, ["82000800"])
        self.assertEqual([m["function"] for m in rep["extra"]], ["82000500"])
        self.assertIn("FRONTIER", out)
        self.assertIn("<!DOCTYPE html>", (self.tmp / "c.html").read_text())

    def test_xenia_imports_boundaries_and_static_callers(self):
        # Shapes seen on a real Xenia Canary trace: import thunks, garbage caller values,
        # and a function whose start differs from the port's.
        stem = self.tmp / "xenia" / "trace"
        write_xenia_trace(stem, [[
            xenia_record(0x82030000, 9, [0x5A4968C0]),                # import thunk
            xenia_record(0x82000100, 1),
            xenia_record(0x82000200, 4, [0x5A4968C0, 0x9856F926]),    # garbage callers
            xenia_record(0x82000304, 6, coverage_insns=0x40),         # port starts it at 0x82000300
        ]])
        # Fix the end of the boundary record: 0x82000304..0x82000400.
        import struct as _s
        data = bytearray((stem.parent / "trace.0").read_bytes())
        off = 48 * 3
        _s.pack_into("<I", data, off + 8, 0x82000400)
        (stem.parent / "trace.0").write_bytes(bytes(data))
        out = self.tmp / "gen"
        out.mkdir()
        (out / "t_init.cpp").write_text(
            "{ 0x82000100, sub_82000100 },\n{ 0x82000200, sub_82000200 },\n{ 0x82000300, sub_82000300 },\n")
        (out / "t_register.cpp").write_text("registrar->SetFunction(0x82030000, __imp__DbgPrint);\n")
        (out / "t_recomp.0.cpp").write_text(
            "DEFINE_REX_FUNC(sub_82000100) {\n\t// bl 0x82000200\n\tsub_82000200(ctx, base);\n}\n"
            "DEFINE_REX_FUNC(sub_82000300) {\n}\n")
        target = write_rexdiff_run(self.tmp / "t", [(0x82000100, "sub_82000100"), (0x82000300, "sub_82000300")],
                                   calls={0: 1, 1: 6}, meta={"crash_signal": "6"})
        rc, out_text = run_cli("cov", str(stem), str(target), "-s", str(out), "--json", str(self.tmp / "c.json"))
        rep = json.loads((self.tmp / "c.json").read_text())
        self.assertEqual([m["function"] for m in rep["imports"]], ["82030000"])
        self.assertEqual(rep["boundaries"][0]["reference"], "82000304")
        self.assertEqual(rep["boundaries"][0]["target"], "82000300")
        missing = {m["function"]: m for m in rep["missing"]}
        self.assertEqual(list(missing), ["82000200"])
        self.assertEqual(missing["82000200"]["caller_source"], "static")
        self.assertEqual(missing["82000200"]["callers"], ["82000100"])
        self.assertTrue(missing["82000200"]["frontier"])
        self.assertEqual(rep["ignored_callers"], 3)
        self.assertIn("[static]", out_text)
        self.assertIn("run crashed", out_text)

    def test_count_shifts(self):
        a = load_run(write_rexdiff_run(self.tmp / "a", SLOTS, calls={0: 100, 1: 10, 2: 3}))
        b = load_run(write_rexdiff_run(self.tmp / "b", SLOTS, calls={0: 100, 1: 40, 2: 4}))
        rep = analysis.coverage(a, b, Namer(None, a, b))
        self.assertEqual([s.key for s in rep.shifts], [0x82000200])  # 3->4 is below min_calls


class CliTests(Tmp):
    def test_seq_tail_info_symbols(self):
        a = write_rexdiff_run(self.tmp / "a", SLOTS, threads={0: [ev(0), ev(1), ev(2)]})
        b = write_rexdiff_run(self.tmp / "b", SLOTS, threads={0: [ev(0), ev(1), ev(3)]})
        rc, out = run_cli("seq", str(a), str(b), "--fail-on-divergence", "--html", str(self.tmp / "s.html"),
                          "--json", str(self.tmp / "s.json"))
        self.assertEqual(rc, 1)
        self.assertIn("FIRST DIVERGENCE at call #2", out)
        self.assertEqual(json.loads((self.tmp / "s.json").read_text())["threads"][0]["divergences"][0]["kind"], "call")
        rc, out = run_cli("tail", str(b), "-n", "2")
        self.assertEqual(rc, 0)
        self.assertIn("last 2 of 3", out)
        rc, out = run_cli("info", str(b))
        self.assertIn("sequence   : head, 1 threads, 3 events", out)
        src = self.tmp / "ppc_func_mapping.cpp"
        src.write_text("{ 0x82000100, sub_82000100 },\n")
        rc, _ = run_cli("symbols", str(src), "-o", str(self.tmp / "sym.tsv"))
        self.assertEqual(rc, 0)

    def test_errors_exit_2(self):
        rc, _ = run_cli("info", str(self.tmp / "missing"))
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
