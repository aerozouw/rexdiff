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
