"""End to end: build the fake title with CMake + rexdiff.cmake, run it, analyse it.

Skipped when cmake or a C++ compiler is missing. Covers both PCH and
CMAKE_DISABLE_PRECOMPILE_HEADERS integration paths, a logic bug and a crash.
"""

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from rexdiff.cli import main  # noqa: E402

E2E = ROOT / "tests" / "e2e"
SYMS = str(E2E / "fake_init.cpp.txt")
HAVE_TOOLS = shutil.which("cmake") and (shutil.which("c++") or shutil.which("g++") or shutil.which("clang++"))


def cli(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(list(argv))
    return rc, buf.getvalue()


@unittest.skipUnless(HAVE_TOOLS, "cmake and a C++ compiler are required")
@unittest.skipIf(os.name == "nt", "the fake title uses GCC/Clang attributes")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._td.name)

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def build(self, variant, pch=True):
        bdir = self.tmp / f"build_{variant}_{'pch' if pch else 'nopch'}"
        cfg = ["cmake", "-S", str(E2E), "-B", str(bdir), f"-DFAKE_VARIANT={variant}",
               "-DCMAKE_BUILD_TYPE=RelWithDebInfo"]
        if shutil.which("ninja"):
            cfg += ["-G", "Ninja"]
        if not pch:
            cfg.append("-DCMAKE_DISABLE_PRECOMPILE_HEADERS=ON")
        subprocess.run(cfg, check=True, capture_output=True)
        subprocess.run(["cmake", "--build", str(bdir)], check=True, capture_output=True)
        return bdir / "fake_game"

    def run_game(self, exe, out, **env):
        e = dict(os.environ, REXDIFF_OUT=str(out), **env)
        return subprocess.run([str(exe)], env=e, capture_output=True).returncode

    def test_bug_is_located(self):
        for pch in (True, False):
            with self.subTest(pch=pch):
                good, bug = self.tmp / f"good{pch}", self.tmp / f"bug{pch}"
                self.assertEqual(self.run_game(self.build("GOOD", pch), good, REXDIFF_SEQ="head"), 0)
                self.assertEqual(self.run_game(self.build("BUG", pch), bug, REXDIFF_SEQ="head"), 0)
                rc, out = cli("seq", str(good), str(bug), "-s", SYMS, "--fail-on-divergence")
                self.assertEqual(rc, 1)
                self.assertIn("1 diverge", out)
                ref_line = out.split("reference continues:")[1].splitlines()[1]
                tgt_line = out.split("target continues:")[1].splitlines()[1]
                self.assertIn("sub_82000400", ref_line)
                self.assertIn("sub_82000500", tgt_line)
                self.assertIn("sub_82000300+0x28", tgt_line)  # the call site that changed
                self.assertIn("r3=14", tgt_line)               # frame 20
                rc, out = cli("cov", str(good), str(bug), "-s", SYMS)
                self.assertIn("sub_82000500", out.split("EXTRA")[1])

    def test_crash_tail(self):
        out = self.tmp / "crash"
        rc = self.run_game(self.build("CRASH"), out, REXDIFF_SEQ="tail", REXDIFF_FAULT_HANDLER="1")
        self.assertNotEqual(rc, 0)
        rc, text = cli("tail", str(out), "-s", SYMS, "-n", "3")
        self.assertEqual(rc, 0)
        self.assertIn("crash : signal", text)
        last = [l for l in text.splitlines() if "sub_82000400" in l][-1]
        self.assertIn("r3=1E", last)  # frame 30 is the one that faults

    def test_disabled_at_runtime(self):
        out = self.tmp / "off"
        self.assertEqual(self.run_game(self.build("GOOD"), out, REXDIFF_DISABLE="1"), 0)
        self.assertFalse((out / "counts.tsv").exists())

    @unittest.skipUnless(shutil.which("ninja"), "ReXGlue projects build with Ninja")
    def test_rexglue_codegen_at_build_time(self):
        # ReXGlue 0.15: no <project>_recompiled target on the first configure of a fresh tree.
        bdir = self.tmp / "build_deferred"
        cfg = subprocess.run(["cmake", "-S", str(ROOT / "tests" / "deferred"), "-B", str(bdir), "-G", "Ninja"],
                             capture_output=True, text=True)
        self.assertEqual(cfg.returncode, 0, cfg.stdout + cfg.stderr)
        self.assertIn("does not exist yet (codegen has not run)", cfg.stdout)
        build = subprocess.run(["cmake", "--build", str(bdir)], capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        self.assertIn("rexdiff: instrumenting deferred_recompiled", build.stdout)
        out = self.tmp / "deferred"
        self.assertEqual(self.run_game(bdir / "deferred_game", out), 0)
        rc, text = cli("info", str(out), "-s", SYMS)
        self.assertEqual(rc, 0)
        self.assertIn("GameMain", text)

    def test_missing_target_outside_rexglue_still_fails(self):
        src = self.tmp / "missing_target"
        src.mkdir()
        (src / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.20)\nproject(m CXX)\n"
            f'include("{(ROOT / "cmake" / "rexdiff.cmake").as_posix()}")\n'
            "rexdiff_enable(nope_recompiled)\n")
        cfg = subprocess.run(["cmake", "-S", str(src), "-B", str(src / "b")], capture_output=True, text=True)
        self.assertNotEqual(cfg.returncode, 0)
        self.assertIn("rexglue_setup_target()", cfg.stderr)
        self.assertIn("does not exist.", cfg.stderr)


if __name__ == "__main__":
    unittest.main()
