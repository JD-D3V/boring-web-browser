#!/usr/bin/env python3
"""Offline tests for the Built-in Page Capture / Screenshot Tool.

Compiles and exercises the real production C++20 geometry module directly:
  - components/boring/screenshot/screenshot_geometry.cc
  - components/boring/screenshot/screenshot_geometry.h

Verifies warning-free clang-cl /Zs compilation, Chromium 159 header/dep
contracts on screenshot_service.{h,cc} & BUILD.gn, zero em dashes, zero new
patches, zero network calls, zero UI-thread file I/O, and runs the Node.js
isolated-world region_selector.js overlay test suite.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_screenshot.py
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
SS_DIR = CORE / "components" / "boring" / "screenshot"
GEOM_H = SS_DIR / "screenshot_geometry.h"
GEOM_CC = SS_DIR / "screenshot_geometry.cc"
SVC_H = SS_DIR / "screenshot_service.h"
SVC_CC = SS_DIR / "screenshot_service.cc"
SS_GN = SS_DIR / "BUILD.gn"
REGION_JS = SS_DIR / "region_selector.js"
REGION_TEST_JS = SS_DIR / "test_region_selector.js"
PATCHES_DIR = CORE / "patches"

CHROMIUM_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_CLANG_CL = (
    CHROMIUM_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402

INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
FILENAME_RE = re.compile(
    r"^Boring_Screenshot_\d{4}-\d{2}-\d{2}_\d{6}_[a-z0-9][a-z0-9._-]*\.png$"
)


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


class ScreenshotSourceAndContractTest(unittest.TestCase):
    def test_no_em_dashes_in_component_files(self) -> None:
        files = (GEOM_H, GEOM_CC, SVC_H, SVC_CC, SS_GN, REGION_JS, REGION_TEST_JS)
        for path in files:
            self.assertTrue(path.is_file(), f"Missing component file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)

    def test_zero_new_chromium_patches_for_screenshot(self) -> None:
        if not PATCHES_DIR.is_dir():
            return
        for patch in PATCHES_DIR.rglob("*.patch"):
            self.assertNotIn(
                "screenshot",
                patch.name.lower(),
                f"Unexpected screenshot patch: {patch}",
            )

    def test_build_gn_source_set_and_deps(self) -> None:
        gn = SS_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("screenshot")', gn)
        for src in (
            '"screenshot_geometry.cc"',
            '"screenshot_geometry.h"',
            '"screenshot_service.cc"',
            '"screenshot_service.h"',
        ):
            self.assertIn(src, gn)
        for dep in (
            '"//base"',
            '"//components/viz/common"',
            '"//content/public/browser"',
            '"//content/public/common"',
            '"//skia"',
            '"//ui/base/clipboard"',
            '"//ui/gfx/codec"',
            '"//ui/gfx/geometry"',
            '"//url"',
        ):
            self.assertIn(dep, gn)

    def test_service_uses_chromium_159_apis_without_network_or_ui_file_io(self) -> None:
        svc_h = SVC_H.read_text(encoding="utf-8")
        svc_cc = SVC_CC.read_text(encoding="utf-8")

        # Required capture modes and Chromium 159 capture/encode/clipboard/save APIs.
        for token in ("kVisibleViewport", "kRegion", "kFullPage"):
            self.assertIn(token, svc_h)
            self.assertIn(token, svc_cc)

        for api in (
            "CopyFromSurface(",
            "content::CopyFromSurfaceResult",
            "gfx::PNGCodec::EncodeBGRASkBitmap",
            "ui::ScopedClipboardWriter",
            "WriteImage(",
            "MarkAsOffTheRecord(",
            "base::ImportantFileWriter::WriteFileAtomically",
            "base::ThreadPool::PostTaskAndReplyWithResult",
            "base::MayBlock()",
            "ExecuteJavaScriptInIsolatedWorld",
            "OnFullPageScrollExecuted",
            "InsertVisualStateCallback",
            "IsRenderFrameLive()",
            "PrimaryMainFrameRenderProcessGone",
        ):
            self.assertIn(api, svc_cc, f"Expected Chromium 159 API missing: {api}")

        # Scroll JS must complete before InsertVisualStateCallback is issued
        # (separate Mojo pipes on Chromium 159).
        tile_fn_start = svc_cc.index("void ScreenshotService::CaptureNextFullPageTile(")
        scroll_cb_start = svc_cc.index(
            "void ScreenshotService::OnFullPageScrollExecuted("
        )
        commit_cb_start = svc_cc.index(
            "void ScreenshotService::OnFullPageScrollCommitted("
        )
        tile_fn_code = "\n".join(
            line
            for line in svc_cc[tile_fn_start:scroll_cb_start].splitlines()
            if not line.lstrip().startswith("//")
        )
        self.assertNotIn(
            "InsertVisualStateCallback",
            tile_fn_code,
            "InsertVisualStateCallback must wait for OnFullPageScrollExecuted",
        )
        self.assertIn(
            "InsertVisualStateCallback",
            svc_cc[scroll_cb_start:commit_cb_start],
        )

        # Zero network calls anywhere in service or geometry.
        combined = svc_h + "\n" + svc_cc
        for forbidden in (
            "network::mojom",
            "SimpleURLLoader",
            "URLLoaderFactory",
            "net/url_request",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
        ):
            self.assertNotIn(forbidden, combined)

        # File I/O must exist strictly inside the ThreadPool worker function,
        # never in executable code of UI-thread ScreenshotService:: methods.
        worker_start = svc_cc.index("EncodePngAndSaveAtomicallyOnWorker(")
        worker_end = svc_cc.index("BuildScrollToScript(")
        worker_body = svc_cc[worker_start:worker_end]
        outside_worker_code = "\n".join(
            line
            for line in (svc_cc[:worker_start] + svc_cc[worker_end:]).splitlines()
            if not line.lstrip().startswith("//")
        )
        self.assertIn("base::ImportantFileWriter::WriteFileAtomically", worker_body)
        self.assertIn("base::CreateDirectory", worker_body)
        self.assertNotIn("WriteFileAtomically", outside_worker_code)
        self.assertNotIn("CreateDirectory(", outside_worker_code)
        self.assertNotIn("WriteFile(", outside_worker_code)

    @unittest.skipUnless(
        CHROMIUM_SRC.is_dir(),
        f"Chromium 159 source tree not present at {CHROMIUM_SRC}",
    )
    def test_chromium_159_headers_and_signatures_verified_read_only(self) -> None:
        # 1. Every #include in screenshot_service.{h,cc} must resolve to either
        #    boring-core, E:\ung-159-112\build\src, or a GN action("scripts")
        #    generated header declared in screenshot/BUILD.gn.
        generated_headers = {"components/boring/screenshot/screenshot_scripts.h"}
        for src_file in (SVC_H, SVC_CC):
            text = src_file.read_text(encoding="utf-8")
            for inc in INCLUDE_RE.findall(text):
                in_core = (CORE / inc).is_file()
                in_chromium = (CHROMIUM_SRC / inc).is_file()
                self.assertTrue(
                    in_core or in_chromium or inc in generated_headers,
                    f'Unresolved #include "{inc}" in {src_file.name}',
                )

        # 2. Verify exact Chromium 159 header contracts read-only.
        rwhv = (
            CHROMIUM_SRC
            / "content"
            / "public"
            / "browser"
            / "render_widget_host_view.h"
        ).read_text(encoding="utf-8")
        self.assertIn("using CopyFromSurfaceResult =", rwhv)
        self.assertIn("base::expected<viz::CopyOutputBitmapWithMetadata", rwhv)
        self.assertRegex(
            rwhv,
            r"virtual void CopyFromSurface\(\s*const gfx::Rect& src_rect,\s*"
            r"const gfx::Size& output_size,\s*base::TimeDelta timeout,\s*"
            r"base::OnceCallback<void\(const CopyFromSurfaceResult&\)> callback\)",
        )

        png_h = (CHROMIUM_SRC / "ui" / "gfx" / "codec" / "png_codec.h").read_text(
            encoding="utf-8"
        )
        self.assertRegex(
            png_h,
            r"static std::optional<std::vector<uint8_t>> EncodeBGRASkBitmap\(",
        )

        clip_h = (
            CHROMIUM_SRC / "ui" / "base" / "clipboard" / "scoped_clipboard_writer.h"
        ).read_text(encoding="utf-8")
        self.assertIn("void WriteImage(const SkBitmap& bitmap);", clip_h)
        self.assertIn("void MarkAsOffTheRecord();", clip_h)

        ifw_h = (CHROMIUM_SRC / "base" / "files" / "important_file_writer.h").read_text(
            encoding="utf-8"
        )
        self.assertIn("static bool WriteFileAtomically(", ifw_h)

        # 3. Verify every GN dep target in BUILD.gn resolves to a real BUILD.gn.
        gn_text = SS_GN.read_text(encoding="utf-8")
        for dep in re.findall(r'"(//[^"]+)"', gn_text):
            rel = dep[2:].split(":", 1)[0]
            self.assertTrue(
                (CHROMIUM_SRC / rel / "BUILD.gn").is_file(),
                f"GN dep target missing in Chromium 159: {dep}",
            )

    def test_clang_cl_strict_warning_free_syntax_check(self) -> None:
        clang_cl = (
            str(CHROMIUM_CLANG_CL)
            if CHROMIUM_CLANG_CL.is_file()
            else shutil.which("clang-cl")
        )
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        cmd = [
            clang_cl,
            "/nologo",
            "/Zs",
            "/std:c++20",
            "/EHsc",
            f"/I{CORE}",
            "/clang:-Wall",
            "/clang:-Wextra",
            "/clang:-Wexit-time-destructors",
            "/clang:-Werror",
            str(GEOM_CC),
        ]
        done = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"clang-cl /Zs failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class ScreenshotGeometryProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "screenshot_probe",
            [TESTS / "screenshot_probe.cc", GEOM_CC],
            include_dirs=[CORE],
        )

    def ask(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def plan(
        self,
        doc_w: int,
        doc_h: int,
        vp_w: int,
        vp_h: int,
        scale: float = 1.0,
        *,
        max_w: int = 16384,
        max_h: int = 16384,
        max_bytes: int = 128 * 1024 * 1024,
        max_tiles: int = 128,
    ) -> dict[str, object]:
        (line,) = self.ask(
            f"PLAN {doc_w} {doc_h} {vp_w} {vp_h} {scale} "
            f"{max_w} {max_h} {max_bytes} {max_tiles}"
        )
        return json.loads(from_hex(line))

    def test_scale_validation_and_sanitization(self) -> None:
        cases = [
            ("1.0", 1, 1.0),
            ("1.25", 1, 1.25),
            ("1.5", 1, 1.5),
            ("2.0", 1, 2.0),
            ("0.25", 1, 0.25),
            ("8.0", 1, 8.0),
            ("0.0", 0, 1.0),
            ("-1.5", 0, 1.0),
            ("nan", 0, 1.0),
            ("inf", 0, 1.0),
            ("-inf", 0, 1.0),
            ("0.1", 0, 0.25),
            ("32.0", 0, 8.0),
        ]
        lines = self.ask(*(f"SCALE_VALID {tok}" for tok, _, _ in cases))
        for (tok, exp_valid, exp_sanitized), line in zip(cases, lines, strict=True):
            valid_s, san_s = line.split()
            self.assertEqual(int(valid_s), exp_valid, tok)
            self.assertAlmostEqual(float(san_s), exp_sanitized, places=6, msg=tok)

    def test_hidpi_scaling_roundtrips_100_125_150_200(self) -> None:
        scales = (1.0, 1.25, 1.5, 2.0)
        rects = (
            (0, 0, 1, 1),
            (1, 1, 1, 1),
            (10, 20, 100, 80),
            (13, 27, 333, 211),
            (127, 255, 1280, 720),
            (500, 300, 1920, 1080),
        )
        cmds = [
            f"ROUNDTRIP {x} {y} {w} {h} {s}" for s in scales for x, y, w, h in rects
        ]
        lines = self.ask(*cmds)
        idx = 0
        for s in scales:
            for x, y, w, h in rects:
                px_x, px_y, px_w, px_h, bx, by, bw, bh = map(int, lines[idx].split())
                idx += 1
                self.assertEqual(
                    (bx, by, bw, bh),
                    (x, y, w, h),
                    f"Lossy round-trip at scale={s} for {(x, y, w, h)} -> px={(px_x, px_y, px_w, px_h)}",
                )
                self.assertGreater(px_w, 0)
                self.assertGreater(px_h, 0)

        # Verify physical bounds clamping on DipRectToPhysicalPx.
        (clamped_line,) = self.ask("DIP_TO_PX 900 500 300 200 1.5 1500 900")
        cx, cy, cw, ch = map(int, clamped_line.split())
        self.assertEqual((cx, cy, cw, ch), (1350, 750, 150, 150))

    def test_drag_rect_normalization_inverted_and_out_of_bounds(self) -> None:
        cmds = [
            # Normal drag inside 1280x720.
            "DRAG 100 80 420 260 1280 720 1",
            # Inverted X (right to left).
            "DRAG 420 80 100 260 1280 720 1",
            # Inverted Y (bottom to top).
            "DRAG 100 260 420 80 1280 720 1",
            # Inverted both X and Y.
            "DRAG 420 260 100 80 1280 720 1",
            # Out of bounds negative + beyond viewport (inverted).
            "DRAG 1500 900 -50 -20 1280 720 1",
            # Huge 1e30 / -1e30 out of bounds (must never overflow).
            "DRAG 1e30 1e30 -1e30 -1e30 1280 720 1",
            # Completely outside viewport to the right -> invalid.
            "DRAG 1300 100 1600 300 1280 720 1",
            # Completely outside viewport above top -> invalid.
            "DRAG 100 -200 300 -10 1280 720 1",
            # Sub-pixel rounding.
            "DRAG 10.4 20.6 110.6 90.4 1280 720 1",
            # Below min_side (3x3 < 4).
            "DRAG 100 100 103 103 1280 720 4",
            # Non-finite coordinates -> invalid.
            "DRAG nan 10 200 200 1280 720 1",
            "DRAG 10 inf 200 200 1280 720 1",
            # Empty viewport -> invalid.
            "DRAG 10 10 100 100 0 720 1",
        ]
        lines = self.ask(*cmds)
        parsed = [tuple(map(int, line.split())) for line in lines]

        # Normal: valid=1, (100,80,320,180), invX=0, invY=0, clamped=0
        self.assertEqual(parsed[0], (1, 100, 80, 320, 180, 0, 0, 0))
        # Inverted X
        self.assertEqual(parsed[1], (1, 100, 80, 320, 180, 1, 0, 0))
        # Inverted Y
        self.assertEqual(parsed[2], (1, 100, 80, 320, 180, 0, 1, 0))
        # Inverted both
        self.assertEqual(parsed[3], (1, 100, 80, 320, 180, 1, 1, 0))
        # Clamped full viewport
        self.assertEqual(parsed[4], (1, 0, 0, 1280, 720, 1, 1, 1))
        # Huge 1e30 -> clamped safely to full viewport
        self.assertEqual(parsed[5], (1, 0, 0, 1280, 720, 1, 1, 1))
        # Completely offscreen right / top -> invalid
        self.assertEqual(parsed[6][0], 0)
        self.assertEqual(parsed[6][7], 1)
        self.assertEqual(parsed[7][0], 0)
        self.assertEqual(parsed[7][7], 1)
        # Sub-pixel rounding: (10, 21) to (111, 90) -> 101 x 69
        self.assertEqual(parsed[8], (1, 10, 21, 101, 69, 0, 0, 0))
        # Below min_side -> invalid
        self.assertEqual(parsed[9][0], 0)
        # NaN / Inf / empty viewport -> invalid
        self.assertEqual(parsed[10][0], 0)
        self.assertEqual(parsed[11][0], 0)
        self.assertEqual(parsed[12][0], 0)

    def test_full_page_planner_single_multi_remainder_and_hidpi(self) -> None:
        # 1. Single-screen page (exact match).
        p1 = self.plan(1280, 800, 1280, 800, 1.0)
        self.assertTrue(p1["ok"])
        self.assertFalse(p1["truncated"])
        self.assertEqual(p1["truncation_reason"], "none")
        self.assertEqual(len(p1["tiles"]), 1)
        self.assertEqual(p1["tiles"][0]["scroll_y_dip"], 0)
        self.assertEqual(
            p1["tiles"][0]["src_rect_dip"],
            {"x": 0, "y": 0, "width": 1280, "height": 800},
        )

        # 2. Multi-tile non-multiple remainder (doc=2000, vp=800):
        #    Tile 0: scrollY=0,    srcY=0,   h=800, dstY=0
        #    Tile 1: scrollY=800,  srcY=0,   h=800, dstY=800
        #    Tile 2: scrollY=1200, srcY=400, h=400, dstY=1600 (Blink scroll clamp!)
        p2 = self.plan(1280, 2000, 1280, 800, 1.0)
        self.assertTrue(p2["ok"])
        self.assertFalse(p2["truncated"])
        self.assertEqual(p2["output_px"], {"width": 1280, "height": 2000})
        self.assertEqual(len(p2["tiles"]), 3)
        self.assertEqual([t["scroll_y_dip"] for t in p2["tiles"]], [0, 800, 1200])
        self.assertEqual([t["src_rect_dip"]["y"] for t in p2["tiles"]], [0, 0, 400])
        self.assertEqual(
            [t["src_rect_dip"]["height"] for t in p2["tiles"]], [800, 800, 400]
        )
        self.assertEqual([t["dst_origin_px"]["y"] for t in p2["tiles"]], [0, 800, 1600])

        # 3. Seamless pixel-contiguous stitching across 100%, 125%, 150%, 200% DPI.
        for scale in (1.0, 1.25, 1.5, 2.0):
            p = self.plan(1000, 2537, 1000, 777, scale)
            self.assertTrue(p["ok"], f"scale={scale}")
            self.assertFalse(p["truncated"], f"scale={scale}")
            vp_px_h = round(777 * scale)
            cursor_y = 0
            for tile in p["tiles"]:
                self.assertEqual(
                    tile["dst_origin_px"]["y"], cursor_y, f"gap at scale={scale}"
                )
                self.assertGreater(tile["dst_size_px"]["height"], 0)
                cursor_y += tile["dst_size_px"]["height"]
                src_px = tile["src_rect_px"]
                self.assertGreaterEqual(src_px["y"], 0)
                self.assertLessEqual(src_px["y"] + src_px["height"], vp_px_h)
            self.assertEqual(cursor_y, p["output_px"]["height"], f"scale={scale}")

    def test_full_page_planner_dos_caps_height_width_memory_tiles_and_overflow(
        self,
    ) -> None:
        # 1. Max height cap (16,384 px) at 100% DPI on 50,000px tall page.
        tall = self.plan(1280, 50000, 1280, 1000, 1.0)
        self.assertTrue(tall["ok"])
        self.assertTrue(tall["truncated"])
        self.assertEqual(tall["truncation_reason"], "max_height_exceeded")
        self.assertEqual(tall["output_px"]["height"], 16384)
        self.assertLessEqual(tall["estimated_buffer_bytes"], 128 * 1024 * 1024)

        # 2. Max height cap at 200% DPI (10,000 DIP -> 20,000 px -> capped to 16,384 px).
        tall_hidpi = self.plan(1000, 10000, 1000, 800, 2.0)
        self.assertTrue(tall_hidpi["ok"])
        self.assertTrue(tall_hidpi["truncated"])
        self.assertEqual(tall_hidpi["truncation_reason"], "max_height_exceeded")
        self.assertEqual(tall_hidpi["output_px"]["width"], 2000)
        self.assertEqual(tall_hidpi["output_px"]["height"], 16384)
        self.assertEqual(
            sum(t["dst_size_px"]["height"] for t in tall_hidpi["tiles"]),
            16384,
        )

        # 3. Max decoded memory cap (128 MiB) on 4K @ 200% (width = 7680 px):
        #    7680 * 10000 * 4 = 307 MiB > 128 MiB, while 10000 <= 16384 px!
        #    Max height under 128 MiB is floor(134217728 / (7680 * 4)) = 4369 px.
        mem_cap = self.plan(3840, 5000, 3840, 2160, 2.0)
        self.assertTrue(mem_cap["ok"])
        self.assertTrue(mem_cap["truncated"])
        self.assertEqual(mem_cap["truncation_reason"], "max_memory_exceeded")
        self.assertEqual(mem_cap["output_px"]["width"], 7680)
        self.assertEqual(mem_cap["output_px"]["height"], 4369)
        self.assertLessEqual(mem_cap["estimated_buffer_bytes"], 128 * 1024 * 1024)

        # 4. Max width cap (16,384 px) on ultra-wide viewport.
        wide = self.plan(20000, 600, 20000, 600, 1.0)
        self.assertTrue(wide["ok"])
        self.assertTrue(wide["truncated"])
        self.assertEqual(wide["truncation_reason"], "max_width_exceeded")
        self.assertEqual(wide["output_px"]["width"], 16384)

        # 5. Multiple caps exceeded simultaneously (both height > 16,384 AND memory > 128 MiB).
        multi = self.plan(3840, 20000, 3840, 2160, 2.0)
        self.assertTrue(multi["ok"])
        self.assertTrue(multi["truncated"])
        self.assertEqual(multi["truncation_reason"], "multiple_limits_exceeded")
        self.assertLessEqual(multi["output_px"]["height"], 4369)
        self.assertLessEqual(multi["estimated_buffer_bytes"], 128 * 1024 * 1024)

        # 6. Max tiles cap (128 tiles on skinny 40px viewport with 10,000px doc).
        tiles_cap = self.plan(800, 10000, 800, 40, 1.0)
        self.assertTrue(tiles_cap["ok"])
        self.assertTrue(tiles_cap["truncated"])
        self.assertEqual(tiles_cap["truncation_reason"], "max_tiles_exceeded")
        self.assertEqual(len(tiles_cap["tiles"]), 128)
        self.assertEqual(tiles_cap["output_px"]["height"], 128 * 40)

        # 7. Extreme INT32_MAX / zero / negative inputs never crash or overflow.
        extreme = self.plan(2147483647, 2147483647, 1280, 800, 2.0)
        self.assertTrue(extreme["ok"])
        self.assertTrue(extreme["truncated"])
        self.assertLessEqual(extreme["output_px"]["width"], 16384)
        self.assertLessEqual(extreme["output_px"]["height"], 16384)
        self.assertLessEqual(extreme["estimated_buffer_bytes"], 128 * 1024 * 1024)
        self.assertLessEqual(len(extreme["tiles"]), 128)

        invalid_zero = self.plan(1280, 0, 1280, 800, 1.0)
        self.assertFalse(invalid_zero["ok"])
        invalid_neg = self.plan(-500, 1000, 1280, 800, 1.0)
        self.assertFalse(invalid_neg["ok"])

        # 8. Buffer byte overflow helper check.
        lines = self.ask(
            "BUFFER_BYTES 1920 1080", "BUFFER_BYTES 16384 16384", "BUFFER_BYTES 0 100"
        )
        self.assertEqual(lines[0], f"1 {1920 * 1080 * 4} 0")
        self.assertEqual(lines[1], f"1 {16384 * 16384 * 4} 1")
        self.assertEqual(lines[2], "0 0 1")

    def test_filename_sanitizer_traversal_controls_reserved_unicode_and_length(
        self,
    ) -> None:
        host_cases: list[tuple[str | bytes, str]] = [
            # Standard hosts & URLs (credentials, port, path, query, fragment stripped).
            ("https://Example.COM:8443/secret/path?token=1#frag", "example.com"),
            ("https://user:supersecret@Sub.Domain.Org/private", "sub.domain.org"),
            ("boring://protection/settings", "protection"),
            ("xn--bcher-kva.example.de", "xn--bcher-kva.example.de"),
            # Non-authority / privacy-sensitive schemes fall back cleanly to "page".
            ("file:///C:/Users/Alice/Secrets/tax.pdf", "page"),
            ("about:blank", "page"),
            ("data:text/html,<script>alert(1)</script>", "page"),
            ("javascript:alert(1)", "page"),
            ("", "page"),
            ("   ", "page"),
            # Traversal and separator stripping.
            ("../../../", "page"),
            ("..\\..\\..", "page"),
            ("a..b..c", "a_b_c"),
            # Control bytes & NUL byte injection stripped.
            (b"exam\x00ple.com\r\n\t\x1f\x7f", "example.com"),
            # Windows reserved DOS device names neutralized.
            ("CON", "page"),
            ("con", "page"),
            ("PRN", "page"),
            ("AUX", "page"),
            ("NUL", "page"),
            ("NuL", "page"),
            ("COM1", "page"),
            ("com9", "page"),
            ("LPT1", "page"),
            ("lpt4", "page"),
            ("CON.txt", "site_con.txt"),
            ("NUL.example.com", "site_nul.example.com"),
            # Unicode & Bidi override spoofing stripped to pure ASCII.
            ("münchen.de", "m_nchen.de"),
            ("日本語.jp", "jp"),
            ("日本語", "page"),
            ("evil\u202egnp.exe", "evil_gnp.exe"),
        ]
        cmds = [f"SANITIZE_HOST {to_hex(raw)} 64" for raw, _ in host_cases]
        lines = self.ask(*cmds)
        for (raw, expected), line in zip(host_cases, lines, strict=True):
            actual = from_hex(line)
            self.assertEqual(actual, expected, f"raw={raw!r}")
            self.assertNotIn("..", actual)
            self.assertNotIn("/", actual)
            self.assertNotIn("\\", actual)

        # Excessive length host (> 200 chars) + traversal payload full filename checks.
        long_host = ("a" * 120) + "." + ("b" * 120) + ".example.com"
        filename_inputs: list[str | bytes] = [
            "https://docs.example.org/guide",
            "../../etc/passwd",
            "..\\..\\Windows\\System32\\cmd.exe",
            "CON",
            "PRN",
            "NUL",
            "COM1",
            "LPT1",
            'evil<>:"/\\|?*.com',
            b"host\x00with\r\ncontrols",
            "evil\u202egnp.exe",
            long_host,
        ]
        fn_cmds = [
            f"FILENAME 2026 12 22 9 5 3 {to_hex(inp)}" for inp in filename_inputs
        ]
        fn_lines = self.ask(*fn_cmds)
        for inp, line in zip(filename_inputs, fn_lines, strict=True):
            hex_name, safe_flag = line.split()
            name = from_hex(hex_name)
            self.assertEqual(
                safe_flag, "1", f"Unsafe filename generated for {inp!r}: {name}"
            )
            self.assertLessEqual(len(name), 128, name)
            self.assertRegex(name, FILENAME_RE, f"Bad format for {inp!r}: {name}")
            self.assertTrue(
                name.startswith("Boring_Screenshot_2026-12-22_090503_"), name
            )
            self.assertNotIn("..", name)
            self.assertNotIn("/", name)
            self.assertNotIn("\\", name)

        # Timestamp out-of-range clamping.
        (clamped_fn_line,) = self.ask(
            f"FILENAME 500 99 99 42 77 88 {to_hex('example.com')}"
        )
        clamped_name, clamped_safe = clamped_fn_line.split()
        self.assertEqual(clamped_safe, "1")
        self.assertEqual(
            from_hex(clamped_name),
            "Boring_Screenshot_1970-12-31_235959_example.com.png",
        )

        # Direct IsSafeScreenshotFilename & IsWindowsReservedDeviceName verification.
        safety_cases = [
            ("Boring_Screenshot_2026-12-22_090503_example.com.png", 1, 0),
            ("CON.png", 0, 1),
            ("PRN.png", 0, 1),
            ("NUL.png", 0, 1),
            ("COM1.png", 0, 1),
            ("LPT9.png", 0, 1),
            ("../escape.png", 0, 0),
            ("dir/file.png", 0, 0),
            ("dir\\file.png", 0, 0),
            ("bad\x00name.png", 0, 0),
            ("bad:name.png", 0, 0),
            ("not_a_png.exe", 0, 0),
            ("trailing_dot.png.", 0, 0),
            ("a" * 130 + ".png", 0, 0),
        ]
        safe_lines = self.ask(
            *(f"IS_SAFE_NAME {to_hex(n)}" for n, _, _ in safety_cases)
        )
        for (cand, exp_safe, exp_res), line in zip(
            safety_cases, safe_lines, strict=True
        ):
            is_safe, is_res = map(int, line.split())
            self.assertEqual(is_safe, exp_safe, f"is_safe mismatch for {cand!r}")
            self.assertEqual(is_res, exp_res, f"is_reserved mismatch for {cand!r}")


class RegionSelectorNodeTest(unittest.TestCase):
    def test_node_region_selector_suite(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")
        self.assertTrue(REGION_JS.is_file())
        self.assertTrue(REGION_TEST_JS.is_file())
        done = subprocess.run(
            [node, "--test", str(REGION_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"node --test failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
