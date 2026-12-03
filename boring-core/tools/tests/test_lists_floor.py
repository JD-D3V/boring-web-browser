#!/usr/bin/env python3
"""The browser never uses or downloads lists older than the ones it shipped with.

Ledger 16. Three parts: the rules themselves (list_versions.cc is plain
standard C++, so it is built into lists_floor_probe.cc and asked), how the
browser's code uses them (read from the source), and the tools that write
each shipped list's version and refuse a package without one. The browser
itself is checked by smoke_lists.py.

Usage: python -m unittest tools.tests.test_lists_floor (from boring-core)
"""

import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
for path in (str(TOOLS), str(TESTS)):
    if path not in sys.path:
        sys.path.insert(0, path)

import check_package  # noqa: E402
import get_filterlists as gf  # noqa: E402
import get_scamlist  # noqa: E402
import publish_lists  # noqa: E402
import smoke_lists  # noqa: E402
import test_ubo_lists  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

LISTS = CORE / "components" / "boring" / "lists"
VCVARS = (
    r"C:\Program Files\Microsoft Visual Studio\2022\Community"
    r"\VC\Auxiliary\Build\vcvars64.bat"
)

NOW = datetime.datetime(2026, 12, 1, 7, 8, tzinfo=datetime.UTC)
DAY = 334  # NOW, counted from 2026-01-01.

# What the browser before this one wrote: no line per list.
OLD_MARKER = "#-comment|version=340|degraded=0|outcome=ok|"
# easylist.txt came with a later bundle whose download did not finish.
MARKER = "version=331|degraded=0|outcome=content|easylist.txt=340|ubo.txt=331|"


def read(path):
    return path.read_text(encoding="utf-8")


class Rules(unittest.TestCase):
    """list_versions.cc, asked directly."""

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(VCVARS):
            raise unittest.SkipTest("Visual Studio 2022 is not installed here")
        cls.workdir = tempfile.mkdtemp(prefix="lists-floor-", dir=os.environ.get("TMP"))
        cls.addClassCleanup(shutil.rmtree, cls.workdir, ignore_errors=True)
        cls.exe = os.path.join(cls.workdir, "lists_floor_probe.exe")
        bat = os.path.join(cls.workdir, "build.bat")
        with open(bat, "w") as f:
            f.write(
                "@echo off\n"
                f'call "{VCVARS}" >nul\n'
                f'cd /d "{cls.workdir}"\n'
                "cl /nologo /EHsc /std:c++20 /W3 /O1 "
                f'/I "{CORE}" /Fe"{cls.exe}" '
                f'"{TESTS / "lists_floor_probe.cc"}" "{LISTS / "list_versions.cc"}"\n'
            )
        done = subprocess.run(
            ["cmd", "/c", bat], capture_output=True, text=True, timeout=300
        )
        if done.returncode != 0 or not os.path.exists(cls.exe):
            raise AssertionError("probe did not build:\n" + done.stdout + done.stderr)

    def ask(self, question):
        done = subprocess.run(
            [self.exe],
            input=question + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()[0]

    def use(self, shipped, downloaded):
        """Which copy is used; each is (file time, version), "-" for none."""
        return self.ask("use {} {} {} {}".format(*shipped, *downloaded))

    def test_the_browser_and_the_tools_count_days_alike(self):
        for day in (
            datetime.date(2026, 1, 2),
            datetime.date(2026, 12, 1),
            datetime.date(2028, 2, 29),
            datetime.date(2031, 7, 4),
        ):
            midnight = datetime.datetime.combine(day, datetime.time(), datetime.UTC)
            start = int(midnight.timestamp())
            version = gf.version_for(day)
            self.assertEqual(self.ask(f"today {start}"), str(version))
            self.assertEqual(self.ask(f"today {start + 86399}"), str(version))
            self.assertEqual(self.ask(f"start {version}"), str(start))

    def test_a_clock_before_the_count_began(self):
        self.assertEqual(self.ask("today 1767225599"), "-1")  # 2025-12-31 23:59:59
        self.assertEqual(self.ask("today 0"), "-20454")
        self.assertEqual(self.ask("today -1"), "-20455")

    def test_the_shipped_lists_win_over_an_older_download(self):
        # Whatever the file times say: the download is always the later file.
        self.assertEqual(self.use((100, 334), (900, 329)), "shipped")
        self.assertEqual(self.use((900, 334), (100, 329)), "shipped")

    def test_a_newer_download_wins_over_the_shipped_lists(self):
        self.assertEqual(self.use((100, 334), (900, 335)), "downloaded")
        # An unpacker that stamps files with the time it ran.
        self.assertEqual(self.use((900, 334), (100, 335)), "downloaded")

    def test_a_browser_update_with_newer_lists_wins_over_the_download(self):
        # Downloaded day N+1, then a browser that ships day N+2.
        self.assertEqual(self.use((100, 336), (900, 335)), "shipped")

    def test_the_same_day_is_the_shipped_copy(self):
        self.assertEqual(self.use((100, 334), (900, 334)), "shipped")

    def test_without_a_version_the_later_file_wins_as_before(self):
        for shipped, downloaded in (("-", 335), (334, "-"), ("-", "-")):
            with self.subTest(shipped=shipped, downloaded=downloaded):
                self.assertEqual(
                    self.use((100, shipped), (900, downloaded)), "downloaded"
                )
                self.assertEqual(self.use((900, shipped), (100, downloaded)), "shipped")
                self.assertEqual(self.use((500, shipped), (500, downloaded)), "shipped")

    def test_a_copy_that_is_not_there_is_never_used(self):
        self.assertEqual(self.use(("-", 334), (100, 1)), "downloaded")
        self.assertEqual(self.use((100, 1), ("-", 334)), "shipped")

    def test_which_versions_can_be_real(self):
        for version, today, real in (
            (DAY, DAY, "yes"),
            (1, DAY, "yes"),
            (0, DAY, "no"),
            (-5, DAY, "no"),
            # Up to a year ahead, for a clock that is behind.
            (DAY + 366, DAY, "yes"),
            (DAY + 367, DAY, "no"),
            (2147483647, DAY, "no"),
            # A clock set to 1970 knows of no version at all.
            (DAY, -20454, "no"),
            (2147483647, 2147483647, "yes"),
        ):
            with self.subTest(version=version, today=today):
                self.assertEqual(self.ask(f"real {version} {today}"), real)

    def days_old(self, written, version, today=DAY):
        """What the Protection page says at NOW about a shipped list with this
        file time and version, as ListAgeInDays in protection_ui.cc counts."""
        made = int(self.ask(f"made {int(written.timestamp())} {version} {today}"))
        return max(0, int(NOW.timestamp()) - made) // 86400

    def test_a_shipped_list_is_as_old_as_its_own_day(self):
        ago = datetime.timedelta
        # As Release 3 was packed: lists of that day in files 24 days old. By
        # the files, a browser installed the day it came out would say "Old".
        self.assertEqual(self.days_old(NOW - ago(days=24), DAY), 0)
        # And once it has been installed for a while, the same 24 days on.
        self.assertEqual(self.days_old(NOW - ago(days=44), DAY - 20), 20)
        # An unpacker that stamps files with the time it ran makes no list new.
        self.assertEqual(self.days_old(NOW, DAY - 40), 40)

    def test_a_shipped_list_with_no_usable_day_is_as_old_as_its_file(self):
        written = NOW - datetime.timedelta(days=24)
        self.assertEqual(self.days_old(written, "-"), 24)
        # A day still to come: this clock is behind, so it says nothing.
        self.assertEqual(self.days_old(written, DAY + 1), 24)

    def time_to_check(self, filters, scam, checked):
        """Days before NOW of each list and of the last check, None for none."""
        now = int(NOW.timestamp())
        times = ["-" if d is None else now - int(d * 86400) for d in (filters, scam)]
        times.append("-" if checked is None else now - int(checked * 86400))
        return self.ask("check {} {} {} {}".format(*times, now)) == "yes"

    def test_nothing_is_asked_for_while_the_lists_are_fresh(self):
        self.assertFalse(self.time_to_check(0, 0, None))
        self.assertFalse(self.time_to_check(6.9, 6.9, None))
        # The older of the two decides, and a missing one is the oldest.
        self.assertTrue(self.time_to_check(0, 7, None))
        self.assertTrue(self.time_to_check(7, 0, None))
        self.assertTrue(self.time_to_check(None, 0, None))
        self.assertTrue(self.time_to_check(0, None, None))

    def test_after_that_once_a_day(self):
        self.assertFalse(self.time_to_check(30, 30, 0))
        self.assertFalse(self.time_to_check(30, 30, 0.99))
        self.assertTrue(self.time_to_check(30, 30, 1))

    def test_a_clock_that_was_ahead_stops_nothing(self):
        # A check made while the clock said 2030 left a marker from 2030.
        self.assertTrue(self.time_to_check(30, 30, -1200))
        self.assertTrue(self.time_to_check(30, 30, -0.01))
        # Lists saved at such a time: one, the other, both.
        self.assertTrue(self.time_to_check(-1200, 30, None))
        self.assertTrue(self.time_to_check(30, -1200, None))
        self.assertTrue(self.time_to_check(-1200, -1200, None))
        self.assertTrue(self.time_to_check(-1200, 0, None))
        # The next check is dated right, so it is once a day again.
        self.assertFalse(self.time_to_check(-1200, -1200, 0.5))

    def test_an_older_bundle_does_not_take_back_a_newer_list(self):
        for held, offered, stays in (
            (340, 335, "yes"),  # easylist.txt of an update that was cut off
            (335, 335, "no"),  # the same version: a damaged file is fetched again
            (331, 335, "no"),
            (0, 335, "no"),
            ("-", 335, "no"),
            (DAY + 5000, 335, "no"),  # no real version, so it holds nothing up
        ):
            with self.subTest(held=held, offered=offered):
                self.assertEqual(self.ask(f"newer {held} {offered} {DAY}"), stays)

    def test_the_marker_is_read_by_whole_lines(self):
        self.assertEqual(self.ask(f"value {MARKER} version"), "331")
        self.assertEqual(self.ask(f"value {MARKER} outcome"), "content")
        self.assertEqual(self.ask(f"value {MARKER} sion"), "")
        self.assertEqual(self.ask(f"value {MARKER} list.txt"), "")
        self.assertEqual(self.ask(f"value {MARKER} easylist"), "")
        self.assertEqual(self.ask("value version=7 version"), "7")
        self.assertEqual(self.ask("value - version"), "")

    def test_each_downloaded_list_has_its_own_version(self):
        self.assertEqual(self.ask(f"downloaded {MARKER} easylist.txt"), "340")
        self.assertEqual(self.ask(f"downloaded {MARKER} ubo.txt"), "331")
        # A list with no line of its own came with the last whole bundle.
        self.assertEqual(self.ask(f"downloaded {MARKER} cookies.txt"), "331")
        self.assertEqual(self.ask(f"downloaded {OLD_MARKER} easylist.txt"), "340")

    def test_lists_of_an_update_that_never_finished_are_the_oldest(self):
        marker = "version=0|degraded=0|outcome=network|"
        self.assertEqual(self.ask(f"downloaded {marker} easylist.txt"), "0")
        self.assertEqual(self.use((100, 334), (900, 0)), "shipped")

    def test_a_marker_that_says_nothing(self):
        # None, or an empty one: unknown, so the file times decide.
        self.assertEqual(self.ask("downloaded - easylist.txt"), "-")
        self.assertEqual(self.ask("downloaded | easylist.txt"), "-")
        for bad in ("version=abc|", "version=-4|", "version=99999999999|", "x|"):
            self.assertEqual(self.ask(f"downloaded {bad} easylist.txt"), "0", bad)


class Wiring(unittest.TestCase):
    """How list_paths.cc and list_updater.cc use the rules."""

    def setUp(self):
        self.paths = read(LISTS / "list_paths.cc")
        self.updater = read(LISTS / "list_updater.cc")

    def test_every_kind_of_list_is_chosen_the_same_way(self):
        self.assertNotIn("NewestOf", self.paths)
        for body in (
            "return CopyToUse(ListFileName(kind));",
            'return CopyToUse(base::StrCat({kRegionalPath, id, ".txt"}));',
            "return CopyToUse(base::StrCat({kRegionalPath, kRegionalIndexFile}));",
        ):
            self.assertEqual(self.paths.count(body), 1, body)
        self.assertEqual(self.paths.count("UseDownloadedCopy("), 1)

    def test_the_smoke_asks_about_every_kind_of_list(self):
        # smoke_lists.py asks the browser which copy it uses of each of these.
        known = set(
            re.findall(r'^constexpr char k\w+File\[\] = "([^"]+)";', self.paths, re.M)
        )
        # Never downloaded, and one that has another name in a bundle.
        known -= {"resources.json", "sources.json", "index.json"}
        self.assertIn("easylist.txt", known)
        regional = {n for n in smoke_lists.DOWNLOADABLE if n.startswith("regional-")}
        self.assertEqual(regional, {"regional-index.json", "regional-de.txt"})
        self.assertEqual(set(smoke_lists.DOWNLOADABLE), known | regional)

    def test_a_shipped_version_has_to_be_a_real_one(self):
        # Otherwise one wrong number in a package blocks updates for ever.
        self.assertEqual(self.paths.count('FindInt("version")'), 1)
        self.assertIn("IsRealListVersion(*version, today) ? version", self.paths)

    def test_a_manifest_must_be_newer_than_the_shipped_lists(self):
        body = self.updater.split("void ListUpdater::ApplyManifest() {", 1)[1]
        body = body.split("\nvoid ListUpdater::", 1)[0]
        applied = body.index("if (*version <= local_.version) {")
        shipped = body.index("if (*version <= local_.shipped_version) {")
        real = body.index("if (!IsRealListVersion(")
        taken = body.index("version_ = *version;")
        self.assertTrue(applied < shipped < real < taken)
        # The signature is checked before any of it.
        self.assertIn(
            "if (!body || !ManifestIsSigned(manifest_, *body)) {", self.updater
        )
        self.assertEqual(self.updater.count("ApplyManifest();"), 1)

    def test_a_refused_manifest_does_not_raise_the_version_on_record(self):
        # The marker keeps the version of the bundle applied, never the
        # shipped one, so it still says what the downloaded files are.
        self.assertIn("all_saved_ ? version_ : local_.version,", self.updater)
        self.assertNotIn("local_.version = local_.shipped_version", self.updater)

    def test_when_to_look_never_comes_sooner_than_it_did(self):
        body = self.paths.split("base::Time GetListFreshAt(", 1)[1].split("\n}\n", 1)[0]
        # The later of the two file times, as it always was, and later still
        # when the shipped lists' own day says so.
        self.assertIn(
            "return std::max({shipped_at, GetListMadeAt(shipped, shipped_at),\n"
            "                   GetWrittenAt(GetDownloadedListPath(kind))});",
            body,
        )
        self.assertEqual(self.updater.count("GetListFreshAt(ListKind::"), 2)
        self.assertEqual(self.updater.count("!IsTimeToCheck("), 1)

    def test_a_newer_list_is_skipped_before_it_is_wanted(self):
        body = self.updater.split("void ListUpdater::ApplyManifest() {", 1)[1]
        self.assertLess(
            body.index("HoldsNewerCopy(held->second, version_, today)"),
            body.index("wanted_.push_back("),
        )

    def test_the_page_says_how_old_the_lists_are_by_the_same_day(self):
        # Asked about the copy that was loaded, where it is loaded, and the
        # answer is what list_time() gives the Protection page. By the file
        # time alone a fresh install would say "Old" until a newer bundle is
        # published, now that an older one is no longer downloaded.
        for name, made_at in (
            ("adblock/adblock_service.cc", "made_at, GetListMadeAt(path, "),
            (
                "scam/scam_service.cc",
                "made_at = GetListMadeAt(path, info.last_modified);",
            ),
        ):
            with self.subTest(name):
                service = read(LISTS.parent / name)
                self.assertEqual(service.count(made_at), 1)
                self.assertEqual(service.count("list_time_ = made_at;"), 1)
                body = service.split("::list_time() const {", 1)[1].split("\n}\n", 1)[0]
                self.assertIn("return list_time_;", body)
        body = self.paths.split("base::Time GetListMadeAt(", 1)[1].split("\n}\n", 1)[0]
        # Only a shipped copy has a day in sources.json.
        self.assertIn("!shipped_dir.AppendRelativePath(path, &relative)", body)
        self.assertIn("ShippedListMadeAt(", body)

    def test_the_rules_are_built_into_the_browser(self):
        gn = read(LISTS / "BUILD.gn")
        self.assertIn('"list_versions.cc"', gn)
        self.assertIn('"list_versions.h"', gn)


class StagedLists(unittest.TestCase):
    """The tools that put the lists into a build write their versions, and a
    package without them is refused."""

    @classmethod
    def setUpClass(cls):
        test_ubo_lists.setUpModule()
        cls.addClassCleanup(test_ubo_lists.tearDownModule)

    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="lists-floor-", dir=os.environ.get("TMP"))
        self.addCleanup(shutil.rmtree, self.out, ignore_errors=True)
        self.sources = os.path.join(self.out, "boring", "sources.json")

    def stage_filters(self, now=NOW, extra=()):
        fetch = test_ubo_lists.stub(test_ubo_lists.all_answers())
        with contextlib.redirect_stdout(io.StringIO()):
            code = gf.main(["--out", self.out, *extra], fetch=fetch, now=now)
        self.assertEqual(code, 0)

    def stage_scam(self, now=NOW):
        text = "\n".join(
            [
                get_scamlist.HEADER,
                "a.scam.invalid",
                get_scamlist.TEST_MARKER,
                "x.invalid",
            ]
        )
        status = gf.SourceStatus("cert-polska", "https://x.invalid/", 200, 30, 1, True)
        built = gf.BuildResult(text=text + "\n", entries=1, sources=[status])
        with (
            mock.patch.object(get_scamlist, "build_scam_list", lambda: built),
            mock.patch.object(get_scamlist, "utc_stamp", lambda _: gf.utc_stamp(now)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(get_scamlist.main(["--out", self.out]), 0)

    def entries(self):
        with open(self.sources, encoding="utf-8") as f:
            return json.load(f)["lists"]

    def files(self):
        """Every list in boring that an update can replace, as sources.json
        names it."""
        base = Path(self.out, "boring")
        names = [p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()]
        return sorted(
            n for n in names if check_package.is_updatable_list("boring/" + n)
        )

    def check(self, today=None):
        """What check_package says about the folder: its list problems."""
        report = check_package.Report()
        base = Path(self.out)
        names = [p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()]
        check_package.check_list_versions(
            names,
            lambda name: (base / name).read_bytes(),
            report,
            "t",
            today=today or NOW.date(),
        )
        return report.problems

    def edit(self, change):
        with open(self.sources, encoding="utf-8") as f:
            manifest = json.load(f)
        change(manifest)
        with open(self.sources, "w", encoding="utf-8") as f:
            json.dump(manifest, f)

    def test_every_list_gets_the_day_it_was_fetched(self):
        self.stage_filters()
        self.stage_scam()
        files = self.files()
        self.assertEqual(len(files), 6 + len(gf.REGIONAL) + 1)
        self.assertIn("regional/index.json", files)
        entries = self.entries()
        for name in files:
            self.assertEqual(entries[name]["version"], DAY, name)
        self.assertEqual(self.check(), [])

    def test_the_two_tools_keep_each_others_entries(self):
        self.stage_scam(now=NOW - datetime.timedelta(days=3))
        self.stage_filters()
        entries = self.entries()
        self.assertEqual(entries["scamlist.txt"]["version"], DAY - 3)
        self.assertEqual(entries["easylist.txt"]["version"], DAY)
        self.stage_scam()
        self.assertEqual(self.entries()["scamlist.txt"]["version"], DAY)
        self.assertEqual(self.entries()["easylist.txt"]["version"], DAY)
        self.assertEqual(self.check(), [])

    def test_lists_left_alone_keep_their_own_day(self):
        self.stage_filters(now=NOW - datetime.timedelta(days=10))
        self.stage_filters(extra=["--no-regional"])
        entries = self.entries()
        self.assertEqual(entries["ubo.txt"]["version"], DAY)
        self.assertEqual(entries["regional/de.txt"]["version"], DAY - 10)
        self.assertEqual(entries["regional/index.json"]["version"], DAY - 10)

    def test_a_published_bundle_has_the_same_number(self):
        self.assertEqual(publish_lists.version_for(NOW.date()), DAY)
        self.assertEqual(gf.version_fetched(gf.utc_stamp(NOW)), DAY)

    def test_a_package_with_no_version_is_refused(self):
        # What the lists of Release 3 look like.
        self.stage_filters()
        self.stage_scam()

        def strip(manifest):
            for entry in manifest["lists"].values():
                del entry["version"]

        self.edit(strip)
        problems = self.check()
        self.assertEqual(len(problems), len(self.files()))
        self.assertTrue(all("has no version" in p for p in problems), problems)

    def test_staging_only_one_kind_is_refused(self):
        self.stage_filters()
        base = Path(self.out, "boring")
        (base / "scamlist.txt").write_text("a.scam.invalid\n", encoding="utf-8")
        problems = self.check()
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("boring/scamlist.txt has no version", problems[0])
        self.assertIn("tools/get_scamlist.py", problems[0])

    def test_a_list_replaced_by_hand_is_refused(self):
        self.stage_filters()
        self.stage_scam()
        with open(os.path.join(self.out, "boring", "ubo.txt"), "ab") as f:
            f.write(b"||added.invalid^\n")
        problems = self.check()
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("boring/ubo.txt is not the file", problems[0])

    def test_a_version_that_is_not_the_day_is_refused(self):
        self.stage_filters()
        self.stage_scam()
        for version in (DAY + 1, DAY - 1, 0, str(DAY), True, None):
            with self.subTest(version=version):

                def change(manifest, version=version):
                    manifest["lists"]["easylist.txt"]["version"] = version

                self.edit(change)
                self.assertEqual(len(self.check()), 1)

    def test_lists_from_a_wrong_clock_are_refused(self):
        # Every browser would hold back real updates until that day.
        self.stage_filters(now=NOW + datetime.timedelta(days=400))
        problems = self.check()
        self.assertEqual(len(problems), len(self.files()))
        self.assertIn(f"today is day {DAY}", problems[0])

    def test_a_broken_sources_file_is_refused(self):
        self.stage_filters()
        for text in ("{", "[]", '{"lists": []}', "{}"):
            with self.subTest(text=text):
                with open(self.sources, "w", encoding="utf-8") as f:
                    f.write(text)
                problems = self.check()
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("does not parse", problems[0])

    def test_the_folder_and_the_zip_are_both_checked(self):
        """check_dir and check_contents_zip call it, and a missing file fails."""
        self.stage_filters()
        self.stage_scam()
        os.utime(self.sources)
        with open(os.path.join(self.out, "boring", "cookies.txt"), "ab") as f:
            f.write(b"||added.invalid^\n")
        archive = os.path.join(self.out, "x_157.0.0.1_windows_x64.zip")
        with zipfile.ZipFile(archive, "w") as z:
            for path in Path(self.out, "boring").rglob("*"):
                if path.is_file():
                    z.write(path, "top/" + path.relative_to(self.out).as_posix())
            z.writestr("top/chrome.dll", b"")
        for run in (
            lambda r: check_package.check_dir(self.out, r),
            lambda r: check_package.check_contents_zip(archive, r),
        ):
            report = check_package.Report()
            run(report)
            wanted = [p for p in report.problems if "is not the file" in p]
            self.assertEqual(len(wanted), 1, report.problems)
            self.assertIn("boring/cookies.txt", wanted[0])
        self.assertIn("boring/sources.json", check_package.REQUIRED_PROTECTION)

    def test_the_package_lists_carry_the_file(self):
        patch = read(patch_file("package-boring-files.patch"))
        self.assertIn(r"+boring\sources.json: %(VersionDir)s\boring" + "\\", patch)
        self.assertIn("+    'filename': 'boring/sources.json',", patch)

    def test_what_a_tool_writes_is_what_the_browser_reads(self):
        """The names in sources.json are the paths list_paths.cc asks for."""
        self.stage_filters()
        self.stage_scam()
        entries = self.entries()
        header = read(LISTS / "list_paths.cc")
        for name in ("easylist.txt", "scamlist.txt", "ubo.txt", "cookies.txt"):
            self.assertIn(f'"{name}"', header)
            self.assertIn(name, entries)
        self.assertIn('constexpr char kRegionalPath[] = "regional/";', header)
        self.assertIn('constexpr char kSourcesFile[] = "sources.json";', header)
        digest = hashlib.sha256(
            Path(self.out, "boring", "scamlist.txt").read_bytes()
        ).hexdigest()
        self.assertEqual(entries["scamlist.txt"]["sha256"], digest)


if __name__ == "__main__":
    unittest.main()
