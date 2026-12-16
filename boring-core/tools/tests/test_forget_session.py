#!/usr/bin/env python3
"""Forget this session takes the saved tabs off the disk before it opens its
window (LEDGER-r4 item 17), checked without a browser: the order of the
steps, what the two patches change, and the byte reading smoke_forget.py
judges the files by. The browser itself is smoke_forget.py's job.

Usage:
  python -m unittest boring-core/tools/tests/test_forget_session.py -v
"""

import contextlib
import ctypes
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

CORE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CORE / "tools"))
sys.path.insert(0, str(CORE / "tools" / "tests"))

from newest_set import patch as patch_file  # noqa: E402

FORGET = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_forget.cc"
)
PATCHES = CORE / "patches"
FILES = patch_file("forget-files.patch")
GROUPS = patch_file("forget-saved-groups.patch")


def read(path):
    return path.read_text(encoding="utf-8")


def body(text, signature):
    """One function, from its signature to the line that closes it."""
    part = text.split(signature, 1)[1]
    indent = re.search(r"(^|\n)( *)$", text.split(signature, 1)[0]).group(2)
    return part.split("\n" + indent + "}\n", 1)[0]


def added(patch, path):
    """The lines a patch adds to one file."""
    part = patch.split(f"diff --git a/{path} b/{path}\n", 1)[1]
    part = part.split("\ndiff --git ", 1)[0]
    return "\n".join(
        ln[1:] for ln in part.splitlines() if ln[:1] == "+" and ln[:3] != "+++"
    )


class StepsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = read(FORGET)

    def test_the_saved_tabs_go_before_the_data_and_again_after_it(self):
        wait = body(self.cc, "void WaitForWindows(int checks_left) {")
        self.assertLess(
            wait.index("OpenWindows(profile_) > 0) {"),
            wait.index("DeleteSavedTabsThen"),
        )
        self.assertIn("job->RemoveData()", wait.split("DeleteSavedTabsThen", 1)[1])
        removed = body(self.cc, "void OnRemoved() {")
        self.assertIn("DeleteSavedTabsThen(", removed)
        self.assertIn("&SessionJob::OpenWindow", removed)

    def test_the_window_opens_only_after_the_files_are_dealt_with(self):
        self.assertEqual(self.cc.count("chrome::NewEmptyWindow("), 1)
        window = body(self.cc, "void OpenWindow(bool deleted) {")
        self.assertIn("chrome::NewEmptyWindow(", window)
        # Reached only from the last deletion, never called directly.
        self.assertEqual(self.cc.count("OpenWindow("), 1)
        self.assertEqual(self.cc.count("&SessionJob::OpenWindow"), 1)

    def test_a_failure_is_logged_and_never_claimed(self):
        window = body(self.cc, "void OpenWindow(bool deleted) {")
        self.assertIn("if (!deleted) {\n      LOG(ERROR)", window)
        # Taking too long is a failure, not a success.
        then = body(
            self.cc, "void DeleteSavedTabsThen(base::OnceCallback<void(bool)> next) {"
        )
        self.assertIn("base::Unretained(this), false)", then)
        self.assertIn("kDeleteTimeout", then)
        # One answer that is not a yes makes the whole a no.
        delete = body(self.cc, "void DeleteSavedTabs(")
        self.assertIn("std::ranges::find(all, false) == all.end()", delete)

    def test_every_store_of_tabs_is_asked(self):
        delete = body(self.cc, "void DeleteSavedTabs(")
        for call in (
            "session_service->DeleteAllButCurrentFiles(deleted)",
            "app_service->DeleteAllButCurrentFiles(deleted)",
            "tab_restore->ClearEntriesAndFiles(deleted)",
            "store->EraseDeletedData(deleted)",
        ):
            self.assertIn(call, delete)
        # As many answers as the barrier waits for, with or without a service.
        wanted = int(re.search(r"BarrierCallback<bool>\(\s*(\d+),", delete).group(1))
        self.assertEqual(wanted, 4)
        self.assertEqual(delete.count("deleted.Run(true);"), wanted)
        # The groups are changed before their files are rewritten.
        self.assertLess(
            delete.index("ForgetSavedGroups(profile);"),
            delete.index("EraseDeletedData"),
        )

    def test_one_run_at_a_time_for_a_profile(self):
        run = body(self.cc, "static void Run(Profile* profile) {")
        self.assertIn("if (profile->GetUserData(&kSessionJobKey)) {", run)
        self.assertEqual(self.cc.count("new SessionJob("), 1)
        self.assertIn("SetUserData(&kSessionJobKey", self.cc)
        self.assertIn(
            "~SessionJob() { profile_->RemoveUserData(&kSessionJobKey); }", self.cc
        )

    def test_groups_from_before_keep_their_tabs_and_addresses(self):
        groups = body(self.cc, "void ForgetSavedGroups(Profile* profile) {")
        self.assertIn(
            "std::ranges::all_of(group.saved_tabs(), &IsTabOfThisSession)", groups
        )
        self.assertIn("tab.SetURL(tab.loaded_url());", groups)
        self.assertIn("tab.SetTitle(tab.loaded_title());", groups)
        # A group that is open in a window is never touched.
        self.assertIn("!group.local_group_id()", body(self.cc, "bool IsClosedGroup("))

    def test_a_group_put_back_goes_to_the_place_it_had(self):
        # Adding a pinned group sorts it by number and then by time, and taking
        # one out renumbers the others and makes them newer, so AddGroup alone
        # puts it behind the next one.
        groups = body(self.cc, "void ForgetSavedGroups(Profile* profile) {")
        steps = [
            "service->RemoveGroup(group.saved_guid());\n    service->AddGroup(group);",
            "if (!group.is_pinned()) {\n      continue;",
            "if (i > 0) {",
            "service->ReorderGroupAfter(group.saved_guid(),",
            "groups[i - 1].saved_guid());",
            "} else if (groups.size() > 1) {",
            "service->ReorderGroupBefore(group.saved_guid(), groups[1].saved_guid());",
        ]
        at = [groups.index(step) for step in steps]
        self.assertEqual(at, sorted(at))
        # A group that was moved away has no id for its neighbour to ask for.
        self.assertNotIn("std::move(group)", groups)

    def test_the_question_says_so_in_plain_words(self):
        text = "".join(
            re.findall(r'u"([^"]*)"', self.cc.split("ui::DialogModelLabel(", 1)[1])[:5]
        )
        self.assertIn("tab groups", text)
        self.assertIn("from this session", text)
        for word in ("Chrome", "Chromium", "â€”", "â€“"):
            self.assertNotIn(word, text)


class PatchesTest(unittest.TestCase):
    def test_in_the_series_after_the_command(self):
        names = read(PATCHES / "series").split()
        for name in ("forget-files.patch", "forget-saved-groups.patch"):
            self.assertEqual(names.count(name), 1)
            self.assertGreater(names.index(name), names.index("forget-session.patch"))

    def test_every_file_says_whose_change_it_is(self):
        for path in (FILES, GROUPS):
            for part in read(path).split("diff --git ")[1:]:
                plus = [ln for ln in part.splitlines() if ln.startswith("+")]
                self.assertTrue(
                    any("boring:" in ln for ln in plus), part.splitlines()[0]
                )

    def test_the_file_being_written_is_the_only_one_spared(self):
        backend = added(
            read(FILES), "components/sessions/core/command_storage_backend.cc"
        )
        self.assertIn(
            "if (open_file_ && session.path == open_file_->path) {\n      continue;",
            backend,
        )
        # What could not be deleted is the answer, and no path is kept that is
        # deleted: a later write checks the ones it has.
        self.assertIn("deleted_all &= base::DeleteFile(session.path);", backend)
        self.assertIn("return deleted_all;", backend)
        self.assertIn("second_to_last_path_with_valid_marker_.reset();", backend)

    def test_the_encrypted_copies_go_too_and_wait_for_their_key(self):
        manager = added(
            read(FILES), "components/sessions/core/command_storage_manager.cc"
        )
        self.assertIn("encrypted ? 2 : 1,", manager)
        self.assertIn("if (!encrypted_backend_) {\n    pending_encrypted_ops_", manager)

    def test_the_list_starts_a_new_file_before_the_old_ones_go(self):
        service = added(
            read(FILES), "components/sessions/core/tab_restore_service_impl.cc"
        )
        order = [
            service.index(step)
            for step in (
                "ClearEntries();",
                "manager->Save();",
                "manager->DeleteAllButCurrentFiles(",
            )
        ]
        self.assertEqual(order, sorted(order))

    def test_a_removed_group_takes_its_tabs_from_the_store(self):
        bridge = added(
            read(GROUPS),
            "components/saved_tab_groups/internal/saved_tab_group_sync_bridge.cc",
        )
        self.assertIn("if (!change_processor()->IsTrackingMetadata()) {", bridge)
        self.assertIn("RemoveEntitySpecific(tab.saved_tab_guid()", bridge)
        self.assertIn("tabs.back().RememberAsLoaded();", bridge)

    def test_the_store_is_compacted_twice(self):
        # Once leaves the deleted values in the last table (measured on this
        # LevelDB); the second time has a table over all of it to merge.
        backend = added(
            read(GROUPS), "components/sync/model/data_type_store_backend.cc"
        )
        self.assertEqual(backend.count("db_->CompactRange(nullptr, nullptr);"), 2)
        first, second = backend.split("db_->CompactRange(nullptr, nullptr);")[:2]
        self.assertNotIn("ends.Delete", first)
        self.assertEqual(second.count("ends.Delete("), 2)

    def test_nothing_new_talks_to_the_network(self):
        for path in (FILES, GROUPS):
            plus = [ln for ln in read(path).splitlines() if ln.startswith("+")]
            for word in ("http", "URLLoader", "SimpleURLLoader", "UmaHistogram"):
                self.assertNotIn(word, "\n".join(plus))


@unittest.skipUnless(sys.platform == "win32", "smoke_forget drives Windows")
class ReadingTheFilesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import smoke_forget

        cls.smoke = smoke_forget

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.profile = Path(self.tmp.name)
        for folder in self.smoke.TAB_FOLDERS:
            (self.profile / folder).mkdir(parents=True)

    def put(self, name, data):
        (self.profile / name).write_bytes(data)

    def test_a_word_is_found_as_utf_8_and_as_utf_16(self):
        self.put("Sessions/Tabs_1", b"\x01\x02http://x/word1\x00")
        self.put("Sessions/Tabs_2", b"\x07" + "a word2 title".encode("utf-16-le"))
        self.put("Sessions/Session_3", b"nothing")
        self.put("Sync Data/LevelDB/000003.log", b"...word1...")
        held, refused, names = self.smoke.look_on_disk(
            self.profile, ["word1", "word2", "word3"]
        )
        self.assertEqual(
            held,
            {
                "Sessions/Tabs_1": ["word1"],
                "Sessions/Tabs_2": ["word2"],
                self.smoke.GROUPS_FOLDER + "/000003.log": ["word1"],
            },
        )
        self.assertEqual(refused, [])
        self.assertEqual(len(names), 4)

    def test_a_file_that_is_kept_closed_is_named_not_passed_over(self):
        self.put("Sessions/Tabs_5", b"word1")
        create = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
        create.restype = ctypes.c_void_p
        # GENERIC_WRITE, no sharing, OPEN_EXISTING: how the browser holds the
        # file it writes.
        handle = create(
            str(self.profile / "Sessions" / "Tabs_5"), 0x40000000, 0, None, 3, 0, None
        )
        self.assertNotEqual(handle, ctypes.c_void_p(-1).value)
        try:
            held, refused, _ = self.smoke.look_on_disk(self.profile, ["word1"])
        finally:
            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
        self.assertEqual((held, refused), ({}, ["Sessions/Tabs_5"]))
        held, refused, _ = self.smoke.look_on_disk(self.profile, ["word1"])
        self.assertEqual((held, refused), ({"Sessions/Tabs_5": ["word1"]}, []))

    def test_the_groups_are_read_as_what_they_say(self):
        from test_leveldb_text import PAGES, TABLE

        words = [p.decode() for p in PAGES]
        self.put("Sync Data/LevelDB/000013.ldb", TABLE)
        self.put("Sync Data/LevelDB/000015.ldb", b"half a table")
        held, refused, _ = self.smoke.look_on_disk(self.profile, words)
        self.assertEqual(held, {self.smoke.GROUPS_FOLDER + "/000013.ldb": words})
        self.assertEqual(refused, [self.smoke.GROUPS_FOLDER + "/000015.ldb"])

    def test_only_the_newest_of_each_kind_may_be_closed_to_us(self):
        names = [
            "Sessions/Tabs_9",
            "Sessions/Tabs_10",
            "Sessions/Session_7",
            "Sessions_Encrypted/Tabs_3",
            "Sessions_Encrypted/Tabs_4",
            "Sessions/Apps_1",
            "Sync Data/LevelDB/000003.log",
            "Sessions/Tabs_x",
        ]
        self.assertEqual(
            self.smoke.not_being_written(names),
            [
                "Sessions/Tabs_9",
                "Sessions_Encrypted/Tabs_3",
                "Sync Data/LevelDB/000003.log",
                "Sessions/Tabs_x",
            ],
        )

    def answer(self, closes):
        """answer() on a dialog that does or does not take the press: what it
        said, and the steps in order."""
        steps = []
        sm = self.smoke

        def patch(target, name, with_this):
            patcher = mock.patch.object(target, name, with_this)
            patcher.start()
            self.addCleanup(patcher.stop)

        patch(sm.time, "sleep", lambda s: steps.append(("wait", s)))
        patch(sm, "press", lambda hwnd, name: steps.append(("press", hwnd, name)))
        patch(sm, "poll", lambda fn, timeout: fn())
        patch(sm, "user32", SimpleNamespace(IsWindowVisible=lambda hwnd: not closes))
        return sm.answer(7, "Forget"), steps

    def test_a_dialog_is_pressed_once_and_not_before_it_listens(self):
        double_click = ctypes.windll.user32.GetDoubleClickTime() / 1000
        self.assertGreater(self.smoke.DIALOG_LISTENS_AFTER, double_click)
        took, steps = self.answer(closes=True)
        self.assertIs(took, True)
        self.assertEqual(
            steps, [("wait", self.smoke.DIALOG_LISTENS_AFTER), ("press", 7, "Forget")]
        )

    def test_a_press_the_dialog_drops_is_said_and_not_repeated(self):
        took, steps = self.answer(closes=False)
        self.assertIs(took, False)
        self.assertEqual([s[0] for s in steps], ["wait", "press"])

    def test_every_press_on_the_question_is_checked(self):
        source = read(CORE / "tools" / "smoke_forget.py")
        self.assertNotIn('press(dialog, "Forget")', source)
        self.assertEqual(source.count('bool(dialog) and answer(dialog, "Forget")'), 2)

    def test_the_groups_on_the_bar_are_read_from_left_to_right(self):
        names = [
            "New tab",
            # The heading of an open group among the tabs.
            "Used group - Forget test beta 1 - Expanded",
            # The bar leaves room for a word about sharing.
            " Own group - Closed",
            " Used group - Opened",
            " A group - b group - Closed",
            "Tab groups",
        ]
        self.assertEqual(
            self.smoke.groups_on_bar(names),
            [("Own", "Closed"), ("Used", "Opened"), ("A group - b", "Closed")],
        )

    def test_the_order_is_checked_where_it_can_go_wrong(self):
        # With one earlier group, or with only the last one used, there is
        # nothing it could land behind.
        self.assertGreater(len(self.smoke.EARLIER_GROUPS), 2)
        self.assertEqual(self.smoke.EARLIER_GROUPS[0], self.smoke.USED)
        source = read(CORE / "tools" / "smoke_forget.py")
        disk = source.split("def check_disk(", 1)[1].split("\ndef main(", 1)[0]
        self.assertIn("order[-1] != USED", disk)
        # Once with the browser still running, once after the next start.
        self.assertEqual(disk.count("bool(order) and now == order"), 2)

    def test_the_files_are_read_before_anything_is_waited_for(self):
        source = read(CORE / "tools" / "smoke_forget.py")
        part = source.split("# The window is how Forget says it is done", 1)[1]
        before = part.split("look_on_disk(", 1)[0]
        self.assertNotIn("sleep", before)
        # And again with the browser closed, when the last of them can be.
        self.assertIn("close(proc, cdp)", part.split("disk: after it quit", 1)[0])


@unittest.skipUnless(sys.platform == "win32", "smoke_forget drives Windows")
class MenuRowTest(unittest.TestCase):
    """press_menu_row: a menu that shut before its row took the press is
    opened again, a few times; anything else that goes wrong fails at once."""

    MENU = [
        "New tab Ctrl+T",
        "New Incognito window Ctrl+Shift+N",
        "Forget this session",
    ]

    @classmethod
    def setUpClass(cls):
        import smoke_forget

        cls.smoke = smoke_forget

    def tries(self, shown, visible=True, refuse=False):
        """`shown` is what each press of the menu button leaves open: None for
        no menu, else the menu's names. press_menu_row's answer, the presses
        in order and what it printed."""
        sm = self.smoke
        steps = []
        shown = iter(shown)
        now = {}

        class FakeWindow:
            def __init__(self, hwnd):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def press(self, wanted):
                self.assert_button(wanted)
                steps.append("button")
                now["names"] = next(shown)
                return "expand"

            def names(self):
                return []

        FakeWindow.assert_button = staticmethod(
            lambda wanted: self.assertTrue(wanted("Boring Browser"))
        )

        def press(hwnd, name):
            steps.append(("row", hwnd, name))
            if refuse:
                raise OSError("the element is not available")

        def patch(name, with_this):
            patcher = mock.patch.object(sm, name, with_this)
            patcher.start()
            self.addCleanup(patcher.stop)

        patch("Window", FakeWindow)
        patch("press", press)
        patch("poll", lambda fn, timeout=10.0, step=0.25: fn())
        patch(
            "seen_menu",
            lambda b, frame: (
                (5, now["names"]) if now.get("names") is not None else None
            ),
        )
        patch("names_of", lambda hwnd: now.get("names") or [])
        patch("user32", SimpleNamespace(IsWindowVisible=lambda hwnd: visible))
        patch("foreground_is_ours", lambda pid: (False, "a title not to print"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            menu = sm.press_menu_row(SimpleNamespace(proc=SimpleNamespace(pid=1)), 9)
        return menu, steps, out.getvalue()

    def test_a_menu_that_shut_is_opened_again(self):
        menu, steps, said = self.tries([None, None, self.MENU])
        self.assertEqual(menu, 5)
        self.assertEqual(
            steps, ["button", "button", "button", ("row", 5, "Forget this session")]
        )
        self.assertIn("try 1 of 4: no menu was open; in front: another program", said)
        self.assertIn("try 2 of 4", said)
        self.assertNotIn("a title not to print", said)

    def test_the_tries_end(self):
        menu, steps, said = self.tries([None] * self.smoke.MENU_TRIES)
        self.assertIsNone(menu)
        self.assertEqual(steps, ["button"] * self.smoke.MENU_TRIES)

    def test_an_open_menu_without_the_row_fails_at_once(self):
        menu, steps, said = self.tries([self.MENU[:2], self.MENU])
        self.assertIsNone(menu)
        self.assertEqual(steps, ["button"])
        self.assertIn("open without Forget this session", said)

    def test_a_row_an_open_menu_refuses_fails_at_once(self):
        menu, steps, said = self.tries([self.MENU, self.MENU], refuse=True)
        self.assertIsNone(menu)
        self.assertEqual(steps, ["button", ("row", 5, "Forget this session")])
        self.assertIn("refused the press", said)

    def test_a_menu_that_shut_as_its_row_was_pressed_is_opened_again(self):
        tries = self.smoke.MENU_TRIES
        menu, steps, said = self.tries([self.MENU] * tries, visible=False, refuse=True)
        self.assertIsNone(menu)
        self.assertEqual(steps, ["button", ("row", 5, "Forget this session")] * tries)
        self.assertEqual(said.count("it shut as its row was pressed"), tries)


if __name__ == "__main__":
    unittest.main()
