#!/usr/bin/env python3
"""The main menu refresh (design/v9-menu, mockup A) keeps every command.

Reads the newest app-menu-refresh.patch, the views in
chromium_src/.../boring/boring_app_menu.cc and the tree's app_menu_model.cc
(newest_set.TREE), patched or not: the patch is
applied to, or undone from, a scratch copy, so the commands before and
after it are compared whenever a tree is here.

Usage:
  python -m unittest boring-core/tools/tests/test_app_menu_refresh.py -v
"""

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from newest_set import TREE
from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
REPO = CORE.parent
TOOLS = CORE / "tools"
PATCH = patch_file("app-menu-refresh.patch")
SERIES = CORE / "patches" / "series"
VIEWS = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_app_menu.cc"
)
MIXER = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "color"
    / "boring_color_mixer.cc"
)
MOCK = REPO / "design" / "v12-compiled" / "canvas-source" / "Window.dc.html"
SRC = TREE
MODEL_PATH = "chrome/browser/ui/toolbar/app_menu_model.cc"
MODEL = SRC / MODEL_PATH
MENU_CONTROLLER = SRC / "ui/views/controls/menu/menu_controller.cc"
# The files the patch changes. Submenu models live in app_menu_model.cc or
# files of their own that are not here, so the patch cannot drop a row
# inside a submenu unless app_menu_model.cc changes outside Build().
PATCHED_FILES = {
    "chrome/browser/ui/toolbar/app_menu_model.h",
    MODEL_PATH,
    "chrome/browser/ui/views/toolbar/app_menu.h",
    "chrome/browser/ui/views/toolbar/app_menu.cc",
    "ui/views/controls/menu/menu_config_win.cc",
    "ui/views/controls/menu/menu_item_view.h",
    "ui/views/controls/menu/menu_item_view.cc",
    "ui/views/controls/menu/menu_controller.cc",
    "ui/views/controls/menu/submenu_view.cc",
}

# Upstream menu placeholders intentionally removed by the folded app-menu-rows
# hunks (checked by test_native_gaps.py).
DROPPED_BY_APP_MENU_ROWS = {
    "kProfileMenuPlaceholder",
    "kSavedTabGroupsMenuPlaceholder",
}

# Every command AppMenuModel::Build() put in the menu before the refresh
# (158.0.8127.88 with patch set 158), the ones only some profiles or
# builds show included. ParityTest checks it against the tree.
BEFORE = {
    "IDC_UPGRADE_DIALOG",
    "AddSafetyHubMenuItem",
    "AddGlobalErrorMenuItems",
    "AddDefaultBrowserMenuItems",
    "AddScheduledRestartMenuItem",  # new on 158, behind ScheduledRestart (off)
    "kOtherDeviceTabsMenuPlaceholder",  # new on 158, behind a feature (off)
    "IDC_NEW_TAB",
    "IDC_NEW_WINDOW",
    "IDC_NEW_INCOGNITO_WINDOW",
    "IDC_NEW_ISOLATED_WINDOW",
    "kPasswordsAndAutofillMenuPlaceholder",
    "kRecentTabsMenuPlaceholder",
    "IDC_SHOW_DOWNLOADS",
    "kBookmarksMenuPlaceholder",
    "kSkillsAndExtensionsMenuPlaceholder",
    "IDC_FIND_EXTENSIONS",
    "kExtensionsSubmenuPlaceholder",
    "IDC_CLEAR_BROWSING_DATA",
    "CreateZoomMenu",
    "IDC_PRINT",
    "IDC_OPEN_GLIC",
    "IDC_SHOW_TTC_MENU",
    "IDC_ASK_GOOGLE_ABOUT_THIS_PAGE",
    "IDC_CONTENT_CONTEXT_LENS_OVERLAY",
    "kContextualTasksMenuPlaceholder",
    "IDC_SHOW_TRANSLATE",
    "CreateFindAndEditSubMenu",
    "kSaveAndShareMenuPlaceholder",
    "IDC_TOGGLE_REQUEST_TABLET_SITE",
    "kMoreToolsMenuPlaceholder",
    "kHelpMenuPlaceholder",
    "IDC_ABOUT",
    "IDC_BORING_PROTECTION",
    "IDC_BORING_FORGET_SESSION",
    "IDC_OPTIONS",
    "IDC_EXIT",
    "IDC_SHOW_MANAGEMENT_PAGE",
    "IDC_CHROME_ENTERPRISE_RELEASE_NOTES",
}
# The order of mockup A, by what Build() adds.
ORDER = [
    "IDC_NEW_TAB",
    "IDC_NEW_WINDOW",
    "IDC_NEW_INCOGNITO_WINDOW",
    "IDC_BORING_APP_MENU_TILES",
    'AddTitle(u"Browse")',
    "kPasswordsAndAutofillMenuPlaceholder",
    "kRecentTabsMenuPlaceholder",
    "IDC_SHOW_DOWNLOADS",
    "kBookmarksMenuPlaceholder",
    "kSkillsAndExtensionsMenuPlaceholder",
    "IDC_CLEAR_BROWSING_DATA",
    'AddTitle(u"Page")',
    "CreateZoomMenu();",
    "IDC_PRINT",
    "IDC_SHOW_TRANSLATE",
    "CreateFindAndEditSubMenu();",
    "kSaveAndShareMenuPlaceholder",
    "kMoreToolsMenuPlaceholder",
    'AddTitle(u"Browser")',
    "IDC_BORING_PROTECTION",
    "IDC_BORING_FORGET_SESSION",
    "IDC_ABOUT",
    "IDC_SHOW_MANAGEMENT_PAGE",
    "IDC_OPTIONS",
    "IDC_EXIT",
    "IDC_BORING_APP_MENU_BAR",
]
# In app_menu_model.cc once the last patch before this one on that file is in
# (forget-session.patch).
BEFORE_THIS_PATCH = "AddItemWithIcon(IDC_BORING_FORGET_SESSION,"
TOKEN = re.compile(r"\b(IDC_\w+|k\w+Placeholder|Add\w+MenuItems?|Create\w+Menu)\b")


def patch_text():
    return PATCH.read_text(encoding="utf-8")


def file_hunks(path):
    """(removed, added) lines of one file in the patch."""
    removed, added, inside = [], [], False
    for line in patch_text().splitlines():
        if line.startswith("diff --git "):
            inside = line.endswith(" b/" + path)
        elif inside and line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
        elif inside and line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    return removed, added


def build_body(text):
    start = text.index("void AppMenuModel::Build() {")
    return text[start : text.index("\n}\n", start)]


def apply_patch(text, reverse=False, patch=PATCH):
    """`text` (an app_menu_model.cc) with the patch's hunks for it applied,
    or undone, in a scratch repository of its own."""
    with tempfile.TemporaryDirectory(prefix="app-menu-parity-") as tmp:
        subprocess.run(["git", "init", "-q", tmp], check=True)
        path = Path(tmp) / MODEL_PATH
        path.parent.mkdir(parents=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        args = ["git", "apply", "--include=" + MODEL_PATH]
        if reverse:
            args.append("--reverse")
        subprocess.run([*args, str(patch)], cwd=tmp, check=True, capture_output=True)
        return path.read_text(encoding="utf-8")


def undo_patch(text):
    """`text` with the patch undone: as it is now or, when the tree still holds
    an earlier version of it, as that commit had it."""
    try:
        return apply_patch(text, reverse=True)
    except subprocess.CalledProcessError:
        pass

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(REPO), *args], check=True, capture_output=True
        ).stdout

    name = PATCH.relative_to(REPO).as_posix()
    with tempfile.TemporaryDirectory(prefix="app-menu-older-") as tmp:
        older = Path(tmp) / PATCH.name
        for commit in git("log", "--format=%H", "-n", "20", "--", name).split():
            older.write_bytes(git("show", f"{commit.decode()}:{name}"))
            try:
                return apply_patch(text, reverse=True, patch=older)
            except subprocess.CalledProcessError:
                continue
    raise AssertionError(f"{MODEL} holds no version of {PATCH.name}; run apply.py")


# The compiled design's menu (screen C07). LookTest checks the constants
# against these always, and these against design/v12-compiled's
# Window.dc.html whenever that page is here (design/ is kept out of the
# repository).
MOCK_NUMBERS = {
    "row_radius": 6,
    "card_radius": 8,
    "card_padding": 3,
    "tile_height": 54,
    "tile_radius": 8,
    "tile_gap": 6,
    "menu_padding": 6,
    "bar_height": 34,
    "bar_radius": 7,
    "bar_padding": 10,
    "row_font": 13,
}


def page_numbers():
    """The same numbers, read from the compiled design's menu markup."""
    page = MOCK.read_text(encoding="utf-8")
    menu = page[page.index('role="menu"') :]

    def px(pattern, text=menu):
        return int(re.search(pattern, text, re.S).group(1))

    numbers = {}
    row = re.search(r"const mrow = .*?height: 30px;(.*?)'", page, re.S).group(1)
    numbers["row_radius"] = px(r"border-radius: (\d+)px", row)
    numbers["card_radius"] = px(
        r"padding: 3px; border-radius: (\d+)px; background: \{\{c\.card\}\}"
    )
    numbers["card_padding"] = px(
        r"padding: (\d+)px; border-radius: \d+px; background: \{\{c\.card\}\}"
    )
    numbers["tile_height"] = px(
        r"<button style=\"height: (\d+)px; display: flex; flex-direction: column"
    )
    numbers["tile_radius"] = px(r"flex-direction: column;[^\"]*?border-radius: (\d+)px")
    numbers["tile_gap"] = px(r"repeat\(3, minmax\(0, 1fr\)\); gap: (\d+)px")
    numbers["menu_padding"] = px(r'role="menu"[^>]*?padding: (\d+)px', page)
    bar = menu[menu.index("margin-top: 8px") :]
    numbers["bar_height"] = px(r"<button style=\"height: (\d+)px", bar)
    numbers["bar_radius"] = px(r"<button style=\"[^\"]*?border-radius: (\d+)px", bar)
    numbers["bar_padding"] = px(r"<button style=\"[^\"]*?padding: 0 (\d+)px", bar)
    # The rows' text size is the page's body size, not in the menu markup.
    numbers["row_font"] = MOCK_NUMBERS["row_font"]
    return numbers


def constant(name):
    m = re.search(rf"constexpr int {name} = (\d+);", VIEWS.read_text(encoding="utf-8"))
    assert m, name
    return int(m.group(1))


class PatchTest(unittest.TestCase):
    def test_patch_comes_after_every_patch_on_its_files(self):
        # It is made against the tree with every patch before it applied, so
        # no patch after it may touch its files (except additive-only lines in
        # views/toolbar/BUILD.gn and chrome_command_ids.h).
        names = [n.strip() for n in SERIES.read_text().splitlines() if n.strip()]
        self.assertEqual(names.count("app-menu-refresh.patch"), 1)
        at = names.index("app-menu-refresh.patch")
        for name in names[at + 1 :]:
            path = patch_file(name)
            if not path.exists():
                path = CORE / "patches" / name
            text = path.read_text(encoding="utf-8", errors="replace")
            touched = set(re.findall(r"^\+\+\+ b/(\S+)", text, re.M))
            # Later toolbar patches (cui-toolbar, accounts, passport) list their
            # own toolbar sources in views/toolbar/BUILD.gn; lines added there
            # leave this patch's lines as they are.
            build = "chrome/browser/ui/views/toolbar/BUILD.gn"
            if build in touched:
                section = text.split(f"+++ b/{build}\n", 1)[1].split(
                    "\ndiff --git ", 1
                )[0]
                changed = [ln for ln in section.splitlines() if ln.startswith("-")]
                self.assertEqual(changed, [], f"{name} changes lines in {build}")
                touched.discard(build)
            # ui-polish.patch overrides MenuConfigWin::Init corner radii after
            # menu-style hunks folded into app-menu-refresh.patch.
            menu_cfg = "ui/views/controls/menu/menu_config_win.cc"
            if name == "ui-polish.patch" and menu_cfg in touched:
                touched.discard(menu_cfg)
            # A later piece (cui-shelf) takes its command id from the block the
            # chair handed out, in the same header. Lines added there leave
            # this patch's lines as they are; changing any is still refused.
            ids = "chrome/app/chrome_command_ids.h"
            if ids in touched:
                section = text.split(f"+++ b/{ids}\n", 1)[1].split("\ndiff --git ", 1)[
                    0
                ]
                changed = [ln for ln in section.splitlines() if ln.startswith("-")]
                self.assertEqual(changed, [], f"{name} changes lines in {ids}")
                touched.discard(ids)
            self.assertEqual(touched & PATCHED_FILES, set(), name)

    def test_no_command_the_patch_removes_is_lost(self):
        removed, added = file_hunks("chrome/browser/ui/toolbar/app_menu_model.cc")
        gone = set(TOKEN.findall("\n".join(removed)))
        kept = set(TOKEN.findall("\n".join(added)))
        self.assertEqual(sorted(gone - kept), sorted(DROPPED_BY_APP_MENU_ROWS))

    def test_app_menu_treats_both_rows_like_the_zoom_row(self):
        _, added = file_hunks("chrome/browser/ui/views/toolbar/app_menu.cc")
        text = "\n".join(added)
        # IsCommandEnabled, ExecuteCommand, GetAccelerator, PopulateMenu.
        self.assertEqual(text.count("command_id == IDC_BORING_APP_MENU_TILES"), 3)
        self.assertEqual(text.count("command_id == IDC_BORING_APP_MENU_BAR"), 3)
        self.assertIn("case IDC_BORING_APP_MENU_TILES:", text)
        self.assertIn("boring::StyleAppMenu(root_);", text)

    def test_new_files_are_built(self):
        toolbar = patch_file("cui-toolbar.patch").read_text(encoding="utf-8")
        build_chunk = toolbar.split(
            "+++ b/chrome/browser/ui/views/toolbar/BUILD.gn\n", 1
        )[1].split("\ndiff --git ", 1)[0]
        added = [
            ln[1:]
            for ln in build_chunk.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
        self.assertIn('    "../boring/boring_app_menu.cc",', added)
        self.assertIn('    "../boring/boring_app_menu.h",', added)

    def test_ui_views_change_is_small_and_marked(self):
        for path, most in (
            ("ui/views/controls/menu/menu_item_view.h", 15),
            ("ui/views/controls/menu/menu_item_view.cc", 16),
            ("ui/views/controls/menu/menu_controller.cc", 17),
        ):
            removed, added = file_hunks(path)
            self.assertEqual(removed, [], path)
            self.assertLessEqual(len(added), most, path)
            self.assertTrue(any("boring:" in ln for ln in added), path)

    def test_patch_changes_only_its_files(self):
        files = re.findall(r"^diff --git a/(\S+) ", patch_text(), re.M)
        self.assertEqual(sorted(files), sorted(PATCHED_FILES))

    def test_headings_look_the_same_in_the_menu_and_its_submenus(self):
        # Titles in submenus share kTitleId; the main menu's headings have an
        # id of their own. Both are small and quiet: the stock title, 15 and
        # black, is gone.
        removed, added = file_hunks("chrome/browser/ui/views/toolbar/app_menu.cc")
        self.assertTrue(any("STYLE_HEADLINE_5" in ln for ln in removed))
        text = "\n".join(added)
        self.assertEqual(text.count("command_id == boring::kAppMenuHeadingId"), 1)
        self.assertEqual(text.count("&boring::AppMenuHeadingFont()"), 2)
        self.assertEqual(text.count("ui::kColorMenuItemForegroundSecondary"), 1)
        views = VIEWS.read_text(encoding="utf-8")
        self.assertIn("item->SetCommand(kAppMenuHeadingId);", views)

    def test_headings_are_headings_and_not_selection_stops(self):
        views = VIEWS.read_text(encoding="utf-8")
        self.assertIn("SetRole(ax::mojom::Role::kHeading)", views)
        _, added = file_hunks("ui/views/controls/menu/menu_item_view.cc")
        text = "\n".join(added)
        self.assertIn("GetCachedRole() == ax::mojom::Role::kHeading", text)

    def test_left_and_right_move_across_a_row_of_buttons(self):
        _, added = file_hunks("ui/views/controls/menu/menu_controller.cc")
        text = "\n".join(added)
        self.assertIn("key_code == ui::VKEY_LEFT || key_code == ui::VKEY_RIGHT", text)
        self.assertIn("GetNextFocusableView(row, button, forward)", text)
        self.assertIn("SetHotTrackedButton(next);", text)

    def test_letting_go_of_a_held_mouse_runs_a_button(self):
        # From 158 the menu sends a held mouse to a child button only when its
        # delegate says so, and our tiles, Settings and Exit are child buttons.
        _, header = file_hunks("chrome/browser/ui/views/toolbar/app_menu.h")
        self.assertIn("  bool ShouldDragActivateChildButtons() const override;", header)
        self.assertTrue(any("boring:" in ln for ln in header))
        _, added = file_hunks("chrome/browser/ui/views/toolbar/app_menu.cc")
        self.assertIn(
            "bool AppMenu::ShouldDragActivateChildButtons() const {\n  return true;\n}",
            "\n".join(added),
        )

    @unittest.skipUnless(MENU_CONTROLLER.exists(), "no source tree (BORING_SRC)")
    def test_the_menu_still_asks_that_question(self):
        # If Chromium drops or renames it, read again how a held mouse
        # reaches the buttons.
        source = MENU_CONTROLLER.read_text(encoding="utf-8")
        self.assertIn("delegate->ShouldDragActivateChildButtons()", source)

    def test_the_smoke_sends_the_mouse_steps_the_hook_knows(self):
        views = VIEWS.read_text(encoding="utf-8")
        known = re.findall(r'\bmouse == "(\w+)"', views)
        smoke = (TOOLS / "smoke_app_menu.py").read_text(encoding="utf-8")
        steps = re.search(r"^MOUSE_STEPS = \((.*)\)$", smoke, re.M).group(1)
        self.assertEqual(set(re.findall(r'"(\w+)"', steps)), set(known))
        self.assertEqual(set(known), {"click", "drag"})

    def test_first_tile_shows_the_models_label(self):
        # An Incognito or isolated window's model says "New Incognito tab".
        views = VIEWS.read_text(encoding="utf-8")
        self.assertNotIn("GetStringUTF16(IDS_NEW_TAB)", views)
        self.assertIn("ShownLabel(command_id, model->GetLabelAt(index))", views)

    def test_text_is_plain(self):
        added = []
        for path in (
            "chrome/browser/ui/toolbar/app_menu_model.cc",
            "chrome/browser/ui/views/toolbar/app_menu.cc",
        ):
            added += file_hunks(path)[1]
        shown = re.findall(r'u"([^"]*)"', "\n".join(added))
        shown += re.findall(r'u"([^"]*)"', VIEWS.read_text(encoding="utf-8"))
        self.assertIn("Browse", shown)
        self.assertIn("Page", shown)
        self.assertIn("Browser", shown)
        for text in shown:
            self.assertNotRegex(text, r"Chrom(e|ium)")
            self.assertNotIn("\u2014", text)
        self.assertNotIn("\u2014", patch_text())


class ParityTest(unittest.TestCase):
    """The menu's commands before the patch against after it, read from the
    tree's app_menu_model.cc with the patch undone or applied in a scratch
    copy, whichever the tree lacks."""

    @classmethod
    def setUpClass(cls):
        if not MODEL.exists():
            raise unittest.SkipTest(f"no tree at {SRC}")
        text = MODEL.read_text(encoding="utf-8")
        if "IDC_BORING_APP_MENU_TILES" in text:
            cls.before = undo_patch(text)
            cls.after = apply_patch(cls.before)
        else:
            try:
                cls.before, cls.after = text, apply_patch(text)
            except subprocess.CalledProcessError as e:
                # A tree in the middle of a port: the patches before it are
                # not in yet, so this one cannot go on. With them in, it must.
                if BEFORE_THIS_PATCH in text:
                    raise
                raise unittest.SkipTest(f"{SRC} is not patched yet") from e

    def test_the_marker_of_the_patches_before_is_there_before_it(self):
        self.assertIn(BEFORE_THIS_PATCH, self.before)

    def test_checked_in_list_is_the_menu_before_the_patch(self):
        self.assertEqual(
            sorted(set(TOKEN.findall(build_body(self.before)))),
            sorted(BEFORE | DROPPED_BY_APP_MENU_ROWS),
        )

    def test_every_command_is_still_in_the_menu(self):
        after = set(TOKEN.findall(build_body(self.after)))
        self.assertEqual(sorted(BEFORE - after), [])

    def test_submenus_are_as_they_were(self):
        # Everything outside Build(), the submenu models in this file
        # included, is untouched.
        # The one change outside it is More tools' "Customize" row, which
        # takes the branded label so that no menu string says Chrome.
        mine = (
            "    // boring: the branded label, so More tools does not say Chrome.\n"
            "    AddItemWithStringIdAndVectorIcon(this, IDC_SHOW_CUSTOMIZE_CHROME_SIDE_PANEL,\n"
            "                                     IDS_SIDE_PANEL_CUSTOMIZE_CHROME_TITLE,\n"
        )
        stock = (
            "    AddItemWithStringIdAndVectorIcon(this, IDC_SHOW_CUSTOMIZE_CHROME_SIDE_PANEL,\n"
            "                                     IDS_SHOW_CUSTOMIZE_CHROME_SIDE_PANEL,\n"
        )
        self.assertEqual(self.after.count(mine), 1)
        self.assertEqual(
            self.before.replace(build_body(self.before), ""),
            self.after.replace(mine, stock).replace(build_body(self.after), ""),
        )

    def test_rows_are_in_the_mockups_order(self):
        body = build_body(self.after)
        at = [body.find(t) for t in ORDER]
        self.assertNotIn(-1, at, [t for t, i in zip(ORDER, at, strict=True) if i < 0])
        self.assertEqual(at, sorted(at))


def press(after, prefix, before=None):
    """smoke_app_menu.press_opens_tab("Settings") with the browser faked:
    the tabs are `before` ({handle: url}, one New tab page by default), and
    `after` once the button is pressed."""
    before = before or {"a": "chrome://newtab/"}
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    try:
        import smoke_app_menu as smoke
    except (ImportError, OSError, AttributeError) as e:
        raise unittest.SkipTest(f"smoke_app_menu does not import here: {e}") from e
    pressed = []

    class Clock:
        now = 0.0

        def time(self):
            return self.now

        def sleep(self, seconds):
            self.now += seconds

    class FakeWindow:
        def __init__(self, hwnd):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def press(self, wanted):
            pressed.append(wanted("Settings"))

    class FakeBrowser:
        sid = "s"
        on = None

        def _req(self, method, path, body=None):
            if body and "handle" in body:
                self.on = body["handle"]
            return {"value": None}

        def current_url(self):
            return (after if pressed else before)[self.on]

    with (
        mock.patch.object(smoke, "time", Clock()),
        mock.patch.object(smoke, "Window", FakeWindow),
        mock.patch.object(smoke, "window_names", return_value=(1, [])),
        mock.patch.object(
            smoke, "handles", lambda b: list(after if pressed else before)
        ),
    ):
        return smoke.press_opens_tab(FakeBrowser(), 0, "Settings", prefix)


class SmokeWiringTest(unittest.TestCase):
    def test_the_window_pass_checks_the_smokes_height(self):
        smoke = (TOOLS / "smoke_app_menu.py").read_text(encoding="utf-8")
        height = re.search(r"^MENU_HEIGHT = (\d+)$", smoke, re.M).group(1)
        self.assertEqual(height, "667")
        self.assertIn("shoot_popup(", smoke)
        self.assertIn("abs(height - MENU_HEIGHT) > TOLERANCE", smoke)
        if str(TOOLS) not in sys.path:
            sys.path.insert(0, str(TOOLS))
        import run_window_pass

        steps = {s.id: s for s in run_window_pass.build_steps(Path("E:/tmp/x"), 90)}
        self.assertNotIn("5d-app-menu", steps)
        cmds = steps["1l-app-menu-finish"].commands
        self.assertEqual(len(cmds), 2)
        self.assertEqual(Path(cmds[0][0]).name, "smoke_app_menu.py")
        self.assertNotIn("--dark", cmds[0])
        self.assertEqual(Path(cmds[1][0]).name, "smoke_app_menu.py")
        self.assertIn("--dark", cmds[1])

    def test_dark_run_skips_theme_independent_functional_launches(self):
        import contextlib
        import io

        sm = smoke_module()
        fake_menu = {
            "top": list(sm.LAYOUT),
            "submenus": {},
            "height": sm.MENU_HEIGHT,
            "places": {},
            "rows": {},
        }
        fake_browser = mock.MagicMock()
        fake_browser.__enter__.return_value = fake_browser
        fake_browser.proc.pid = 1234

        with (
            mock.patch.object(sm.ctypes.windll.shcore, "SetProcessDpiAwareness"),
            mock.patch.object(sm, "Browser", return_value=fake_browser),
            mock.patch.object(sm, "frame_window", return_value=99),
            mock.patch.object(sm, "read_menu", return_value=fake_menu) as m_read,
            mock.patch.object(
                sm.page_checks, "save_capture", return_value="cap.png"
            ) as m_cap,
            mock.patch.object(sm, "check_places", return_value=[]) as m_places,
            mock.patch.object(sm, "press_opens_tab", return_value=None) as m_tab,
            mock.patch.object(
                sm, "press_reading_mode", return_value=None
            ) as m_read_mode,
            mock.patch.object(sm, "press_forget", return_value=None) as m_forget,
            mock.patch.object(sm, "walk_keys", return_value=([], True)) as m_keys,
            mock.patch.object(sm, "mouse_opens_settings", return_value=None) as m_mouse,
            mock.patch.object(sm, "menus_with_google", return_value=[]) as m_google,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = sm.main(["--dark", "--captures", "E:/tmp/caps"])

        self.assertEqual(rc, 0)
        m_read.assert_called_once()
        m_cap.assert_called_once()
        self.assertTrue(m_cap.call_args.kwargs["dark"])
        m_places.assert_called_once()
        m_tab.assert_not_called()
        m_read_mode.assert_not_called()
        m_forget.assert_not_called()
        m_keys.assert_not_called()
        m_mouse.assert_not_called()
        m_google.assert_not_called()

    def test_settings_may_open_in_the_new_tab_page_in_front(self):
        # Settings over a New tab page loads in that tab, no new handle
        # (singleton_tabs.cc ShowSingletonTabOverwritingNTP).
        self.assertIsNone(press({"a": "chrome://settings/"}, "chrome://settings"))

    def test_a_new_tab_at_the_same_url_counts(self):
        after = {"a": "chrome://newtab/", "b": "chrome://newtab/"}
        self.assertIsNone(press(after, "chrome://"))

    def test_a_tab_that_was_already_open_and_moved_counts(self):
        # About reuses the open Settings tab, not the one the driver is on.
        before = {"a": "chrome://settings/", "b": "chrome://boring-protection/"}
        after = {"a": "chrome://settings/help", "b": "chrome://boring-protection/"}
        self.assertIsNone(press(after, "chrome://settings/help", before))

    def test_a_press_that_opens_nothing_fails(self):
        self.assertEqual(
            press({"a": "chrome://newtab/"}, "chrome://settings"),
            "Settings opened nothing",
        )

    def test_a_page_that_was_there_before_does_not_count(self):
        same = {"a": "chrome://settings/help"}
        self.assertEqual(
            press(same, "chrome://settings/help", same), "Settings opened nothing"
        )

    def test_the_smoke_checks_the_keys_the_hook_sends(self):
        if str(TOOLS) not in sys.path:
            sys.path.insert(0, str(TOOLS))
        try:
            import smoke_app_menu as smoke
        except (ImportError, OSError, AttributeError) as e:
            raise unittest.SkipTest(f"smoke_app_menu does not import here: {e}") from e
        sent = re.search(
            r'kKeys\[\] =\s*"([A-Z]+)";', VIEWS.read_text(encoding="utf-8")
        )
        self.assertEqual(sent.group(1), smoke.KEYS)

    def test_the_menu_tools_turn_updates_off(self):
        for name in ("smoke_app_menu.py", "capture_app_menu.py"):
            src = (TOOLS / name).read_text(encoding="utf-8")
            self.assertIn('"--disable-boring-updates"', src, name)
            self.assertIn('"--disable-boring-list-updates"', src, name)


def smoke_module():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    try:
        import smoke_app_menu as smoke
    except (ImportError, OSError, AttributeError) as e:
        raise unittest.SkipTest(f"smoke_app_menu does not import here: {e}") from e
    return smoke


class SmokeLayoutTest(unittest.TestCase):
    """check_layout fails on any entry that is extra, repeated or moved."""

    def setUp(self):
        self.smoke = smoke_module()

    def problems(self, top):
        menu = {"top": top, "submenus": {}, "height": self.smoke.MENU_HEIGHT}
        return self.smoke.check_layout(menu)

    def test_the_layout_itself_passes(self):
        self.assertEqual(self.problems(list(self.smoke.LAYOUT)), [])

    def test_an_extra_entry_fails(self):
        top = [*self.smoke.LAYOUT[:3], "Update now", *self.smoke.LAYOUT[3:]]
        self.assertTrue(any("extra" in p for p in self.problems(top)))

    def test_a_repeated_entry_fails(self):
        top = [*self.smoke.LAYOUT, "Settings"]
        self.assertTrue(any("repeated" in p for p in self.problems(top)))

    def test_a_moved_entry_fails(self):
        top = list(self.smoke.LAYOUT)
        top[-2], top[-1] = top[-1], top[-2]
        self.assertTrue(any("order" in p for p in self.problems(top)))

    def test_a_missing_entry_fails(self):
        top = [n for n in self.smoke.LAYOUT if n != "History"]
        self.assertTrue(any("missing" in p for p in self.problems(top)))

    def test_chrome_or_chromium_in_any_menu_fails(self):
        menu = {"top": ["Settings"], "submenus": {"More tools": ["Customize Chrome"]}}
        self.assertEqual(len(self.smoke.check_upstream_names(menu)), 1)
        menu = {"top": ["Chromium"], "submenus": {}}
        self.assertEqual(len(self.smoke.check_upstream_names(menu)), 1)
        menu = {
            "top": ["Settings"],
            "submenus": {"More tools": ["Customize Boring Browser"]},
        }
        self.assertEqual(self.smoke.check_upstream_names(menu), [])


class PressRowTest(unittest.TestCase):
    """press_row: a menu that shut before its row took the press is opened
    again, a few times; a menu open without the row fails at once."""

    def setUp(self):
        self.smoke = smoke_module()

    def run_press(self, outcomes, still_open=False, name="Settings"):
        """`outcomes` is what each press of the row does: None takes it, an
        exception is raised. `still_open` is what menu_open says after a
        refused press. press_row's answer, the menus opened and the log."""
        import contextlib
        import io

        sm = self.smoke
        outcomes = iter(outcomes)
        opened = []

        class FakeWindow:
            def __init__(self, hwnd):
                self.hwnd = hwnd

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def press(self, wanted):
                assert wanted(name)
                what = next(outcomes)
                if what is not None:
                    raise what

        def open_menu(b, frame, tries=3):
            opened.append(len(opened) + 10)
            return opened[-1], []

        out = io.StringIO()
        with (
            mock.patch.object(sm, "Window", FakeWindow),
            mock.patch.object(sm, "open_menu", open_menu),
            mock.patch.object(sm, "menu_open", lambda hwnd: still_open),
            mock.patch.object(sm, "time", mock.Mock()),
            mock.patch.object(
                sm, "foreground_is_ours", lambda pid: (False, "a title not to print")
            ),
            contextlib.redirect_stdout(out),
        ):
            why = sm.press_row(mock.Mock(), 9, name)
        return why, opened, out.getvalue()

    def test_a_row_that_takes_the_press_is_done(self):
        why, opened, said = self.run_press([None])
        self.assertIsNone(why)
        self.assertEqual(opened, [10])
        self.assertEqual(said, "")

    def test_a_menu_that_shut_is_opened_again(self):
        gone = LookupError("no control with that name")
        why, opened, said = self.run_press([gone, gone, None])
        self.assertIsNone(why)
        self.assertEqual(opened, [10, 11, 12])
        self.assertIn(
            "try 1 of 4: the menu shut before Settings took the press; "
            "in front: another program",
            said,
        )
        self.assertIn("try 2 of 4", said)
        self.assertNotIn("a title not to print", said)

    def test_the_tries_end(self):
        gone = LookupError("no control with that name")
        why, opened, _ = self.run_press([gone] * self.smoke.MENU_TRIES)
        self.assertEqual(len(opened), self.smoke.MENU_TRIES)
        self.assertEqual(why, "could not press Settings: the menu shut 4 times")

    def test_an_open_menu_without_the_row_fails_at_once(self):
        why, opened, said = self.run_press(
            [LookupError("no control with that name"), None], still_open=True
        )
        self.assertEqual(opened, [10])
        self.assertEqual(why, "could not press Settings: no control with that name")
        self.assertEqual(said, "")

    def test_a_row_an_open_menu_refuses_fails_at_once(self):
        why, opened, _ = self.run_press(
            [RuntimeError("the control has no action to call"), None],
            still_open=True,
        )
        self.assertEqual(opened, [10])
        self.assertIn("no action", why)

    def test_tabs_are_read_before_the_menu_opens(self):
        # WebDriver's switch to a tab activates the window, which shuts an
        # open menu, so the tab list is read first.
        sm = self.smoke
        calls = []
        with (
            mock.patch.object(sm, "tab_urls", lambda b: calls.append("tabs") or {}),
            mock.patch.object(
                sm, "press_row", lambda *a, **k: calls.append("press") or "stop"
            ),
        ):
            self.assertEqual(
                sm.press_opens_tab(mock.Mock(), 9, "Settings", "x"), "stop"
            )
        self.assertEqual(calls, ["tabs", "press"])


class LookTest(unittest.TestCase):
    def test_checked_in_numbers_are_the_mockups(self):
        if not MOCK.exists():
            self.skipTest(
                f"{MOCK} is not here (design/ is kept out of the repository); "
                "the sizes are checked against MOCK_NUMBERS only"
            )
        self.assertEqual(page_numbers(), MOCK_NUMBERS)

    def test_sizes_are_the_mockups(self):
        m = MOCK_NUMBERS
        # Layout spacing and heights match the compiled design so menu height
        # stays exact, while corner radii use our modern rounded shell scale.
        for name, key in (
            ("kCardPadding", "card_padding"),
            ("kTileHeight", "tile_height"),
            ("kTileGap", "tile_gap"),
            ("kMenuPadding", "menu_padding"),
            ("kBarButtonHeight", "bar_height"),
            ("kBarButtonPadding", "bar_padding"),
            ("kRowFontSize", "row_font"),
        ):
            self.assertEqual(constant(name), m[key], name)
        for name, expected in (
            ("kRowRadius", 10),
            ("kCardRadius", 14),
            ("kTileRadius", 14),
            ("kBarButtonRadius", 17),
        ):
            self.assertEqual(constant(name), expected, name)

    def test_top_buttons_are_elevated_tonal_tiles_and_rows_are_30_high(self):
        # Softly elevated rounded tonal tiles with a whisper-light hairline
        # border, and rows staying 30 DIP high (13px font's 18 line + 6 each side).
        views = VIEWS.read_text(encoding="utf-8")
        self.assertIn("boring_ui::TonalChipFillColor(", views)
        self.assertIn("boring_ui::WhisperBorderColor(colors, 0x16)", views)
        self.assertIn("cc::PaintFlags::kStroke_Style", views)
        self.assertIn("boring_ui::CreateSatinPopupBackground(", views)
        self.assertEqual(constant("kRowVerticalMargin"), 6)
        self.assertIn("set_vertical_margin(kRowVerticalMargin)", views)
        # Settings in the bar is no longer the accent colour.
        self.assertNotIn("accent_", views)

    def test_card_and_hover_colours_come_from_the_palette(self):
        src = MIXER.read_text(encoding="utf-8")
        self.assertIn("mixer[kColorAppMenuToolsAndActionsBackground]", src)
        # The mock's hover: the accent at 14% in light, 20% in dark.
        self.assertIn("SkColorSetA(p.accent, dark ? 0x33 : 0x24)", src)
        self.assertIn("mixer[ui::kColorAppMenuRowBackgroundHovered]", src)
        views = VIEWS.read_text(encoding="utf-8")
        self.assertIn("kColorAppMenuToolsAndActionsBackground", views)
        self.assertIn("ui::kColorAppMenuRowBackgroundHovered", views)

    def test_high_contrast_keeps_the_system_menu_colours(self):
        # As the stock menu: in Windows high contrast the menu ids keep what
        # ui/color/win/native_color_mixers_win.cc maps them to.
        src = MIXER.read_text(encoding="utf-8")
        stop = src.index("ContrastMode::kHigh")
        for name in (
            "mixer[ui::kColorMenuBackground]",
            "mixer[ui::kColorMenuItemForeground]",
            "mixer[kColorAppMenuToolsAndActionsBackground]",
            "mixer[ui::kColorAppMenuRowBackgroundHovered]",
            "mixer[ui::kColorMenuButtonBackground]",
        ):
            self.assertGreater(src.index(name), stop, name)
        # Our popups' row hover is not a menu id; it stays as it was.
        self.assertLess(src.index("mixer[kColorHoverButtonBackgroundHovered]"), stop)
        # A hovered tile's text is a hovered row's (HighlightText there).
        views = VIEWS.read_text(encoding="utf-8")
        self.assertIn("IsHot() ? ui::kColorMenuItemForegroundSelected", views)


if __name__ == "__main__":
    unittest.main()
