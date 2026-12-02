"""net_audit.py's scenarios and how it reads a net log, and the pages of the
browser that must not download pictures. No browser is started."""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import net_audit  # noqa: E402
from newest_set import TREE, patch  # noqa: E402

PAGES = TREE / "chrome" / "browser" / "resources"
# Pages that put "chrome://image?<address>" in a picture: the browser then asks
# that address for it. Settings did that with the search companies and the
# password manager with every site that has a saved password; both are patched.
# These two are only drawn for a shared password, which needs a Google account.
DOWNLOADS = {
    "password_manager/sharing/share_password_group_avatar.html",
    "password_manager/sharing/share_password_recipient.html",
}


def event(url, number, start=True):
    params = {"priority": "IDLE", "traffic_annotation": number, "url": url}
    return {
        "params": params if start else {"url": url},
        "phase": 1,
        "source": {"id": 1, "type": 1},
        "time": "1",
        "type": 2,
    }


class ScenariosTest(unittest.TestCase):
    def test_own_pages_and_google_reach_nothing(self):
        for name in ("pages", "google", "accounts", "all-off"):
            with self.subTest(name):
                spec = net_audit.SCENARIOS[name]
                self.assertTrue(spec["must_reach_nothing"])
                self.assertTrue(spec["seed_all_off"])
        self.assertEqual(net_audit.SCENARIOS["google"]["engine"], "Google")

    def test_chrome_pages_are_opened_through_the_driver(self):
        # Chromium drops its own addresses from the command line, so a
        # scenario about such a page that only names it there tests nothing.
        # The new tab page and the welcome page come by themselves.
        for name, spec in net_audit.SCENARIOS.items():
            own = [u for u in spec["urls"] if u.startswith("chrome://")]
            own = [u for u in own if not u.startswith("chrome://boring-")]
            if own:
                with self.subTest(name):
                    self.assertTrue(spec.get("use_driver"), own)

    def test_the_pages_that_asked_for_pictures_are_among_them(self):
        spec = net_audit.SCENARIOS["pages"]
        for url in (
            "chrome://settings/search",
            "chrome://settings/searchEngines",
            "chrome://password-manager",
        ):
            self.assertIn(url, spec["urls"])
        self.assertIn("addPassword", spec["scripts"]["chrome://password-manager"])


class NetLogTest(unittest.TestCase):
    def test_hash_is_the_one_in_a_net_log(self):
        # Both read from a log of the 158 build.
        self.assertEqual(net_audit.annotation_hash("dns_over_https"), 79895226)
        self.assertEqual(net_audit.annotation_hash("sanitized_image_source"), 36944304)

    def test_asked_by_names_each_host(self):
        names = {7: "seven", 8: "eight"}
        log = {
            "events": [
                event("https://one.example/a?b=1", 7),
                event("https://one.example:8443/", 8),
                event("http://two.example/", 9),
                event("chrome://settings/", 7),
                event("https://three.example/", 7, start=False),
            ]
        }
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "net-log.json"
            # As Chromium writes it: no spaces, keys in order.
            path.write_text(json.dumps(log, separators=(",", ":"), sort_keys=True))
            self.assertEqual(
                net_audit.asked_by(path, names),
                {"one.example": ["eight", "seven"], "two.example": ["9"]},
            )


class PicturesTest(unittest.TestCase):
    def test_the_patch_takes_the_downloads_out(self):
        text = patch("privacy-defaults.patch").read_text(encoding="utf-8")
        gone = [ln for ln in text.splitlines() if ln.startswith("-")]
        added = [ln for ln in text.splitlines() if ln.startswith("+")]
        for part in ('auto-src="[[url]]"', "image_fetcher_->FetchImage("):
            self.assertTrue(any(part in ln for ln in gone), part)
            self.assertFalse(any(part in ln for ln in added), part)

    @unittest.skipUnless(PAGES.exists(), "no source tree (BORING_SRC)")
    def test_no_other_settings_or_password_page_downloads_a_picture(self):
        found = set()
        for folder in ("settings", "password_manager"):
            for path in (PAGES / folder).rglob("*"):
                if path.suffix not in (".html", ".ts") or not path.is_file():
                    continue
                text = path.read_text(encoding="utf-8")
                text = re.sub(r"<!--.*?-->|//[^\n]*", "", text, flags=re.S)
                if re.search(r"\bauto-src=|chrome://image\b", text):
                    found.add(path.relative_to(PAGES).as_posix())
        icon = "settings/search_page/search_engine_icon.html.ts"
        self.assertEqual(found, DOWNLOADS | {icon})
        # That one has the element, and an empty address to load.
        source = (PAGES / icon.replace(".html.ts", ".ts")).read_text(encoding="utf-8")
        body = re.search(r"getIconUrl_\(\): string \{(.*?)\n  \}", source, re.S).group(
            1
        )
        code = re.sub(r"//[^\n]*", "", body)
        self.assertEqual(code.split(), ["return", "'';"])


if __name__ == "__main__":
    unittest.main()
