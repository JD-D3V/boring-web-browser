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
        self.assertIn(
            "addPassword", spec["scripts"]["chrome://password-manager"]
        )


class DwellAndParallelAuditTest(unittest.TestCase):
    def test_privacy_dwell_windows_are_preserved_and_control_and_pages_trimmed(self):
        self.assertLessEqual(net_audit.scenario_dwell_seconds("control", 90), 20)
        self.assertEqual(net_audit.scenario_dwell_seconds("pages", 90), 30)
        self.assertEqual(net_audit.scenario_dwell_seconds("pages", 15), 15)
        for strict_name in ("first-run", "idle", "all-off", "opt-out", "google"):
            with self.subTest(strict_name):
                self.assertEqual(
                    net_audit.scenario_dwell_seconds(strict_name, 90), 90
                )

    def test_net_audit_remains_strictly_headful(self):
        source = (TOOLS / "net_audit.py").read_text(encoding="utf-8")
        self.assertIn("require_headful()", source)
        self.assertIn("headful=True", source)
        self.assertNotIn("--headless", source)

    def test_control_fast_poll_exits_when_request_and_lookup_seen(self):
        with tempfile.TemporaryDirectory() as folder:
            netlog = Path(folder) / "net-log.json"
            # Only request first -> not yet observed.
            only_req = '{"events":[{"params":{"url":"https://example.com/"}},'
            netlog.write_text(only_req, encoding="utf-8")
            self.assertFalse(net_audit._netlog_observes_host(netlog, "example.com"))

            # Both request and DNS lookup (still open array, as Chromium writes live).
            both = (
                '{"events":[{"params":{"url":"https://example.com/"}},'
                '{"params":{"host":"example.com:443"}},'
            )
            netlog.write_text(both, encoding="utf-8")
            self.assertTrue(net_audit._netlog_observes_host(netlog, "example.com"))

            elapsed = net_audit._wait_for_control(
                netlog, "example.com", max_seconds=15, poll_interval=0.05
            )
            self.assertLess(elapsed, 2.0)

    def test_cli_jobs_default_and_serial_override(self):
        args = net_audit.parse_args(["--all"])
        self.assertEqual(net_audit.DEFAULT_JOBS, 8)
        self.assertEqual(args.jobs, 8)
        self.assertFalse(args.serial)

        args_serial = net_audit.parse_args(["--all", "--serial"])
        self.assertTrue(args_serial.serial)

    def test_run_all_scenarios_runs_control_first_then_parallel_in_order(self):
        import threading
        import time
        from unittest import mock

        order = []
        active = 0
        peak_rest = 0
        lock = threading.Lock()

        def fake_run(name, seconds, keep, names=None, buffered=False):
            nonlocal active, peak_rest
            with lock:
                order.append(name)
                if name != "control":
                    active += 1
                    peak_rest = max(peak_rest, active)
            if name != "control":
                time.sleep(0.05)
                with lock:
                    active -= 1
            return {
                "scenario": name,
                "is_control": name == "control",
                "capture_proven": True,
                "offmachine_hosts": [],
                "must_reach_nothing": False,
            }

        names = ["control", "accounts", "all-off", "first-run", "idle"]
        with (
            mock.patch.object(net_audit, "annotation_names", return_value={}),
            mock.patch.object(net_audit, "run_scenario", side_effect=fake_run),
        ):
            results = net_audit.run_all_scenarios(names, 90, False, jobs=4)

        self.assertEqual(order[0], "control")
        self.assertEqual([r["scenario"] for r in results], names)
        self.assertGreaterEqual(peak_rest, 2)

    def test_run_all_scenarios_stops_early_if_control_unproven(self):
        from unittest import mock

        called = []

        def fake_run(name, seconds, keep, names=None, buffered=False):
            called.append(name)
            return {
                "scenario": name,
                "is_control": name == "control",
                "expect_traffic": name == "control",
                "capture_proven": False,
                "offmachine_hosts": [],
                "must_reach_nothing": False,
            }

        with (
            mock.patch.object(net_audit, "annotation_names", return_value={}),
            mock.patch.object(net_audit, "run_scenario", side_effect=fake_run),
        ):
            results = net_audit.run_all_scenarios(
                ["control", "idle", "all-off"], 90, False, jobs=4
            )

        self.assertEqual(called, ["control"])
        self.assertEqual([r["scenario"] for r in results], ["control"])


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
        for part in ('auto-src="${this.url}"', "image_fetcher_->FetchImage("):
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
