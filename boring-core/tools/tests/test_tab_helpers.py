"""Every tab gets our helpers, and the contents a slept tab comes back with.

Up to Chromium 157 one function, TabHelpers::AttachTabHelpers, did both. From
158 there is no such file: TabFeatures::Init sets up a new tab and
TabFeatures::WillDiscardContents sets up the contents a discarded tab gets, so
ours has to be called in both or a tab that slept loses the scam checks.
"""

import re
import unittest

from newest_set import patch

TAB_FEATURES = "chrome/browser/ui/tabs/tab_features.cc"
HELPERS = {
    "chrome-ui-tab-helpers.patch": [
        "boring::folder_copy::FolderCopy::Start(profile);",
        "boring::folder_copy::FolderSyncService::Start(profile);",
        "boring::BouncePurgeScheduler::StartForBrowserContext(profile);",
        "boring::SerpTabHelper::CreateForWebContents(web_contents);",
        "boring::ListUpdater::GetInstance()->MaybeCheck(",
        "boring::drm_handoff::DrmHandoffTabHelper::CreateForWebContents(web_contents);",
        "boring::BrowserUpdater::StartOnce(base::BindRepeating(&chrome::AttemptExit));",
        "boring::accessibility::A11yApplier::Attach(web_contents);",
        "boring::TakeoverTabHelper::CreateForWebContents(web_contents);",
        "boring::PhoneScamTabHelper::CreateForWebContents(web_contents);",
        "boring::guards::NotificationGuardTabHelper::CreateForWebContents(web_contents);",
        "boring::translate::TranslateTabHelper::CreateForWebContents(web_contents);",
    ],
}


def hunks(text, rel):
    """The hunks of one file of a patch, as text."""
    part = text.split(f"+++ b/{rel}\n", 1)[1].split("\ndiff --git ", 1)[0]
    return re.split(r"^(?=@@ )", part, flags=re.M)[1:]


class TabHelpers(unittest.TestCase):
    def test_each_helper_is_attached_in_our_function(self):
        for name, lines in HELPERS.items():
            text = patch(name).read_text(encoding="utf-8")
            for line in lines:
                with self.subTest(patch=name, line=line):
                    body = [h for h in hunks(text, TAB_FEATURES) if line in h]
                    self.assertEqual(len(body), 1)
                    self.assertRegex(body[0], r"\n\+ +" + re.escape(line))
                    self.assertIn(
                        "void AttachBoringTabHelpers(content::WebContents*", body[0]
                    )

    def test_our_function_runs_for_a_new_tab_and_for_a_woken_one(self):
        text = patch("chrome-ui-tab-helpers.patch").read_text(encoding="utf-8")
        found = hunks(text, TAB_FEATURES)
        for call, function in (
            ("AttachBoringTabHelpers(tab.GetContents(), profile);", "::Init("),
            (
                "AttachBoringTabHelpers(new_contents, profile);",
                "::WillDiscardContents(",
            ),
        ):
            with self.subTest(call=call):
                at = [h for h in found if "\n+  " + call in h]
                self.assertEqual(len(at), 1)
                self.assertIn(function, at[0].split("\n", 1)[0])

    def test_the_lists_are_not_checked_from_a_private_window(self):
        text = patch("chrome-ui-tab-helpers.patch").read_text(encoding="utf-8")
        check = text.index("+  if (!profile->IsOffTheRecord()) {")
        self.assertLess(check, text.index("ListUpdater::GetInstance()->MaybeCheck("))

    def test_screenshot_service_is_lazy_not_eager_per_tab(self):
        text = patch("chrome-ui-tab-helpers.patch").read_text(encoding="utf-8")
        self.assertNotIn("ScreenshotService::CreateForWebContents", text)


if __name__ == "__main__":
    unittest.main()
