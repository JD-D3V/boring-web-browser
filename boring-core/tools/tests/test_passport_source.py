#!/usr/bin/env python3
"""Source checks for the Passport's safety rules (ledger item 13).

The Passport shows facts about a page's site. These read the real files and
check what a review would: one file of it can send one thing, by one press
("Check registration date"), it never touches password or card values, the
mark it keeps never reaches a protection, the host it shows is the committed
origin's, and its test hook needs a switch. No Chromium tree and no browser.
"""

import re
import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
VIEWS = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PARTS = CORE / "components" / "boring" / "passport"
# The only file of the Passport that may send anything.
CHECK = PARTS / "registry_check.cc"
PASSPORT = [
    VIEWS / "boring_passport_tab_helper.cc",
    VIEWS / "boring_passport_tab_helper.h",
    VIEWS / "boring_passport_chip.cc",
    VIEWS / "boring_passport_bubble.cc",
    VIEWS / "boring_passport_bubble.h",
    PARTS / "passport_words.cc",
    PARTS / "passport_words.h",
    PARTS / "risk_explainer.cc",
    PARTS / "risk_explainer.h",
    PARTS / "registry_answers.cc",
    PARTS / "registry_rules.cc",
]
PATCH = patch_file("bar.patch")


def text(path):
    return path.read_text(encoding="utf-8")


def code(path):
    """The file without // comments, so a word in a comment does not count."""
    return re.sub(r"//[^\n]*", "", text(path))


def function(body, name):
    """The text of the function whose definition starts with `name`."""
    body = body[body.index(name) :]
    return body[: body.index("\n}\n")]


def patch_part(rel):
    """What bar.patch (including consolidated passport hunks) changes in `rel`."""
    body = text(PATCH).replace("\r\n", "\n")
    start = body.index(f"diff --git a/{rel} b/{rel}\n")
    end = body.find("\ndiff --git ", start)
    return body[start:] if end < 0 else body[start : end + 1]


class RegistrySourceTest(unittest.TestCase):
    """Item 15: "Check registration date"."""

    def setUp(self):
        self.check = code(CHECK)
        self.answers = code(PARTS / "registry_answers.cc")
        self.bubble = code(VIEWS / "boring_passport_bubble.cc")

    def test_one_request_per_press_with_nothing_but_the_name(self):
        start = function(self.check, "void RegistryCheck::Start(")
        self.assertEqual(self.check.count("SimpleURLLoader::Create("), 1)
        self.assertEqual(self.check.count("DownloadToString("), 1)
        self.assertIn("GURL(RegistryAddressFor(domain))", start)
        self.assertIn("CredentialsMode::kOmit", start)
        self.assertIn("kURLLoadOptionBlockAllCookies", start)
        self.assertIn("do_not_prompt_for_login = true;", start)
        self.assertIn("ReferrerPolicy::NO_REFERRER", start)
        self.assertIn("LOAD_DISABLE_CACHE", start)
        self.assertIn("SetTimeoutDuration(base::Seconds(kRegistryTimeout", start)
        self.assertIn("kMaxRegistryAnswerBytes);", start)
        self.assertNotIn("SetRetryOptions", self.check)
        self.assertNotIn("request->referrer =", self.check)
        self.assertNotIn("SetAllowHttpErrorResults", self.check)
        # The profile's own network context: secure DNS, and memory only in a
        # private window.
        self.assertRegex(
            start,
            r"context->GetDefaultStoragePartition\(\)\s*"
            r"->GetURLLoaderFactoryForBrowserProcess\(\)",
        )
        self.assertNotIn("system_network_context", self.check)

    def test_no_hop_reaches_this_machine_or_the_local_network(self):
        start = function(self.check, "void RegistryCheck::Start(")
        # Off only with the test server, which is this machine.
        self.assertRegex(
            start,
            r"test_server \? network::mojom::kURLLoadOptionNone\s*"
            r": network::mojom::kURLLoadOptionBlockLocalRequest",
        )
        self.assertIn("SetOnRedirectCallback(", start)
        hop = function(self.check, "void RegistryCheck::OnRedirect(")
        self.assertIn("RegistryHopAllowed(", hop)
        for word in (
            "HostIsIPAddress()",
            "IsLocalhost(to)",
            "IsHostnameNonUnique(to.host())",
            "EffectiveIntPort()",
            "has_password()",
            "++hops_",
        ):
            self.assertIn(word, hop)
        self.assertLess(hop.index("RegistryHopAllowed("), hop.index("Finish("))
        # Finish drops the loader, so the hop is never made.
        finish = function(self.check, "void RegistryCheck::Finish(")
        self.assertLess(finish.index("loader_.reset()"), finish.index("callback_"))

    def test_only_the_date_is_taken_from_an_answer(self):
        read = function(self.check, "RegistryAnswer ReadAnswer(")
        self.assertIn("JSON_PARSE_RFC, kMaxJsonDepth", read)
        self.assertEqual(
            set(re.findall(r'Find\w*\("(\w+)"\)', read)),
            {"events", "eventAction", "eventDate"},
        )
        self.assertIn('*action != "registration"', read)
        self.assertEqual(read.count("*date"), 1)  # the one place it is read
        self.assertIn("ReadRegistrationDate(*date, now)", read)
        # What leaves the file is a kind and a number.
        self.assertNotIn("body", function(self.check, "void RegistryCheck::Finish("))
        header = code(PARTS / "registry_rules.h")
        answer = header[
            header.index("struct RegistryAnswer {") : header.index("bool IsRecent(")
        ]
        self.assertIn("int64_t registered = 0;", answer)
        self.assertNotIn("string", answer)

    def test_offered_only_where_a_registry_can_answer(self):
        where = function(self.check, "std::string RegistryDomainFor(")
        for word in (
            "kHttpsScheme",
            "HostIsIPAddress()",
            "IsLocalhost(url)",
            "IsHostnameNonUnique(",
            "RegistryAddressFor(domain).empty()",
        ):
            self.assertIn(word, where)
        # shop.github.io is a site of its own; the registry knows github.io.
        self.assertIn("GetDomainAndRegistry(url, EXCLUDE_PRIVATE_REGISTRIES);", where)
        self.assertIn(
            "domain != GetDomainAndRegistry(url, INCLUDE_PRIVATE_REGISTRIES)", where
        )

    def test_the_test_server_needs_both_switches_and_loopback(self):
        test = function(self.check, "std::optional<GURL> TestServer(")
        self.assertIn("!command_line->HasSwitch(kPassportTestSwitch) ||", test)
        self.assertIn("!command_line->HasSwitch(kTestServerSwitch)", test)
        self.assertIn("!test.SchemeIs(url::kHttpsScheme)", test)
        self.assertIn('test.host() != "127.0.0.1" && test.host() != "[::1]"', test)
        # It changes the host and port, never the path or the name.
        start = function(self.check, "void RegistryCheck::Start(")
        self.assertEqual(
            set(re.findall(r"swap\.(\w+)\(", start)), {"SetHostStr", "SetPortStr"}
        )

    def test_only_the_button_starts_it(self):
        starts = []
        for path in [*(CORE / "components").rglob("*.cc"), *VIEWS.rglob("*.cc")]:
            body = code(path)
            if re.search(r"make_unique<[\w:]*RegistryCheck>|RegistryCheck\(\)\)", body):
                starts.append(path.name)
        self.assertEqual(starts, ["boring_passport_bubble.cc"])
        press = function(self.bubble, "void BoringPassportBubble::CheckRegistry(")
        # One at a time, not after an answer, not while closing, and only
        # while the tab shows that site.
        guard = press[: press.index("make_unique")]
        for word in (
            "registry_check_ ||",
            "registry_answer_ ||",
            "motion_.closing()",
            "GetLastCommittedURL()) !=",
        ):
            self.assertIn(word, guard)
        # Called by the button, and by the test hook, which needs its switch.
        self.assertEqual(self.bubble.count("&BoringPassportBubble::CheckRegistry"), 1)
        self.assertEqual(len(re.findall(r"(?<!::)CheckRegistry\(\);", self.bubble)), 1)
        hook = function(self.bubble, "bool BoringPassportBubble::PressForTesting(")
        self.assertIn("CheckRegistry();", hook)

    def test_what_it_sends_is_said_under_the_button_before_a_press(self):
        row = function(
            self.bubble,
            "BoringPassportBubble::Row BoringPassportBubble::RegistryRow(",
        )
        offer = row[row.rindex("} else {") :]
        self.assertIn("RegistryNote(registry_ending_)", offer)
        self.assertIn("kCheckRegistrationDate", offer)
        # The answer's words come from us; the ending from our own table.
        self.assertIn("RegistryFact(*registry_answer_, now,", row)
        self.assertRegex(self.bubble, r"IDNToUnicode\(\s*boring::passport::EndingOf\(")

    def test_closing_or_leaving_stops_it(self):
        closing = function(self.bubble, "void BoringPassportBubble::OnCloseRequested(")
        self.assertIn("registry_check_.reset();", closing)
        press = function(self.bubble, "void BoringPassportBubble::CheckRegistry(")
        self.assertIn("weak_factory_.GetWeakPtr()", press)
        changed = function(self.bubble, "void BoringPassportBubble::PageChangedFor(")
        self.assertIn("registry_check_.reset();", changed)
        # Leave this site closes the pop-up and then changes the page: what a
        # tab has to say is not drawn into a pop-up that is fading out.
        for name in ("PageChangedFor(", "FactsChangedFor("):
            body = function(self.bubble, f"void BoringPassportBubble::{name}")
            guard = body[: body.index("return;")]
            self.assertIn("bubble->motion_.closing() ||", guard, name)
            self.assertIn("RedrawFacts();", body[len(guard) :], name)
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        page = function(helper, "void BoringPassportTabHelper::PrimaryPageChanged(")
        self.assertIn("BoringPassportBubble::PageChangedFor(web_contents());", page)
        # The check itself keeps no pointer to a profile or a tab.
        header = code(PARTS / "registry_check.h")
        members = header[header.index(" private:") :]
        self.assertNotIn("BrowserContext", members)
        self.assertNotIn("WebContents", members)

    def test_the_answer_never_changes_the_chip_or_the_mark(self):
        for name in ("CheckRegistry(", "OnRegistryAnswer(", "PageChangedFor("):
            body = function(self.bubble, f"void BoringPassportBubble::{name}")
            for word in ("SetMarkedKnown", "layout_", "verdict_", "PassportChip"):
                self.assertNotIn(word, body)
        chip = code(VIEWS / "boring_passport_chip.cc")
        self.assertNotIn("egistry", chip)
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        self.assertNotIn(
            "egistryAnswer", function(helper, "BoringPassportTabHelper::Inputs(")
        )
        for folder in ("scam", "adblock", "privacy", "guards"):
            for path in (CORE / "components" / "boring" / folder).rglob("*.cc"):
                self.assertNotIn("kPassportRegistryDates", text(path), path.name)

    def test_kept_answers_go_with_history_and_forget(self):
        deleted = function(self.answers, "void RegistryAnswers::OnHistoryDeletions(")
        self.assertIn("if (!deletion_info.is_from_expiration())", deleted)
        self.assertIn("ForgetAll();", deleted)
        # An answer on its way while something is forgotten is not kept.
        keep = function(self.answers, "void RegistryAnswers::Keep(")
        self.assertLess(keep.index("epoch != epoch_"), keep.index("Edit("))
        for name in ("Forget(", "ForgetAll("):
            body = function(self.answers, f"void RegistryAnswers::{name}")
            self.assertIn("++epoch_;", body)
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        self.assertIn("->WatchHistory(HistoryServiceFactory::GetForProfile(", helper)
        forget = code(VIEWS / "boring_forget.cc")
        self.assertIn(
            "passport::RegistryAnswers::Get(profile)->Forget(site);",
            function(forget, "void ForgetSite("),
        )
        # Forget this session deletes history, which empties the rest.
        self.assertIn("kSiteData | remover::DATA_TYPE_HISTORY", forget)
        self.assertIn("->Start(since, kSessionData, nullptr);", forget)

    def test_deleted_history_empties_the_answers_whatever_the_range(self):
        # The history service tells its observers nothing of a range that held
        # no visit (a tab left open since before, the question asked later),
        # so the browsing data remover, which Delete browsing data and Forget
        # this session both use, empties the answers itself: right after it
        # deletes the history, in the same block, under no condition.
        folder = "chrome/browser/browsing_data/"
        remover = patch_part(folder + "chrome_browsing_data_remover_delegate.cc")
        self.assertRegex(
            remover,
            r"\(TracingDataType::kHistory\),\n"
            r" +&history_task_tracker_\);\n"
            r"     \}\n"
            r"(\+    //[^\n]*\n)+"
            r"\+    boring::passport::RegistryAnswers::Get\(profile_\)"
            r"->ForgetAll\(\);\n"
            r"     if \(ClipboardRecentContent::",
        )
        self.assertIn(
            '+    "//components/boring/passport",', patch_part(folder + "BUILD.gn")
        )

    def test_private_windows_write_nothing(self):
        self.assertIn("in_memory_(context->IsOffTheRecord())", self.answers)
        edit = function(self.answers, "void RegistryAnswers::Edit(")
        memory = edit[edit.index("if (in_memory_)") : edit.index("ScopedDictPref")]
        self.assertIn("return;", memory)
        self.assertEqual(self.answers.count("ScopedDictPrefUpdate"), 1)
        prefs = code(CORE / "components" / "boring" / "core" / "boring_prefs.cc")
        self.assertIn("RegisterDictionaryPref(prefs::kPassportRegistryDates);", prefs)
        # Not among the settings copied to a folder.
        for path in (CORE / "components" / "boring" / "folder_copy").rglob("*.cc"):
            self.assertNotIn("registration_dates", text(path))
            self.assertNotIn("kPassportRegistryDates", text(path))


class PassportSourceTest(unittest.TestCase):
    def test_nothing_is_sent(self):
        # But by registry_check.cc, see RegistrySourceTest.
        for path in PASSPORT:
            body = code(path)
            for word in (
                "URLLoader",
                "SimpleURLLoader",
                "NetworkTrafficAnnotation",
                "url_loader_factory",
                "UMA_HISTOGRAM",
                "base::UmaHistogram",
            ):
                self.assertNotIn(word, body, f"{path.name} names {word}")

    def test_no_password_or_card_values(self):
        for path in PASSPORT:
            body = code(path)
            for word in (
                "password_value",
                "username_value",
                "FormFieldData",
                "FormData",
                ".value()",
                "GetLoginsWithAffiliations",
            ):
                if word == ".value()" and path.name == "boring_passport_tab_helper.cc":
                    # base::expected's value(): the list of entries, of which
                    # only two flags are read below.
                    continue
                self.assertNotIn(word, body, f"{path.name} names {word}")
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        consumer = helper[helper.index("OnGetPasswordStoreResultsOrErrorFrom(") :]
        consumer = consumer[: consumer.index("\n}\n")]
        fields = set(re.findall(r"credential\.(\w+)", consumer))
        self.assertEqual(fields, {"blocked_by_user", "match_type"})

    def test_card_question_is_fixed_isolated_and_one_way(self):
        # Item 56 + Phase 2: with autofill's parser off, the page is asked one
        # fixed read-only question in an isolated world returning a 2-bit mask
        # (bit 1: card field, bit 2: password/sign-in field). The answer never
        # reads field values, may only add cautionary facts, and never clears
        # a fact or changes the chip.
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        script = re.search(
            r"kAsksSensitiveFieldsScript\[\] =\s*((?:u\"(?:[^\"\\]|\\.)*\"\s*)+);",
            helper,
        )
        self.assertIsNotNone(script, "the question is one fixed constant")
        joined = "".join(re.findall(r"u\"((?:[^\"\\]|\\.)*)\"", script.group(1)))
        unescaped = joined.replace('\\"', '"')
        self.assertEqual(
            unescaped,
            '(document.querySelector(\'input[autocomplete*="cc-number" i],'
            'input[autocomplete*="cc-csc" i]\')?1:0)|'
            '(document.querySelector(\'input[type="password" i],'
            'input[autocomplete*="current-password" i],'
            'input[autocomplete*="new-password" i]\')?2:0)',
        )
        for forbidden in (".value", "innerText", "textContent", "fetch(", "XMLHttp"):
            self.assertNotIn(forbidden, unescaped)
        # Only the isolated world call, once, with the fixed text.
        self.assertEqual(len(re.findall(r"ExecuteJavaScript\w*\(", helper)), 1)
        call = helper[helper.index("ExecuteJavaScriptInIsolatedWorld(") :]
        call = call[: call.index("ISOLATED_WORLD_ID_CHROME_INTERNAL)")]
        self.assertIn("kAsksSensitiveFieldsScript,", call)
        # The answer: a 2-bit integer that can only set facts, never clear them.
        self.assertEqual(set(re.findall(r"result\.(\w+)", call)), {"is_int", "GetInt"})
        self.assertIn("facts_.asks_card = true;", call)
        self.assertIn("facts_.asks_password = true;", call)
        self.assertNotIn("asks_card = false", helper)
        self.assertNotIn("asks_password = false", helper)
        for word in ("LOG(", "VLOG(", "DVLOG("):
            self.assertNotIn(word, helper)
        # Only http and https frames, only when the parser is not running.
        ask = helper[helper.index("::AskFrameForSensitiveFields(") :]
        ask = ask[: ask.index("\n}\n")]
        self.assertIn("SchemeIsHTTPOrHTTPS()", ask)
        self.assertIn("AutofillParsesForms()", ask)
        page = helper[helper.index("::AskPageForSensitiveFields(") :]
        page = page[: page.index("\n}\n")]
        self.assertIn("AutofillParsesForms()", page)
        self.assertIn("GetPrimaryPage()", page)
        # The chip's inputs never read the card fact, and DecideChip never lets
        # renderer form booleans alter the chip.
        inputs = helper[helper.index("::Inputs(") :]
        inputs = inputs[: inputs.index("\n}\n")]
        self.assertNotIn("asks_card", inputs)
        words = code(PARTS / "passport_words.cc")
        decide = words[
            words.index("Chip DecideChip(") : words.index("Chip DecideLayout(")
        ]
        self.assertNotIn("asks_password", decide)

    def test_card_fact_reads_only_predicted_types(self):
        # Card and sign-in details: reads only predicted type, HTML input type
        # enum, and autocomplete attribute. Nothing a person types is read.
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        start = helper.index("::OnFieldTypesDetermined(")
        body = helper[start : helper.index("\n}\n", start)]
        self.assertIn("field->Type().GetTypes()", body)
        self.assertIn("CREDIT_CARD_NUMBER", body)
        self.assertIn("CREDIT_CARD_VERIFICATION_CODE", body)
        self.assertIn("FormControlType::kInputPassword", body)
        self.assertIn("IsPasswordAutocomplete(field->autocomplete_attribute())", body)
        self.assertIn("autofill::PASSWORD", body)
        # Only structural metadata accessors on fields, never typed values.
        self.assertEqual(
            set(re.findall(r"field->(\w+)", body)),
            {"Type", "form_control_type", "autocomplete_attribute"},
        )
        for path in PASSPORT:
            for word in ("LOG(", "DLOG(", "VLOG(", "DVLOG(", "base::debug"):
                self.assertNotIn(word, code(path), f"{path.name} names {word}")

    def test_chip_is_drawn_to_the_design_size(self):
        # Full capsule pill inside the full-pill address bar: 28 high,
        # padding 0 10, 7px dot, 7px gap, radius kChipHeight / 2.f.
        chip = text(VIEWS / "boring_passport_chip.cc")
        for line in (
            "kChipHeight = 28;",
            "kChipPadding = 10;",
            "kChipGap = 7;",
            "kDotSize = 7;",
            "kChipRadius = kChipHeight / 2.f;",
        ):
            self.assertIn(line, chip)
        self.assertIn("SEMIBOLD", chip)

    def test_mark_never_reaches_a_protection(self):
        for folder in ("scam", "adblock", "privacy", "guards"):
            for path in (CORE / "components" / "boring" / folder).rglob("*.cc"):
                self.assertNotIn("kPassportKnownSites", text(path), path.name)
        for path in (CORE / "components" / "boring" / "scam").rglob("*.h"):
            self.assertNotIn("kPassportKnownSites", text(path), path.name)
        bubble = code(VIEWS / "boring_passport_bubble.cc")
        for word in ("AllowHostForSession", "AllowLookalike", "kLookalikeAllowedSites"):
            self.assertNotIn(word, bubble)

    def test_host_is_the_committed_origin_never_page_text(self):
        bubble = code(VIEWS / "boring_passport_bubble.cc")
        self.assertIn("FormatUrlForSecurityDisplay", bubble)
        self.assertIn("GetLastCommittedURL", bubble)
        self.assertIn("ELIDE_HEAD", bubble)
        for path in PASSPORT:
            body = code(path)
            helper = path.name == "boring_passport_tab_helper.cc"
            if helper:
                # Item 56: the one fixed isolated-world question, whose bool
                # answer is pinned by test_card_question_is_fixed_isolated_and_one_way.
                body = body.replace("ExecuteJavaScriptInIsolatedWorld(", "")
            for word in (
                "GetTitle(",
                "GetFavicon",
                "ExecuteJavaScript",
                "GetTitle(" if helper else "GetVisibleURL()",
            ):
                self.assertNotIn(word, body, f"{path.name} names {word}")

    def test_chip_only_for_the_committed_page(self):
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        self.assertRegex(helper, r"GetVisibleURL\(\) != url")
        for check in (
            "HostStringIsLocalhost",
            "HostIsIPAddress",
            "IsHostnameNonUnique",
            "SchemeIsHTTPOrHTTPS",
        ):
            self.assertIn(check, helper)

    def test_chip_steps_aside_unless_secure_and_normal(self):
        # Item 52: anything but SECURE keeps Chromium's own indicator, and an
        # error page or Chromium's interstitial is never eligible.
        chip = code(VIEWS / "boring_passport_chip.cc")
        inputs = chip[chip.index("InputsFor(") :]
        inputs = inputs[: inputs.index("helper->Inputs(")]
        self.assertRegex(inputs, r"GetSecurityLevel\(\)\s*!=\s*security_state::SECURE")
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        eligible = helper[helper.index("::Eligible() const") :]
        eligible = eligible[: eligible.index("\n}\n")]
        self.assertRegex(
            eligible,
            r"GetPageType\(\)\s*!=\s*content::PAGE_TYPE_NORMAL\s*&&\s*!BlockedPage\(\)",
        )
        words = code(CORE / "components" / "boring" / "passport" / "passport_words.cc")
        decide = words[
            words.index("Chip DecideChip(") : words.index("Chip DecideLayout(")
        ]
        # The field's own state is checked before either soft chip is chosen.
        self.assertLess(decide.index("in.chromium_text"), decide.index("Chip::kKnown"))
        self.assertLess(decide.index("in.pending"), decide.index("Chip::kKnown"))

    def test_mark_is_the_exact_host_never_the_registrable_domain(self):
        # S-C10: a mark on one tenant host is not a mark on its siblings.
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        for name in ("::MarkedKnown() const", "::SetMarkedKnown("):
            body = helper[helper.index(name) :]
            body = body[: body.index("\n}\n")]
            self.assertNotIn("GetBlockingSite", body)
            self.assertNotIn("GetDomainAndRegistry", body)
            self.assertIn("OriginsOf(", body)
        self.assertIn("Origin::Create(url).host()", helper)

    def test_facts_are_held_per_origin_not_per_address(self):
        # Item 53: replaceState, pushState or a fragment cannot drop facts.
        for name in ("boring_passport_tab_helper.cc", "boring_passport_bubble.cc"):
            body = code(VIEWS / name)
            self.assertNotRegex(body, r"facts_?\.url\s*==", name)
            self.assertIn("FactsAreFor(", body, name)
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        self.assertRegex(helper, r"IsSameOriginWith\(url\)")
        self.assertRegex(
            helper, r"in\.pending\s*=\s*!same_page\s*\|\|\s*facts_\.pending > 0"
        )

    def test_test_hook_needs_its_switch(self):
        newtab = text(CORE / "components" / "boring" / "newtab" / "newtab_ui.cc")
        at = newtab.index('"passportTest"')
        self.assertIn("kPassportTestSwitch", newtab[at - 300 : at])
        bubble = code(VIEWS / "boring_passport_bubble.cc")
        run = bubble[bubble.index("base::Value RunPassportTestCommand(") :]
        self.assertIn("HasSwitch(kPassportTestSwitch)", run[:400])

    def test_scam_list_offers_no_mark(self):
        words = text(CORE / "components" / "boring" / "passport" / "passport_words.cc")
        scam = words[words.index("case Chip::kScamList:\n      // Not") :]
        self.assertIn("return {kLeaveThisSite};", scam[:200])

    def test_patch_hunks_are_marked(self):
        # After passport.patch was consolidated into bar.patch (and shared color
        # ID / toolbar BUILD.gn hubs collapsed into cui-colours / cui-toolbar),
        # check every hunk in passport's dedicated files and every passport hunk
        # in shared location_bar/color/toolbar files.
        passport_files = (
            "chrome/browser/browsing_data/BUILD.gn",
            "chrome/browser/browsing_data/chrome_browsing_data_remover_delegate.cc",
            "chrome/browser/ui/views/location_bar/location_bar_view.h",
            "chrome/browser/ui/views/location_bar/location_icon_view.cc",
        )
        checked = 0
        for rel in passport_files:
            for hunk in patch_part(rel).split("\n@@")[1:]:
                added = [line for line in hunk.splitlines() if line.startswith("+")]
                if added:
                    checked += 1
                    self.assertTrue(
                        any("boring" in line.lower() for line in added), hunk[:200]
                    )
        for patch_name, rel in (
            ("cui-colours.patch", "chrome/browser/ui/color/chrome_color_id.h"),
            ("cui-toolbar.patch", "chrome/browser/ui/views/toolbar/BUILD.gn"),
        ):
            body = text(patch_file(patch_name)).replace("\r\n", "\n")
            start = body.index(f"diff --git a/{rel} b/{rel}\n")
            end = body.find("\ndiff --git ", start)
            section = body[start:] if end == -1 else body[start:end]
            for hunk in section.split("\n@@")[1:]:
                added = [line for line in hunk.splitlines() if line.startswith("+")]
                if added and any("passport" in line.lower() for line in added):
                    checked += 1
                    self.assertTrue(
                        any("boring" in line.lower() for line in added), hunk[:200]
                    )
        for rel in (
            "chrome/browser/ui/views/location_bar/BUILD.gn",
            "chrome/browser/ui/views/location_bar/location_bar_view.cc",
        ):
            for hunk in patch_part(rel).split("\n@@")[1:]:
                added = [line for line in hunk.splitlines() if line.startswith("+")]
                if added and any("passport" in line.lower() for line in added):
                    checked += 1
                    self.assertTrue(
                        any("boring" in line.lower() for line in added), hunk[:200]
                    )
        self.assertGreaterEqual(checked, 10)

    def test_card_question_skips_frames_with_javascript_blocked(self):
        # Ledger 59 (S-D7): checked before the isolated-world script runs.
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        ask = helper[
            helper.index("void BoringPassportTabHelper::AskFrameForSensitiveFields(") :
        ]
        ask = ask[: ask.index("\n}\n")]
        self.assertIn("ContentSettingsType::JAVASCRIPT", helper)
        self.assertLess(
            ask.index("JavaScriptBlocked("),
            ask.index("ExecuteJavaScriptInIsolatedWorld"),
        )

    def test_known_days_come_from_the_rule_not_daily_counts(self):
        # Ledger 58 (S-D2): days are counted by CountKnownDays from visit rows
        # with their transitions, read on the history thread and cancelable.
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        self.assertIn("ScheduleDBTask(", helper)
        self.assertIn("&tracker_", helper[helper.index("ScheduleDBTask(") :][:600])
        self.assertIn("CountKnownDays(", helper)
        self.assertNotIn("days_with_visits", helper)
        self.assertIn("FirstShown(url)", helper)

    def test_open_passport_gains_a_late_card_row(self):
        # Ledger 59 (S-D3): late card or password form answers update both rows
        # and the composite risk callout in an open Passport bubble.
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        found = helper[
            helper.index("void BoringPassportTabHelper::SensitiveFieldFactFound(") :
        ]
        self.assertIn(
            "BoringPassportBubble::FactsChangedFor(", found[: found.index("\n}\n")]
        )
        self.assertEqual(helper.count("asks_card = true;"), 2)
        self.assertEqual(helper.count("asks_password = true;"), 2)
        self.assertEqual(helper.count("SensitiveFieldFactFound();"), 2)

    def test_shelf_rechecks_a_download_at_the_press(self):
        # Ledger 59 (Shelf): the row was built earlier; the press checks again.
        shelf = code(
            CORE
            / "chromium_src"
            / "chrome"
            / "browser"
            / "ui"
            / "views"
            / "side_panel"
            / "boring_shelf"
            / "boring_shelf_view.cc"
        )
        press = shelf[shelf.index("void BoringShelfView::ActivateDownload(") :]
        press = press[: press.index("\n}\n")]
        # Wave 22C centralized the download recheck into
        # IsDisplayableCompletedDownload(item), called strictly before OpenDownload().
        self.assertLess(
            press.index("IsDisplayableCompletedDownload(item)"),
            press.index("OpenDownload()"),
        )
        helper = shelf[shelf.index("bool IsDisplayableCompletedDownload(") :]
        helper = helper[: helper.index("\n}\n")]
        for word in (
            "COMPLETE",
            "IsDangerous()",
            "IsInsecure()",
            "GetFileExternallyRemoved()",
        ):
            self.assertIn(word, helper, word)

    def test_soft_lookalike_heuristics_and_punycode_cue_are_offline(self):
        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        soft = function(helper, "bool IsSoftLookalikeMatch(")
        for match_type in (
            "kSkeletonMatchTop500",
            "kSkeletonMatchTop5k",
            "kFailedSpoofChecks",
            "kCharacterSwapTop500",
            "kComboSquatting",
        ):
            self.assertIn(match_type, soft)
        engaged = function(helper, "void BoringPassportTabHelper::OnEngagedSites(")
        self.assertIn("IsSoftLookalikeMatch(type)", engaged)
        self.assertIn("ShouldBlockBySpoofCheckResult(info)", engaged)
        puny = function(helper, "bool HasPunycodeSpoofFallback(")
        self.assertIn("UnsafeIDNToUnicodeWithDetails(", puny)
        self.assertIn("HasPunycodeSpoofFallback(", helper)
        bubble = code(VIEWS / "boring_passport_bubble.cc")
        rows = function(
            bubble,
            "std::vector<BoringPassportBubble::Row> BoringPassportBubble::MakeRows(",
        )
        self.assertIn("in.punycode_spoof = same_page && facts.punycode_spoof;", rows)
        self.assertIn("facts.punycode_spoof", rows)

    def test_zero_auto_network_invariant(self):
        # Pure offline core files must stay Chromium-free and network-free.
        for path in (
            PARTS / "passport_words.h",
            PARTS / "passport_words.cc",
            PARTS / "risk_explainer.h",
            PARTS / "risk_explainer.cc",
        ):
            body = code(path)
            for forbidden in (
                "services/network/",
                "net/",
                "content/",
                "url/gurl.h",
                "URLLoader",
                "ResourceRequest",
                "DownloadToString",
                "socket",
                "winhttp",
                "wininet",
            ):
                self.assertNotIn(forbidden, body, f"{path.name} names {forbidden}")

        # Tab helper, chip, and bubble constructor/risk summary must NEVER kick
        # off any network request automatically (RDAP stays strictly on button
        # press in CheckRegistry).
        bubble = code(VIEWS / "boring_passport_bubble.cc")
        for fn in (
            "BoringPassportBubble::BoringPassportBubble(",
            "BoringPassportBubble::MakeRows(",
            "BoringPassportBubble::MakeRiskSummary(",
            "BoringPassportBubble::FactsChangedFor(",
            "BoringPassportBubble::Show(",
        ):
            body = function(bubble, fn)
            self.assertNotIn("RegistryCheck", body, fn)
            self.assertNotIn("CheckRegistry", body, fn)
            self.assertNotIn("URLLoader", body, fn)

        helper = code(VIEWS / "boring_passport_tab_helper.cc")
        self.assertNotIn("RegistryCheck", helper)
        self.assertNotIn("URLLoader", helper)

    def test_risk_explainer_integrated_in_bubble(self):
        bubble = code(VIEWS / "boring_passport_bubble.cc")
        summary = function(bubble, "BoringPassportBubble::MakeRiskSummary(")
        for signal in (
            "facts.lookalike",
            "facts.punycode_spoof",
            "facts.asks_card",
            "facts.asks_password",
            "IsRecent(*registry_answer_, now)",
            "!ConnectionPrivate(contents)",
            "TakeoverTabHelper::LooksLikeScam(contents)",
            "boring::passport::ExplainRisk(in)",
        ):
            self.assertIn(signal, summary)

        contents = function(bubble, "BoringPassportBubble::MakeContents(")
        # Composite risk callout renders at the top, above the fact rows.
        self.assertLess(contents.index("risk_view_"), contents.index("facts_view_"))
        self.assertIn("FillRiskCallout();", contents)

        callout = function(bubble, "void BoringPassportBubble::FillRiskCallout(")
        self.assertIn("RiskSeverity::kCaution", callout)
        self.assertIn("RiskSeverity::kHighRisk", callout)

        redraw = function(bubble, "void BoringPassportBubble::RedrawFacts(")
        self.assertIn("FillRiskCallout();", redraw)

        closed = function(bubble, "void BoringPassportBubble::OnClosed(")
        self.assertIn("risk_view_ = nullptr;", closed)

    def test_no_em_dashes_or_browser_names_in_words(self):
        for path in PASSPORT:
            for literal in re.findall(r'\bu"([^"]*)"', code(path)):
                self.assertNotIn("—", literal)
                self.assertNotIn("Chrom", literal)


if __name__ == "__main__":
    unittest.main()
