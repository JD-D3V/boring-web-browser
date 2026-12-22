"""Chromium features that flipped on from 154 to 158 and that this
build keeps off (ledger 113, 114, 115, 119, 121, 122). The patch text is
what is checked; the smoke smoke_feature_defaults.py checks the browser."""

import re
import unittest
from pathlib import Path

from newest_set import TREE
from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PATCHES = CORE / "patches"
PATCH = patch_file("feature-defaults.patch")
# For the checks that read the source tree.
ABOUT_FLAGS = TREE / "chrome" / "browser" / "about_flags.cc"
# What turns on the things kBoringAlwaysOffFeatures keeps off: Chromium asks
# these functions, and any one of their features being on is enough.
GATES = (
    ("components/contextual_tasks/public/features.cc", "IsContextualTasksUIEnabled"),
    ("chrome/browser/ui/ui_features.cc", "ShouldUseActionsForBrowserCommands"),
)


def added(path):
    return "\n".join(
        line[1:]
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )


def names(text, array):
    body = re.search(array + r"\[\] = \{(.*?)\};", text, re.S).group(1)
    return re.findall(r'"([^"]+)"', body)


def gate_features(source, function):
    """Names of the features `function` asks, as the feature list knows them.
    A function that does more than narrow with an early `return false` guard
    and join feature checks with || raises, so someone reads it before this
    says it is covered."""
    body = re.search(rf"^bool {function}\(\) \{{\n(.*?)^\}}", source, re.S | re.M)
    if not body:
        raise ValueError(f"no {function}()")
    # Pure narrowing guards (`if (!Pred()) { return false; }`) can only keep
    # the gate off, never turn it on.
    body_text = re.sub(
        r"if\s*\(\s*!\w+\(\)\s*\)\s*\{\s*return\s+false;\s*\}", "", body.group(1)
    )
    asked = re.compile(r"base::FeatureList::IsEnabled\(\s*(?:\w+::)*(k\w+)\s*\)")
    rest = re.sub(r"\s+|\|\||;|\breturn\b", "", asked.sub("", body_text))
    if rest:
        raise ValueError(f"{function}() also does: {rest}")
    found = []
    for constant in asked.findall(body.group(1)):
        feature = re.search(
            rf'\bBASE_FEATURE\(\s*{constant}\s*,\s*(?:"([^"]+)")?', source
        )
        if not feature:
            raise ValueError(f"{constant} is not defined beside {function}()")
        found.append(feature.group(1) or constant[1:])
    return found


def feature_name(entry):
    """BoringFeatureName: "*Name<Trial:param/value" -> "Name"."""
    return re.split(r"[<:]", entry.removeprefix("*"), maxsplit=1)[0]


def keep_off(
    always,
    default,
    enabled,
    disabled,
    default_on=(),
    allow_web_app_install_apis=False,
    web_app_install_features=(),
    default_params=(),
):
    """BoringKeepFeaturesOff, step for step, on lists of entries. The test
    above pins the C++ lines this follows."""
    enabled = [e for e in enabled if feature_name(e) not in always]
    disabled = [e for e in disabled if feature_name(e) not in always]
    named = {feature_name(e) for e in enabled + disabled}
    disabled += list(always)
    disabled += [
        n
        for n in default
        if not (allow_web_app_install_apis and n in web_app_install_features)
        and n not in named
    ]
    enabled += [n for n in default_on if n not in named]
    enabled += [e for e in default_params if feature_name(e) not in named]
    return enabled, disabled


BLINK_FEATURES = (
    TREE
    / "third_party"
    / "blink"
    / "renderer"
    / "platform"
    / "runtime_enabled_features.json5"
)


def blink_entry(source, name):
    """The json5 entry of Blink feature `name`, as text, or None."""
    match = re.search(r'\{[^{}]*?name: "' + re.escape(name) + r'",?[^{}]*\}', source)
    return match.group(0) if match else None


class FeatureDefaultsTest(unittest.TestCase):
    def setUp(self):
        self.text = added(PATCH)

    def test_in_series(self):
        series = (PATCHES / "series").read_text(encoding="utf-8").split()
        self.assertIn("feature-defaults.patch", series)

    def test_always_off_cannot_be_turned_on(self):
        # 113: the contextual tasks panel has none of our tab helpers.
        # 119: with the action path our menu commands are disabled.
        self.assertEqual(
            names(self.text, "kBoringAlwaysOffFeatures"),
            [
                "ContextualTasks",
                "ContextualTasksSidePanel",
                "ContextualTasksRearchitecture",
                "ContextualTasksSidePanelRearchitecture",  # a gate from 158
                "UseActionsForBrowserCommands",
                "AppMenuGlowUp",
            ],
        )
        # Taken out of --enable-features, not just added to the disable list:
        # an enable on the command line wins over a disable.
        self.assertIn("std::erase_if(enabled", self.text)

    @unittest.skipUnless(ABOUT_FLAGS.exists(), "no source tree (BORING_SRC)")
    def test_always_off_has_every_feature_the_gates_ask(self):
        # 158 gave IsContextualTasksUIEnabled() a fourth feature with a flag
        # of its own; off the list, it opened the panel again.
        always = names(self.text, "kBoringAlwaysOffFeatures")
        asked = []
        for path, function in GATES:
            source = (TREE / path).read_text(encoding="utf-8")
            asked += gate_features(source, function)
        self.assertEqual(sorted(set(asked) - set(always)), [])

    def test_gate_features_reads_names_and_refuses_the_rest(self):
        source = (
            "BASE_FEATURE(kOne, base::FEATURE_ENABLED_BY_DEFAULT);\n"
            'BASE_FEATURE(kTwo,\n             "Second",\n'
            "             base::FEATURE_DISABLED_BY_DEFAULT);\n"
            "bool IsOn() {\n"
            "  if (!IsSupported()) {\n"
            "    return false;\n"
            "  }\n"
            "  return base::FeatureList::IsEnabled(kOne) ||\n"
            "         base::FeatureList::IsEnabled(ns::kTwo);\n}\n"
            "bool IsForced() {\n"
            "  if (IsSpecial()) {\n"
            "    return true;\n"
            "  }\n"
            "  return base::FeatureList::IsEnabled(kOne);\n}\n"
            "bool IsMore() {\n"
            "  return base::FeatureList::IsEnabled(kOne) || IsOther();\n}\n"
            "bool IsElsewhere() {\n"
            "  return base::FeatureList::IsEnabled(kThree);\n}\n"
        )
        self.assertEqual(gate_features(source, "IsOn"), ["One", "Second"])
        for function in ("IsForced", "IsMore", "IsElsewhere", "IsGone"):
            with self.subTest(function), self.assertRaises(ValueError):
                gate_features(source, function)

    def test_always_off_ignores_how_the_command_line_names_it(self):
        # 127: "*Name" is "use the default" (on for UseActionsForBrowserCommands
        # on 157), and "Name<Trial" or "Name:param/value" name it too. Every
        # form leaves both lists and the plain name is disabled, with no
        # "already named" shortcut for this list.
        self.assertIn("std::erase_if(enabled, always_off);", self.text)
        self.assertIn("std::erase_if(disabled, always_off);", self.text)
        loop = re.search(
            r"for \(const char\* name : kBoringAlwaysOffFeatures\) \{(.*?)\n  \}",
            self.text,
            re.S,
        ).group(1)
        self.assertEqual(loop.strip(), "disabled.push_back(name);")
        always = names(self.text, "kBoringAlwaysOffFeatures")
        default = names(self.text, "kBoringDefaultOffFeatures")
        cases = [
            ([], ["*UseActionsForBrowserCommands"]),
            (["UseActionsForBrowserCommands<Trial"], []),
            (["UseActionsForBrowserCommands:param/value"], []),
            (["*ContextualTasks"], ["*UseActionsForBrowserCommands<Trial"]),
            (["ContextualTasks"], []),
        ]
        for enable, disable in cases:
            on, off = keep_off(always, default, enable, disable)
            with self.subTest(enable=enable, disable=disable):
                for name in always:
                    self.assertEqual(off.count(name), 1)
                    self.assertFalse([e for e in on if feature_name(e) == name])
                    self.assertEqual(
                        [e for e in off if feature_name(e) == name], [name]
                    )

    def test_default_off_keeps_the_already_named_rule(self):
        default = names(self.text, "kBoringDefaultOffFeatures")
        always = names(self.text, "kBoringAlwaysOffFeatures")
        self.assertIn("if (!named.contains(name)) {", self.text)
        on, off = keep_off(always, default, ["ExtensionsPinnedByDefault"], [])
        self.assertIn("ExtensionsPinnedByDefault", on)
        self.assertNotIn("ExtensionsPinnedByDefault", off)
        on, off = keep_off(always, default, [], ["*SessionRestoreInfobar"])
        self.assertEqual(off.count("SessionRestoreInfobar"), 0)

    def test_default_off_as_on_154(self):
        self.assertEqual(
            names(self.text, "kBoringDefaultOffFeatures"),
            [
                "ExtensionsPinnedByDefault",  # 115
                "IPH_VerticalTabsExpandOnHoverFeature",  # 122
                "NtpSimplificationBookmarkBar",  # 114
                "SessionRestoreInfobar",  # 121
                "SeparateDefaultAndPinPrompt",  # 129, Q52
                "PdfInfoBar",  # 131, Q56
                "DefaultBrowserChangedOsNotification",  # on from 158
                "ReadAnythingOmniboxChip",  # on from 158
                "ThreeDSecureTelemetry",  # on from 158
                "CacheSharingForPervasiveResources",  # on from 158
                "InstallElement",  # on from 158
                "WebAppInstallation",  # on from 158
                "SkiaGraphite",  # on from 158
                "LensOverlay",  # dead with Google chosen, 157 had it too
                "AimEnabled",  # the same
            ],
        )

    def test_pin_prompt_feature_is_off_unless_named(self):
        # Q52: Chromium's "Pin to your taskbar" infobar on a later start is
        # offered by the separate default and pin prompt feature (on for
        # Windows on 157) even when the browser is not the default one.
        default = names(self.text, "kBoringDefaultOffFeatures")
        always = names(self.text, "kBoringAlwaysOffFeatures")
        self.assertNotIn("SeparateDefaultAndPinPrompt", always)
        on, off = keep_off(always, default, [], [])
        self.assertIn("SeparateDefaultAndPinPrompt", off)
        on, off = keep_off(always, default, ["SeparateDefaultAndPinPrompt"], [])
        self.assertIn("SeparateDefaultAndPinPrompt", on)
        self.assertNotIn("SeparateDefaultAndPinPrompt", off)

    def test_pdf_default_bar_is_off_unless_named(self):
        # Q56: with the default browser and pin bars held off, the "Set as
        # default PDF viewer" infobar that is chained after them (infobar_utils.cc)
        # would be the one bar left on a later start.
        default = names(self.text, "kBoringDefaultOffFeatures")
        always = names(self.text, "kBoringAlwaysOffFeatures")
        self.assertNotIn("PdfInfoBar", always)
        on, off = keep_off(always, default, [], [])
        self.assertIn("PdfInfoBar", off)
        on, off = keep_off(always, default, ["PdfInfoBar"], [])
        self.assertIn("PdfInfoBar", on)
        self.assertNotIn("PdfInfoBar", off)

    def test_default_on_as_on_158_0_8127_88(self):
        # 158.0.8127.107 set the drag threshold defence from "stable" to
        # "test" (upstream 38bf8f2f1e, Android lost clicks). Release 4 was
        # proved on .88 with it on, so this build keeps it on.
        self.assertEqual(
            names(self.text, "kBoringDefaultOnFeatures"),
            ["DragThresholdRequiresMouseMovement"],
        )

    def test_default_on_is_on_unless_named(self):
        default = names(self.text, "kBoringDefaultOffFeatures")
        always = names(self.text, "kBoringAlwaysOffFeatures")
        on_list = names(self.text, "kBoringDefaultOnFeatures")
        self.assertRegex(
            self.text,
            r"for \(const char\* name : kBoringDefaultOnFeatures\) \{\n"
            r"    if \(!named\.contains\(name\)\) \{\n"
            r"      enabled\.push_back\(name\);",
        )
        name = "DragThresholdRequiresMouseMovement"
        on, off = keep_off(always, default, [], [], on_list)
        self.assertIn(name, on)
        self.assertNotIn(name, off)
        on, off = keep_off(always, default, [], [name], on_list)
        self.assertNotIn(name, on)
        self.assertIn(name, off)
        on, off = keep_off(always, default, [], ["*" + name], on_list)
        self.assertNotIn(name, on)
        # The new enables reach the command line even when none was given.
        self.assertIn("if (!enabled.empty()) {", self.text)
        self.assertLess(
            self.text.index("kBoringDefaultOnFeatures) {"),
            self.text.index("command_line->RemoveSwitch(switches::kEnableFeatures);"),
        )

    @unittest.skipUnless(BLINK_FEATURES.exists(), "no source tree (BORING_SRC)")
    def test_drag_threshold_defence_is_on(self):
        # Either Chromium ships it on, or our default-on list turns it on.
        source = BLINK_FEATURES.read_text(encoding="utf-8")
        entry = blink_entry(source, "DragThresholdRequiresMouseMovement")
        self.assertIsNotNone(entry, "Blink no longer has the drag threshold feature")
        if re.search(r'status:\s*"stable"', entry):
            return
        self.assertIn(
            "DragThresholdRequiresMouseMovement",
            names(self.text, "kBoringDefaultOnFeatures"),
        )

    @unittest.skipUnless(BLINK_FEATURES.exists(), "no source tree (BORING_SRC)")
    def test_default_on_names_can_be_switched(self):
        # --enable-features reaches a Blink feature only through the
        # base::Feature generated with its name; base_feature: "none" has none.
        source = BLINK_FEATURES.read_text(encoding="utf-8")
        for name in names(self.text, "kBoringDefaultOnFeatures"):
            with self.subTest(name=name):
                entry = blink_entry(source, name)
                self.assertIsNotNone(entry)
                self.assertNotRegex(entry, r"base_feature:")

    def test_blink_entry_reads_one_entry(self):
        source = (
            '{\n  name: "One",\n  status: "stable",\n},\n'
            '{\n  // a note\n  name: "Two",\n  status: "test"\n},\n'
        )
        self.assertIn('status: "test"', blink_entry(source, "Two"))
        self.assertNotIn('"One"', blink_entry(source, "Two"))
        self.assertIsNone(blink_entry(source, "Three"))

    @unittest.skipUnless(ABOUT_FLAGS.exists(), "no source tree (BORING_SRC)")
    def test_always_off_flags_cannot_bypass_via_params_entry(self):
        # F3: for a FEATURE_WITH_PARAMS_VALUE_TYPE entry (such as
        # ContextualTasks in 159), chrome://flags registers its trial override
        # in SetUpFieldTrials() before the command line is read, and the first
        # override wins. BoringDisableAlwaysOff(feature_list.get()) must run
        # before RegisterAllFeatureVariationParameters so those entries cannot
        # turn an always-off feature back on.
        flags = ABOUT_FLAGS.read_text(encoding="utf-8")
        entries = re.findall(r"\b(FEATURE_\w*TYPE)\(\s*([\w:]+)", flags)
        self.assertTrue(entries, "about_flags.cc has no FEATURE_*TYPE entries")
        always = names(self.text, "kBoringAlwaysOffFeatures")
        found = 0
        has_params = False
        for macro, feature in entries:
            constant = feature.rsplit("::", 1)[-1]
            for name in always:
                if constant == "k" + name:
                    found += 1
                    with self.subTest(feature=name):
                        self.assertIn(
                            macro,
                            ("FEATURE_VALUE_TYPE", "FEATURE_WITH_PARAMS_VALUE_TYPE"),
                        )
                    if macro == "FEATURE_WITH_PARAMS_VALUE_TYPE":
                        has_params = True
        self.assertGreater(found, 0, "no about_flags entry found for any name")
        if has_params:
            raw = PATCH.read_text(encoding="utf-8")
            self.assertIn("BoringDisableAlwaysOff(feature_list.get());", self.text)
            self.assertIn("feature_list->InitFromCommandLine(", self.text)
            self.assertLess(
                raw.index("BoringDisableAlwaysOff(feature_list.get());"),
                raw.index("flags_ui::PrefServiceFlagsStorage flags_storage("),
            )
            creator = (
                TREE
                / "chrome"
                / "browser"
                / "metrics"
                / "chrome_feature_list_creator.cc"
            ).read_text(encoding="utf-8")
            self.assertLess(
                creator.index("BoringDisableAlwaysOff(feature_list.get());"),
                creator.index("RegisterAllFeatureVariationParameters("),
            )

    def test_runs_before_the_feature_list_is_built(self):
        self.assertIn(
            "BoringKeepFeaturesOff(base::CommandLine::ForCurrentProcess(),\n"
            "                        local_state_.get());",
            self.text,
        )
        raw = PATCH.read_text(encoding="utf-8")
        self.assertIn("flags_ui::kAddSentinels);\n+  BoringKeepFeaturesOff", raw)

    def test_web_app_install_apis_opt_in_pref_and_explicit_disable(self):
        self.assertEqual(
            names(self.text, "kBoringWebAppInstallFeatures"),
            ["InstallElement", "WebAppInstallation"],
        )
        self.assertIn("boring::prefs::kBoringWebAppInstallApis", self.text)
        self.assertIn(
            "local_state->FindPreference(boring::prefs::kBoringWebAppInstallApis)",
            self.text,
        )
        always = names(self.text, "kBoringAlwaysOffFeatures")
        default = names(self.text, "kBoringDefaultOffFeatures")
        pwa_apis = names(self.text, "kBoringWebAppInstallFeatures")

        # Default (pref false / null local_state): both site-driven APIs stay off.
        on, off = keep_off(
            always,
            default,
            [],
            [],
            allow_web_app_install_apis=False,
            web_app_install_features=pwa_apis,
        )
        self.assertIn("InstallElement", off)
        self.assertIn("WebAppInstallation", off)

        # Opt-in pref true: omitted from auto-disabled list.
        on, off = keep_off(
            always,
            default,
            [],
            [],
            allow_web_app_install_apis=True,
            web_app_install_features=pwa_apis,
        )
        self.assertNotIn("InstallElement", off)
        self.assertNotIn("WebAppInstallation", off)

        # Explicit --disable-features is still honored even when pref is true.
        on, off = keep_off(
            always,
            default,
            [],
            ["InstallElement"],
            allow_web_app_install_apis=True,
            web_app_install_features=pwa_apis,
        )
        self.assertIn("InstallElement", off)
        self.assertNotIn("WebAppInstallation", off)

    def test_pdf_ink2_extra_styles_enabled_outside_blink_default_on_list(self):
        params = names(self.text, "kBoringDefaultFeatureParams")
        self.assertEqual(params, ["PdfInk2:text-annotations-extra-styles/true"])
        self.assertNotIn("PdfInk2", names(self.text, "kBoringDefaultOnFeatures"))
        self.assertNotIn("signatures/true", self.text)
        always = names(self.text, "kBoringAlwaysOffFeatures")
        default = names(self.text, "kBoringDefaultOffFeatures")
        default_on = names(self.text, "kBoringDefaultOnFeatures")
        on, off = keep_off(always, default, [], [], default_on, default_params=params)
        self.assertIn("PdfInk2:text-annotations-extra-styles/true", on)
        # User naming PdfInk2 on the command line overrides our default param.
        on2, off2 = keep_off(
            always, default, [], ["PdfInk2"], default_on, default_params=params
        )
        self.assertNotIn("PdfInk2:text-annotations-extra-styles/true", on2)
        self.assertIn("PdfInk2", off2)

    def test_side_tabs_do_not_expand_on_hover(self):
        text = added(patch_file("shell-defaults.patch"))
        self.assertRegex(
            text,
            r"RegisterBooleanPref\(prefs::kVerticalTabsExpandOnHoverEnabled,\s*false\)",
        )

    def test_no_em_dash(self):
        self.assertNotIn("—", PATCH.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
