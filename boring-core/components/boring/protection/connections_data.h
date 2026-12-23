// Copyright 2026 boring. BSD style license.

// A copy of connections.json for the Protection page to read. Written
// by tools/check_connections.py --write, which CI runs in check mode, so
// the two cannot drift. Do not edit by hand. (Not listed in BUILD.gn on
// purpose: it is only included, and a BUILD.gn change would force a
// full regenerate of the build files.)

#ifndef COMPONENTS_BORING_PROTECTION_CONNECTIONS_DATA_H_
#define COMPONENTS_BORING_PROTECTION_CONNECTIONS_DATA_H_

namespace boring {

inline constexpr char kConnectionsJson[] = R"json({
  "comment": "Every connection the browser makes on its own. The Protection page, net_audit.py and tools/check_connections.py all read this file. After editing it run: python boring-core/tools/check_connections.py --write",
  "connections": [
    {
      "id": "secure_dns",
      "label": "Secure DNS",
      "hosts": ["dns.quad9.net"],
      "why": "Looks up site addresses privately. Also blocks known scam sites. A site that cannot be found is asked about once more, to tell a blocked one from a typo.",
      "off_note": "With this off, scam blocking gets weaker. The check for trackers hidden behind a site's own address also stops.",
      "switch": {
        "kind": "local_state",
        "pref": "dns_over_https.mode",
        "on": "secure",
        "off": "off"
      },
      "scenario": "idle",
      "code": [
        "chromium_src/chrome/browser/boring/privacy_bridge.cc",
        "components/boring/scam/quad9_block_checker.cc",
        "components/boring/scam/quad9_block_checker.h",
        "patches/154/privacy-defaults.patch",
        "patches/157/privacy-defaults.patch",
        "patches/158/privacy-defaults.patch",
        "patches/159/privacy-defaults.patch",
        "patches/privacy-defaults.patch"
      ]
    },
    {
      "id": "blocking_lists",
      "label": "Blocking and scam lists",
      "hosts": [
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com"
      ],
      "why": "Refreshes scam and phishing lists daily and ad blocking lists weekly. No account, no cookie.",
      "switch": {
        "kind": "profile",
        "pref": "boring.list_updates",
        "on": true,
        "off": false
      },
      "scenario": "lists",
      "code": [
        "components/boring/lists/list_updater.cc",
        "components/boring/lists/list_updater.h",
        "components/boring/lists/scriptlet_updater.cc",
        "components/boring/lists/scriptlet_updater.h"
      ]
    },
    {
      "id": "browser_updates",
      "label": "Browser updates",
      "hosts": ["jd-d3v.github.io"],
      "why": "Asks once a day whether a newer version exists.",
      "switch": {
        "kind": "updater"
      },
      "scenario": "idle",
      "code": ["components/boring/update/browser_updater.cc"]
    },
    {
      "id": "web_store",
      "label": "Chrome Web Store",
      "hosts": ["clients2.google.com"],
      "why": "Only while you have store add-ons. Checks for their updates.",
      "switch": {
        "kind": "extension",
        "extension_id": "ocaahdebbfolfmndjeplogmgcagdmblk"
      },
      "scenario": "idle",
      "code": []
    }
  ],
  "user_connections": [
    {
      "id": "own_lists",
      "label": "Filter lists you added",
      "why": "Downloads each list you added, when you add it and then about once a week. No account, no cookie. The address of each one is shown on its row.",
      "code": ["components/boring/adblock/custom_rules.cc"]
    },
    {
      "id": "registry_date",
      "label": "Check registration date",
      "why": "Only when you press it, on the Passport of a site that is new to you. Asks the registry that runs the site's ending, such as .shop, when the site was registered. It sees the site's name and your IP address. No account, no cookie.",
      "hosts_file": "components/boring/passport/rdap_bootstrap.inc",
      "code": [
        "components/boring/passport/registry_check.cc",
        "components/boring/passport/registry_check.h"
      ]
    },
    {
      "id": "translate_models",
      "label": "On-device translation models",
      "hosts": [
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com"
      ],
      "why": "Only when you press Translate on a page whose language files are not yet on this device. Downloads the verified Bergamot/Opus-MT language files over HTTPS and checks their SHA-256 hashes before saving them locally. Pages are always translated on your device; no page text is ever sent. No account, no cookie.",
      "code": [
        "components/boring/translate/model_store.cc",
        "components/boring/translate/model_store.h",
        "components/boring/translate/pack_downloader.cc",
        "components/boring/translate/pack_downloader.h",
        "components/boring/translate/translate_tab_helper.cc",
        "components/boring/translate/translate_tab_helper.h"
      ]
    },
    {
      "id": "spellcheck_packs",
      "label": "Additional spellcheck dictionaries",
      "hosts": [
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com"
      ],
      "why": "Only when you choose to add a spellcheck language beyond English. Downloads the signed dictionary pack from the GitHub Release packs tag over HTTPS and verifies its signature and SHA-256 hash before saving it locally. Spellchecking always runs on your device; no typed text is ever sent. No account, no cookie.",
      "code": [
        "components/boring/translate/pack_downloader.cc",
        "components/boring/translate/pack_downloader.h"
      ]
    },
    {
      "id": "hibp_breach_check",
      "label": "Password breach check (Have I Been Pwned)",
      "hosts": ["api.pwnedpasswords.com"],
      "why": "Only when you click Check for breaches on a password. Computes the SHA-1 hash on your device and sends only the first 5 characters to Have I Been Pwned using k-Anonymity with response padding, then checks the rest locally. Your password and full hash never leave this device. No account, no cookie.",
      "code": [
        "components/boring/password_hygiene/hibp_client.cc",
        "components/boring/password_hygiene/hibp_client.h"
      ]
    },
    {
      "id": "self_host_sync",
      "label": "Self-hosted sync server",
      "hosts": [],
      "why": "Only when you configure and turn on your own self-hosted sync server in Settings. Connects only to the address you enter, sending end-to-end encrypted data with the token you provide. Never runs in private windows and sends nothing by default. No third-party account, no cookie.",
      "code": [
        "components/boring/sync/self_host_sync_client.cc",
        "components/boring/sync/self_host_sync_client.h"
      ]
    },
    {
      "id": "container_proxy",
      "label": "Per-container proxy routing",
      "hosts": [],
      "why": "Only when you configure a proxy server for a Cookie Container. Routes traffic from tabs in that container through the local, VPN, or proxy address you enter. Never stores proxy passwords, never uses automatic PAC scripts, and makes zero connections by default. No third-party account, no cookie.",
      "code": [
        "components/boring/containers/container_proxy.cc",
        "components/boring/containers/container_proxy.h",
        "components/boring/containers/container_service.cc",
        "components/boring/containers/container_service.h"
      ]
    },
    {
      "id": "doh_provider_picker",
      "label": "Secure DNS provider picker",
      "hosts": [
        "dns.quad9.net",
        "cloudflare-dns.com",
        "dns.mullvad.net"
      ],
      "why": "Only when you choose an alternative Secure DNS provider or enter a custom HTTPS DNS-over-HTTPS template on the Protection page. Quad9 Filtered stays the default; Cloudflare, Mullvad, and custom templates are strictly opt-in and never contacted unless selected in a normal window.",
      "code": [
        "components/boring/privacy/doh_providers.cc",
        "components/boring/privacy/doh_providers.h"
      ]
    }
  ]
})json";

}  // namespace boring

#endif  // COMPONENTS_BORING_PROTECTION_CONNECTIONS_DATA_H_
