// Copyright 2026 boring. BSD style license.

// Standalone C++20 hot-path micro-benchmark harness for Boring Browser's
// pure-C++ security, privacy, startup-cache, and encrypted-sync engines.
//
// Compiled with clang-cl (/O2) on Windows or clang++ (-O2) on POSIX by
// boring-core/tools/bench/run_microbench.py. Emits clean JSON on stdout.

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/adblock/startup_cache.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/privacy/link_unwrapper.h"
#include "components/boring/privacy/privacy_shields_v2.h"
#include "components/boring/reader/article_archiver.h"
#include "components/boring/scam/bitb_oauth_guard.h"
#include "components/boring/scam/login_impersonation.h"
#include "components/boring/search/search_bangs.h"

namespace {

volatile uint64_t g_bench_sink = 0;

template <typename T>
inline void DoNotOptimize(const T& value) {
  g_bench_sink ^= static_cast<uint64_t>(value);
}

struct BenchConfig {
  size_t iters = 500;
  size_t deserialize_iters = 60;
  size_t crypto_iters = 40;
  size_t warmup = 64;
  std::string only;
};

struct BenchResult {
  std::string name;
  size_t iterations = 0;
  size_t batch_size = 1;
  double p50_us = 0.0;
  double p95_us = 0.0;
  double mean_us = 0.0;
  double ops_per_sec = 0.0;
};

double RoundMetric(double v) {
  return std::round(v * 1000.0) / 1000.0;
}

double Percentile(const std::vector<double>& sorted, double p) {
  if (sorted.empty()) {
    return 0.0;
  }
  const double raw = static_cast<double>(sorted.size() - 1) * p;
  const size_t idx =
      std::min(sorted.size() - 1, static_cast<size_t>(std::llround(raw)));
  return sorted[idx];
}

template <typename Fn>
BenchResult Measure(std::string name,
                    size_t samples,
                    size_t batch_size,
                    size_t warmup,
                    Fn&& fn) {
  for (size_t i = 0; i < warmup; ++i) {
    fn(i);
  }
  std::vector<double> per_op_us;
  per_op_us.reserve(samples);
  double total_us = 0.0;
  size_t counter = warmup;
  using Clock = std::chrono::steady_clock;
  for (size_t s = 0; s < samples; ++s) {
    const auto t0 = Clock::now();
    for (size_t b = 0; b < batch_size; ++b) {
      fn(counter++);
    }
    const auto t1 = Clock::now();
    const double elapsed_us =
        std::chrono::duration<double, std::micro>(t1 - t0).count();
    per_op_us.push_back(elapsed_us / static_cast<double>(batch_size));
    total_us += elapsed_us;
  }
  std::sort(per_op_us.begin(), per_op_us.end());
  const size_t total_ops = samples * batch_size;
  const double mean_us =
      total_ops > 0 ? total_us / static_cast<double>(total_ops) : 0.0;
  const double ops_per_sec =
      total_us > 0.0
          ? (static_cast<double>(total_ops) * 1'000'000.0) / total_us
          : 0.0;
  return BenchResult{
      .name = std::move(name),
      .iterations = total_ops,
      .batch_size = batch_size,
      .p50_us = RoundMetric(Percentile(per_op_us, 0.50)),
      .p95_us = RoundMetric(Percentile(per_op_us, 0.95)),
      .mean_us = RoundMetric(mean_us),
      .ops_per_sec = RoundMetric(ops_per_sec),
  };
}

std::string BuildSyntheticScamText(size_t count) {
  std::string out;
  out.reserve(count * 38);
  out += "# Synthetic scamlist benchmark corpus\n";
  char buf[96];
  for (size_t i = 0; i < count; ++i) {
    if (i % 4 == 0) {
      std::snprintf(buf, sizeof(buf),
                    "0.0.0.0 login-alert-%05zu.phish-example.test\n", i);
    } else {
      std::snprintf(buf, sizeof(buf),
                    "verify-account-%05zu.scam-domain.com\n", i);
    }
    out += buf;
  }
  return out;
}

std::string BuildSyntheticSyncSnapshot() {
  std::string out;
  out.reserve(10 * 1024);
  out += "{\"schema\":1,\"device\":\"bench-device\",\"bookmarks\":[";
  char buf[160];
  for (int i = 0; i < 120; ++i) {
    if (i > 0) {
      out += ",";
    }
    std::snprintf(
        buf, sizeof(buf),
        "{\"id\":\"bm-%04d\",\"title\":\"Example Page %d\","
        "\"url\":\"https://docs.example.org/section/%d/guide\"}",
        i, i, i);
    out += buf;
  }
  out += "],\"settings\":{\"block_cookies\":true,\"strip_params\":true}}";
  return out;
}

std::string BuildAdversarialArticleHtml(size_t target_bytes) {
  std::string out;
  out.reserve(target_bytes + 4096);
  out += "<article><h1>Deep Technical Report on Browser Memory</h1>";
  out += "<p>By Engineering Team &amp; Contributors &ndash; 2026</p>";
  int section = 0;
  while (out.size() < target_bytes) {
    ++section;
    out += "<section><h2>Section " + std::to_string(section) + "</h2>";
    out += "<p onclick=\"alert(1)\" style=\"color:red\">Paragraph with "
           "<a href=\"https://example.org/docs?id=" +
           std::to_string(section) +
           "&amp;utm_source=feed\">safe link</a> and "
           "<a href=\"javascript:alert(document.cookie)\">bad link</a>.</p>";
    out += "<script>window.__xss = true; fetch('https://evil.invalid');</script>";
    out += "<iframe src=\"https://ads.invalid/frame.html\"></iframe>";
    out += "<img src=\"data:image/svg+xml;base64,PHN2Zy8+\" onerror=\"x()\">";
    out += "<blockquote><p>Quoted &lt;code&gt; snippet with &#x2605; entities "
           "and <strong>bold</strong> <em>emphasis</em>.</p></blockquote>";
    out += "<table><thead><tr><th>Metric</th><th>Value</th></tr></thead>"
           "<tbody><tr><td>RAM</td><td>412 MB</td></tr></tbody></table>";
    out += "<ul><li>First bullet item</li><li>Second bullet item</li></ul>";
    out += "</section>\n";
  }
  out += "</article>";
  return out;
}

bool ParsePositiveSize(std::string_view raw, size_t* out) {
  if (raw.empty()) {
    return false;
  }
  size_t val = 0;
  for (char c : raw) {
    if (c < '0' || c > '9') {
      return false;
    }
    val = val * 10 + static_cast<size_t>(c - '0');
  }
  if (val == 0) {
    return false;
  }
  *out = val;
  return true;
}

bool ParseArgs(int argc, char** argv, BenchConfig* cfg) {
  for (int i = 1; i < argc; ++i) {
    std::string_view arg = argv[i];
    auto next_val = [&](size_t* dst, bool allow_zero) -> bool {
      if (i + 1 >= argc) {
        return false;
      }
      std::string_view raw = argv[++i];
      if (allow_zero && raw == "0") {
        *dst = 0;
        return true;
      }
      return ParsePositiveSize(raw, dst);
    };
    if (arg == "--iters") {
      if (!next_val(&cfg->iters, false)) {
        return false;
      }
    } else if (arg == "--deserialize-iters") {
      if (!next_val(&cfg->deserialize_iters, false)) {
        return false;
      }
    } else if (arg == "--crypto-iters") {
      if (!next_val(&cfg->crypto_iters, false)) {
        return false;
      }
    } else if (arg == "--warmup") {
      if (!next_val(&cfg->warmup, true)) {
        return false;
      }
    } else if (arg == "--only") {
      if (i + 1 >= argc) {
        return false;
      }
      cfg->only = argv[++i];
    } else {
      return false;
    }
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  BenchConfig cfg;
  if (!ParseArgs(argc, argv, &cfg)) {
    std::cerr << "usage: bench_hotpaths [--iters N] [--deserialize-iters N] "
                 "[--crypto-iters N] [--warmup N] [--only NAME]\n";
    return 2;
  }

  auto want = [&](std::string_view name) {
    return cfg.only.empty() || cfg.only == name;
  };

  std::vector<BenchResult> results;

  // 1 & 2. ScamHostIndex::ContainsHostOrParent + DeserializeScamHostIndex.
  if (want("scam_host_index_contains") || want("scam_host_index_deserialize")) {
    const std::string scam_text = BuildSyntheticScamText(20'000);
    const boring::ScamHostIndex index = boring::BuildScamHostIndex(scam_text);
    const std::array<uint8_t, 20> fake_sha1 = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
    const std::vector<uint8_t> serialized =
        boring::SerializeScamHostIndex(index, 0x123456789ABCDEF0ULL, fake_sha1);

    if (want("scam_host_index_contains")) {
      struct HostCase {
        std::string_view host;
        std::string_view registrable;
      };
      constexpr std::array<HostCase, 8> kCases = {{
          {"verify-account-09999.scam-domain.com", "scam-domain.com"},
          {"sub.deep.login-alert-12000.phish-example.test",
           "phish-example.test"},
          {"www.wikipedia.org", "wikipedia.org"},
          {"docs.chromium.org", "chromium.org"},
          {"mail.example.co.uk", "example.co.uk"},
          {"verify-account-00001.scam-domain.com", "scam-domain.com"},
          {"news.ycombinator.com", "ycombinator.com"},
          {"cdn.assets.example.net", "example.net"},
      }};
      results.push_back(
          Measure("scam_host_index_contains", cfg.iters, 128, cfg.warmup,
                  [&](size_t i) {
                    const auto& c = kCases[i % kCases.size()];
                    DoNotOptimize(
                        index.ContainsHostOrParent(c.host, c.registrable));
                  }));
    }

    if (want("scam_host_index_deserialize")) {
      results.push_back(Measure(
          "scam_host_index_deserialize", cfg.deserialize_iters, 1,
          std::min<size_t>(cfg.warmup, 8), [&](size_t) {
            boring::ScamHostIndex loaded;
            const bool ok =
                boring::DeserializeScamHostIndex(serialized, &loaded);
            if (!ok || loaded.size() != index.size()) {
              std::cerr << "DeserializeScamHostIndex failed\n";
              std::exit(1);
            }
            DoNotOptimize(loaded.size());
          }));
    }
  }

  // 3. EvaluateLocalNetworkAccess.
  if (want("lna_evaluate")) {
    boring::privacy::LocalNetworkPolicy policy;
    policy.enabled = true;
    policy.allowed_initiator_origins = {"https://ide.dev.example.org"};
    struct LnaCase {
      std::string_view init;
      std::string_view target;
    };
    constexpr std::array<LnaCase, 8> kCases = {{
        {"https://news.example.com/article", "https://cdn.example.net/img.png"},
        {"https://untrusted.example.com/", "http://127.0.0.1:8080/admin"},
        {"https://untrusted.example.com/", "http://192.168.1.1/login"},
        {"https://untrusted.example.com/", "http://0177.0.0.1/status"},
        {"https://untrusted.example.com/", "http://[::ffff:10.0.0.5]/api"},
        {"http://192.168.1.20:3000/", "http://192.168.1.1/status"},
        {"https://ide.dev.example.org/workspace", "http://localhost:5173/hmr"},
        {"https://shop.example.org/", "http://nas.local/share"},
    }};
    results.push_back(
        Measure("lna_evaluate", cfg.iters, 32, cfg.warmup, [&](size_t i) {
          const auto& c = kCases[i % kCases.size()];
          const auto res = boring::privacy::EvaluateLocalNetworkAccess(
              c.init, c.target, policy);
          DoNotOptimize(static_cast<uint64_t>(res.decision));
        }));
  }

  // 4. ComputePrivacyReferer.
  if (want("privacy_referer")) {
    boring::privacy::RefererPolicyConfig ref_cfg;
    struct RefCase {
      std::string_view src;
      std::string_view dst;
    };
    constexpr std::array<RefCase, 6> kCases = {{
        {"https://user:pass@shop.example.com/cart?id=9&fbclid=abc123&gclid=xyz#pay",
         "https://shop.example.com/checkout"},
        {"https://news.example.com/world/story/42?utm_source=home",
         "https://external.example.org/ref"},
        {"https://secure.example.com/account", "http://legacy.example.net/page"},
        {"https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org",
         "https://example.org/article"},
        {"https://docs.example.org/v2/api?q=search",
         "https://docs.example.org/v2/guide"},
        {"https://mail.example.co.uk/inbox?token=secret",
         "https://blog.example.com/post"},
    }};
    results.push_back(
        Measure("privacy_referer", cfg.iters, 32, cfg.warmup, [&](size_t i) {
          const auto& c = kCases[i % kCases.size()];
          const auto res = boring::privacy::ComputePrivacyReferer(
              c.src, c.dst, ref_cfg);
          DoNotOptimize(res.referer.size() +
                        static_cast<size_t>(res.action));
        }));
  }

  // 5. DetectLoginImpersonation.
  if (want("login_impersonation_detect")) {
    std::vector<boring::LoginImpersonationSignals> cases;
    {
      boring::LoginImpersonationSignals phish;
      phish.host = "secure-signin-update.example.invalid";
      phish.registrable_domain = "example.invalid";
      phish.has_password_field = true;
      phish.has_login_submit = true;
      phish.title = "Log in to your PayPal account";
      phish.og_site_name = "PayPal";
      phish.primary_heading = "PayPal Sign In";
      phish.submit_text = "Log In";
      phish.logo_alts = {"PayPal logo"};
      cases.push_back(std::move(phish));
    }
    {
      boring::LoginImpersonationSignals bank_phish;
      bank_phish.host = "verify-card-access.shop-check.invalid";
      bank_phish.registrable_domain = "shop-check.invalid";
      bank_phish.has_password_field = true;
      bank_phish.has_payment_field = true;
      bank_phish.title = "Chase Bank Online Banking Sign In";
      bank_phish.form_heading = "Verify your Chase account";
      bank_phish.submit_text = "Sign in";
      cases.push_back(std::move(bank_phish));
    }
    {
      boring::LoginImpersonationSignals benign_checkout;
      benign_checkout.host = "checkout.local-bakery.example.org";
      benign_checkout.registrable_domain = "example.org";
      benign_checkout.has_payment_field = true;
      benign_checkout.distinct_payment_brand_badges = 4;
      benign_checkout.title = "Artisan Bakery Checkout";
      benign_checkout.primary_heading = "Order Payment";
      benign_checkout.submit_text = "Pay now";
      benign_checkout.logo_alts = {"Visa", "Mastercard", "PayPal", "Apple Pay"};
      cases.push_back(std::move(benign_checkout));
    }
    {
      boring::LoginImpersonationSignals official;
      official.host = "www.paypal.com";
      official.registrable_domain = "paypal.com";
      official.is_top_domain = true;
      official.has_password_field = true;
      official.title = "Log in to your PayPal account";
      cases.push_back(std::move(official));
    }

    results.push_back(Measure(
        "login_impersonation_detect", cfg.iters, 16, cfg.warmup, [&](size_t i) {
          const auto verdict =
              boring::DetectLoginImpersonation(cases[i % cases.size()]);
          DoNotOptimize(static_cast<uint64_t>(verdict.is_impersonation) +
                        verdict.brand_key.size());
        }));
  }

  // 6 & 7. EncryptSnapshot + DecryptSnapshot.
  if (want("folder_sync_encrypt") || want("folder_sync_decrypt")) {
    const std::string snapshot = BuildSyntheticSyncSnapshot();
    const std::string passphrase = "bench-passphrase-not-secret-1234";
    const std::string aad = "boring-bench-aad-v1";
    boring::folder_copy::EncryptOptions opts;
    opts.kdf = boring::folder_copy::KdfAlgorithm::kPbkdf2HmacSha256;
    opts.cipher = boring::folder_copy::AeadAlgorithm::kAes256Gcm;
    opts.pbkdf2_iterations = boring::folder_copy::kMinPbkdf2Iterations;

    const auto seed_enc = boring::folder_copy::EncryptSnapshot(
        snapshot, passphrase, opts, aad);
    if (!seed_enc.ok()) {
      std::cerr << "EncryptSnapshot seed failed\n";
      return 1;
    }

    if (want("folder_sync_encrypt")) {
      results.push_back(Measure(
          "folder_sync_encrypt", cfg.crypto_iters, 1,
          std::min<size_t>(cfg.warmup, 4), [&](size_t) {
            const auto enc = boring::folder_copy::EncryptSnapshot(
                snapshot, passphrase, opts, aad);
            if (!enc.ok()) {
              std::cerr << "EncryptSnapshot failed\n";
              std::exit(1);
            }
            DoNotOptimize(enc.envelope.size());
          }));
    }

    if (want("folder_sync_decrypt")) {
      results.push_back(Measure(
          "folder_sync_decrypt", cfg.crypto_iters, 1,
          std::min<size_t>(cfg.warmup, 4), [&](size_t) {
            const auto dec = boring::folder_copy::DecryptSnapshot(
                seed_enc.envelope, passphrase, aad);
            if (!dec.ok() || dec.plaintext.size() != snapshot.size()) {
              std::cerr << "DecryptSnapshot failed\n";
              std::exit(1);
            }
            DoNotOptimize(dec.plaintext.size());
          }));
    }
  }

  // 8. LinkUnwrapper::UnwrapUrl (SafeLinks/Proofpoint/AMP/ClearURLs).
  if (want("link_unwrapper_unwrap")) {
    constexpr std::array<std::string_view, 8> kUrls = {{
        "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fdocs.example.org%2Freport%3Fid%3D42%26utm_source%3Dmail&data=05%7C01&sdata=abc&reserved=0",
        "https://urldefense.proofpoint.com/v2/url?u=https-3A__news.example.com_story_99-3Fref-3Dhome&d=DwMFaQ&c=abc&r=def&m=ghi&s=jkl&e=",
        "https://urldefense.com/v3/__https://engineering.example.org/post/123?fbclid=xyz__;!!AbCdEf!12345$",
        "https://www.google.com/url?q=https%3A%2F%2Fen.wikipedia.org%2Fwiki%2FCache&sa=D&source=editors",
        "https://news-example-com.cdn.ampproject.org/c/s/news.example.com/world/2026/update?amp_js_v=a6",
        "https://www.amazon.com/Some-Product-Title/dp/B08N5WRWNW/ref=sr_1_3?qid=1700000&sr=8-3&tag=aff-20&keywords=test",
        "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT?si=abcdef123456&utm_source=copy-link",
        "https://github.com/JD-D3V/boring-web-browser/releases/tag/v1.0.0",
    }};
    results.push_back(Measure(
        "link_unwrapper_unwrap", cfg.iters, 32, cfg.warmup, [&](size_t i) {
          const auto res = boring::privacy::UnwrapUrl(kUrls[i % kUrls.size()]);
          DoNotOptimize(res.unwrapped_url.size() +
                        static_cast<size_t>(res.primary_rule));
        }));
  }

  // 9. BitB + OAuth/Device-Code phishing classifiers.
  if (want("bitb_oauth_classify")) {
    std::vector<boring::BitbSignal> bitb_cases;
    {
      boring::BitbSignal phish;
      phish.page_host = "promo-bonus.shop-check.invalid";
      phish.page_registrable_domain = "shop-check.invalid";
      phish.has_floating_overlay = true;
      phish.has_titlebar = true;
      phish.has_window_controls = true;
      phish.has_fake_address_bar = true;
      phish.has_fake_https_lock = true;
      phish.has_signin_surface = true;
      phish.spoofed_url_text =
          "https://accounts.google.com/v3/signin/identifier";
      phish.fake_title_text = "Sign in - Google Accounts";
      phish.overlay_z_index = 99999;
      bitb_cases.push_back(std::move(phish));
    }
    {
      boring::BitbSignal benign;
      benign.page_host = "docs.example.org";
      benign.page_registrable_domain = "example.org";
      benign.is_engaged_site = true;
      benign.has_floating_overlay = true;
      benign.has_signin_surface = true;
      benign.overlay_z_index = 50;
      bitb_cases.push_back(std::move(benign));
    }
    constexpr std::array<std::string_view, 3> kOAuthUrls = {{
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1111&response_type=code&redirect_uri=https%3A%2F%2Fmail-sync.evil-app.top%2Fcb&scope=openid%20offline_access%20Mail.ReadWrite%20Files.ReadWrite.All",
        "https://microsoft.com/devicelogin?otc=ABCD1234",
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=2222&response_type=code&redirect_uri=https%3A%2F%2Fapp.example.org%2Foauth&scope=openid%20email%20profile",
    }};
    boring::OAuthNavigationContext lure_ctx;
    lure_ctx.referrer_url = "https://verify-access.bad-lure.invalid/step1";
    lure_ctx.is_renderer_initiated = true;

    results.push_back(Measure(
        "bitb_oauth_classify", cfg.iters, 16, cfg.warmup, [&](size_t i) {
          const auto bv =
              boring::AnalyzeBitbSignal(bitb_cases[i % bitb_cases.size()]);
          const auto ov = boring::AnalyzeOAuthAuthorizationUrl(
              kOAuthUrls[i % kOAuthUrls.size()], lure_ctx);
          DoNotOptimize(static_cast<uint64_t>(bv.is_bitb) +
                        static_cast<uint64_t>(ov.is_phishing) + ov.flags);
        }));
  }

  // 10. Search bangs prefix match + URL expansion (built-in + custom store).
  if (want("search_bang_expand")) {
    boring::CustomBangStore custom;
    custom.AddOrUpdate("mywiki", "My Wiki",
                       "https://wiki.example.org/search?q={searchTerms}");
    custom.AddOrUpdate("cr", "Chromium Code",
                       "https://source.chromium.org/search?q={searchTerms}");
    custom.AddOrUpdate("rfc", "IETF RFCs",
                       "https://datatracker.ietf.org/doc/search?name=%s");
    custom.AddOrUpdate("pkg", "Packages",
                       "https://packages.example.org/find?term={searchTerms}");
    constexpr std::array<std::string_view, 8> kInputs = {{
        "!w quantum error correction",
        "!gh rust adblock engine",
        "!mdn MutationObserver disconnect",
        "!mywiki distributed consensus",
        "!cr base::FeatureList",
        "!g",
        "!m",
        "regular omnibox search query",
    }};
    results.push_back(Measure(
        "search_bang_expand", cfg.iters, 32, cfg.warmup, [&](size_t i) {
          const std::string_view raw = kInputs[i % kInputs.size()];
          const auto parsed = boring::ParseBangInput(raw);
          if (parsed.kind == boring::BangInputKind::kQuery) {
            const auto exp =
                boring::ExpandBangQuery(parsed.trigger, parsed.query, &custom);
            DoNotOptimize(exp.expanded_url.size());
          } else if (parsed.kind == boring::BangInputKind::kPrefix) {
            const auto matches = boring::MatchBangPrefix(raw, &custom, 6);
            DoNotOptimize(matches.size());
          } else {
            DoNotOptimize(static_cast<size_t>(parsed.kind));
          }
        }));
  }

  // 11. ArticleArchiver 64 KB adversarial HTML allowlist sanitize.
  if (want("article_archiver_sanitize")) {
    const std::string adversarial_html =
        BuildAdversarialArticleHtml(64u * 1024u);
    results.push_back(Measure(
        "article_archiver_sanitize", cfg.deserialize_iters, 1,
        std::min<size_t>(cfg.warmup, 8), [&](size_t) {
          boring::reader::SanitizeStats stats;
          const std::string clean = boring::reader::SanitizeArticleHtml(
              adversarial_html, &stats);
          if (clean.empty() || stats.stripped_tags == 0) {
            std::cerr << "SanitizeArticleHtml failed\n";
            std::exit(1);
          }
          DoNotOptimize(clean.size() + stats.stripped_tags);
        }));
  }

  // Emit strict JSON on stdout.
  std::ostringstream js;
  js << std::fixed << std::setprecision(3);
  js << "{\n";
  js << "  \"schema_version\": 1,\n";
  js << "  \"suite\": \"cpp_hotpaths\",\n";
  js << "  \"benchmarks\": {\n";
  for (size_t i = 0; i < results.size(); ++i) {
    const auto& r = results[i];
    js << "    \"" << r.name << "\": {\n";
    js << "      \"iterations\": " << r.iterations << ",\n";
    js << "      \"batch_size\": " << r.batch_size << ",\n";
    js << "      \"p50_us\": " << r.p50_us << ",\n";
    js << "      \"p95_us\": " << r.p95_us << ",\n";
    js << "      \"mean_us\": " << r.mean_us << ",\n";
    js << "      \"ops_per_sec\": " << r.ops_per_sec << "\n";
    js << "    }" << (i + 1 < results.size() ? "," : "") << "\n";
  }
  js << "  }\n";
  js << "}\n";
  std::cout << js.str();
  return 0;
}
