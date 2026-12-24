//! Offline C-FFI hot-path micro-benchmark harness for `boring_adblock`.
//!
//! Exercises the real exported C ABI entry points with deterministic in-memory
//! rulesets and scam lists (zero external files, zero network calls) and prints
//! clean JSON statistics (`p50_us`, `p95_us`, `mean_us`, `ops_per_sec`).
//!
//! Usage:
//!   cargo run --release --bin bench_adblock -- [--iters N] [--deserialize-iters N] [--warmup N]

use std::ffi::CString;
use std::hint::black_box;
use std::os::raw::c_char;
use std::process::ExitCode;
use std::time::Instant;

use boring_adblock::{
    boring_adblock_bytes_free, boring_adblock_check_request, boring_adblock_check_request_multi,
    boring_adblock_check_rules, boring_adblock_crate_version, boring_adblock_deserialize,
    boring_adblock_free, boring_adblock_hidden_class_id_selectors,
    boring_adblock_hidden_class_id_selectors_multi,
    boring_adblock_hidden_class_id_selectors_multi_packed, boring_adblock_new,
    boring_adblock_serialize, boring_adblock_string_free, boring_adblock_url_cosmetic_resources,
    boring_adblock_url_cosmetic_resources_multi, boring_scamlist_contains, boring_scamlist_free,
    boring_scamlist_new, EngineHandle, ScamList,
};

struct Config {
    iters: usize,
    deserialize_iters: usize,
    warmup: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            iters: 1000,
            deserialize_iters: 120,
            warmup: 128,
        }
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => {}
            "--iters" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--iters requires a positive integer".to_owned())?;
                cfg.iters = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --iters value: {raw}"))?;
                if cfg.iters == 0 {
                    return Err("--iters must be >= 1".to_owned());
                }
            }
            "--deserialize-iters" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--deserialize-iters requires a positive integer".to_owned())?;
                cfg.deserialize_iters = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --deserialize-iters value: {raw}"))?;
                if cfg.deserialize_iters == 0 {
                    return Err("--deserialize-iters must be >= 1".to_owned());
                }
            }
            "--warmup" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--warmup requires a non-negative integer".to_owned())?;
                cfg.warmup = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --warmup value: {raw}"))?;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: bench_adblock [--json] [--iters N] [--deserialize-iters N] [--warmup N]"
                        .to_owned(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

struct OwnedEngine(*mut EngineHandle);

impl Drop for OwnedEngine {
    fn drop(&mut self) {
        // SAFETY: handle came from boring_adblock_new/deserialize and is freed once.
        unsafe { boring_adblock_free(self.0) };
    }
}

struct OwnedScamList(*mut ScamList);

impl Drop for OwnedScamList {
    fn drop(&mut self) {
        // SAFETY: handle came from boring_scamlist_new and is freed once.
        unsafe { boring_scamlist_free(self.0) };
    }
}

fn build_synthetic_filter_list() -> String {
    let mut out = String::with_capacity(128 * 1024);
    out.push_str("! Synthetic EasyList/uBO-like benchmark corpus\n");
    out.push_str("||doubleclick.net^\n");
    out.push_str("||googlesyndication.com^\n");
    out.push_str("||adservice.google.com^\n");
    out.push_str("||analytics.example-tracker.test^$third-party\n");
    out.push_str("||metrics.example-tracker.test^$script,third-party\n");
    out.push_str("@@||analytics.example-tracker.test/safe-health.js$script\n");
    out.push_str("@@||cdn.news-site.test/assets/$image\n");
    out.push_str("##.ad-banner\n");
    out.push_str("##.sponsored-card\n");
    out.push_str("###ad-top-rail\n");
    out.push_str("news-site.test##.promo-overlay\n");
    out.push_str("news-site.test##.newsletter-wall\n");
    out.push_str("shop-portal.test##.upsell-modal\n");
    out.push_str("video-stream.test##.preroll-ad-slot\n");
    out.push_str("news-site.test#@#.sponsored-card\n");

    for i in 0..1200 {
        out.push_str(&format!("||tracker-{i:04}.adnet.test^$third-party\n"));
        out.push_str(&format!(
            "||pixel-{i:04}.telemetry.test/collect?$image,xmlhttprequest\n"
        ));
    }
    for i in 0..400 {
        out.push_str(&format!("site-{i:04}.example.test##.ad-slot-{i:04}\n"));
    }
    for i in 0..120 {
        out.push_str(&format!("@@||tracker-{i:04}.adnet.test/allow.js$script\n"));
    }
    out
}

fn build_synthetic_cookie_list() -> String {
    let mut out = String::with_capacity(32 * 1024);
    out.push_str("! Synthetic cookie-banner / annoyance list matching default cookies_ engine\n");
    out.push_str("||consent.cookie-cmp.test^$third-party\n");
    out.push_str("||cmp.privacy-notice.test/sdk.js$script\n");
    out.push_str("@@||cdn.news-site.test/assets/hero.webp$image\n");
    out.push_str("##.cookie-consent-banner\n");
    out.push_str("###cookie-notice-bar\n");
    out.push_str("news-site.test##.cmp-popup\n");
    out.push_str("news-site.test#@#.promo-overlay\n");
    for i in 0..300 {
        out.push_str(&format!("||cmp-{i:04}.consent-banner.test^$third-party\n"));
    }
    for i in 0..80 {
        out.push_str(&format!("site-{i:04}.example.test##.cookie-modal-{i:04}\n"));
    }
    out
}

fn build_synthetic_scam_list() -> String {
    let mut out = String::with_capacity(256 * 1024);
    out.push_str("# Synthetic CERT Polska / phishing host corpus\n");
    for i in 0..10_000 {
        if i % 5 == 0 {
            out.push_str(&format!("0.0.0.0 login-verify-{i:05}.phish.test\n"));
        } else {
            out.push_str(&format!("secure-account-{i:05}.scam-example.com\n"));
        }
    }
    out.push_str("co.uk\n");
    out.push_str("github.io\n");
    out
}

struct BenchStats {
    iterations: usize,
    batch_size: usize,
    p50_us: f64,
    p95_us: f64,
    mean_us: f64,
    ops_per_sec: f64,
}

impl BenchStats {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "iterations": self.iterations,
            "batch_size": self.batch_size,
            "p50_us": round_metric(self.p50_us),
            "p95_us": round_metric(self.p95_us),
            "mean_us": round_metric(self.mean_us),
            "ops_per_sec": round_metric(self.ops_per_sec),
        })
    }
}

fn round_metric(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn measure<F>(samples: usize, batch_size: usize, warmup: usize, mut op: F) -> BenchStats
where
    F: FnMut(usize),
{
    for i in 0..warmup {
        op(i);
    }
    let mut per_op_us = Vec::with_capacity(samples);
    let mut total_us = 0.0_f64;
    let mut counter = warmup;
    for _ in 0..samples {
        let t0 = Instant::now();
        for _ in 0..batch_size {
            op(counter);
            counter = counter.wrapping_add(1);
        }
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        let unit_us = elapsed_us / (batch_size as f64);
        per_op_us.push(unit_us);
        total_us += elapsed_us;
    }
    per_op_us.sort_by(f64::total_cmp);
    let total_ops = (samples * batch_size) as f64;
    let mean_us = if total_ops > 0.0 {
        total_us / total_ops
    } else {
        0.0
    };
    let ops_per_sec = if total_us > 0.0 {
        (total_ops * 1_000_000.0) / total_us
    } else {
        0.0
    };
    BenchStats {
        iterations: samples * batch_size,
        batch_size,
        p50_us: percentile(&per_op_us, 0.50),
        p95_us: percentile(&per_op_us, 0.95),
        mean_us,
        ops_per_sec,
    }
}

fn run_benchmarks(cfg: &Config) -> Result<serde_json::Value, String> {
    let rules = build_synthetic_filter_list();
    let engine_ptr = unsafe { boring_adblock_new(rules.as_ptr(), rules.len()) };
    if engine_ptr.is_null() {
        return Err("boring_adblock_new returned null".to_owned());
    }
    let engine = OwnedEngine(engine_ptr);

    let cookie_rules = build_synthetic_cookie_list();
    let cookie_ptr = unsafe { boring_adblock_new(cookie_rules.as_ptr(), cookie_rules.len()) };
    if cookie_ptr.is_null() {
        return Err("boring_adblock_new (cookies) returned null".to_owned());
    }
    let cookie_engine = OwnedEngine(cookie_ptr);

    let mut ser_len: usize = 0;
    let ser_ptr = unsafe { boring_adblock_serialize(engine.0, &mut ser_len) };
    if ser_ptr.is_null() || ser_len == 0 {
        return Err("boring_adblock_serialize failed".to_owned());
    }
    let serialized = unsafe { std::slice::from_raw_parts(ser_ptr, ser_len) }.to_vec();
    unsafe { boring_adblock_bytes_free(ser_ptr, ser_len) };

    let scam_text = build_synthetic_scam_list();
    let scam_ptr = unsafe { boring_scamlist_new(scam_text.as_ptr(), scam_text.len()) };
    if scam_ptr.is_null() {
        return Err("boring_scamlist_new returned null".to_owned());
    }
    let scam = OwnedScamList(scam_ptr);

    // 1. boring_adblock_check_request
    let req_cases: Vec<(CString, CString, CString)> = [
        (
            "https://tracker-0512.adnet.test/beacon.js",
            "https://news-site.test/article/1",
            "script",
        ),
        (
            "https://cdn.news-site.test/assets/hero.webp",
            "https://news-site.test/article/1",
            "image",
        ),
        (
            "https://analytics.example-tracker.test/safe-health.js",
            "https://shop-portal.test/checkout",
            "script",
        ),
        (
            "https://pixel-0999.telemetry.test/collect?id=42",
            "https://video-stream.test/watch",
            "xmlhttprequest",
        ),
        (
            "https://api.example.org/v1/feed",
            "https://example.org/home",
            "xmlhttprequest",
        ),
        (
            "https://doubleclick.net/pagead/ads?slot=top",
            "https://blog.example.com/post",
            "subdocument",
        ),
    ]
    .into_iter()
    .map(|(u, s, t)| {
        (
            CString::new(u).unwrap(),
            CString::new(s).unwrap(),
            CString::new(t).unwrap(),
        )
    })
    .collect();

    let check_request_stats = measure(cfg.iters, 16, cfg.warmup, |i| {
        let (url, source, rtype) = &req_cases[i % req_cases.len()];
        let mut redirect: *mut c_char = std::ptr::null_mut();
        let flags = unsafe {
            boring_adblock_check_request(
                engine.0,
                url.as_ptr(),
                source.as_ptr(),
                rtype.as_ptr(),
                0,
                0,
                &mut redirect,
            )
        };
        black_box(flags);
        if !redirect.is_null() {
            unsafe { boring_adblock_string_free(redirect) };
        }
    });

    // 1b. boring_adblock_check_request_multi_2 (default user: main + cookies in 1 FFI call)
    let multi_handles: [*const EngineHandle; 2] = [engine.0, cookie_engine.0];
    let check_request_multi_2_stats = measure(cfg.iters, 16, cfg.warmup, |i| {
        let (url, source, rtype) = &req_cases[i % req_cases.len()];
        let mut redirect: *mut c_char = std::ptr::null_mut();
        let flags = unsafe {
            boring_adblock_check_request_multi(
                multi_handles.as_ptr(),
                multi_handles.len(),
                url.as_ptr(),
                source.as_ptr(),
                rtype.as_ptr(),
                &mut redirect,
            )
        };
        black_box(flags);
        if !redirect.is_null() {
            unsafe { boring_adblock_string_free(redirect) };
        }
    });

    // 2. boring_adblock_url_cosmetic_resources
    let cosmetic_urls: Vec<CString> = [
        "https://news-site.test/article/42",
        "https://shop-portal.test/item/99",
        "https://site-0123.example.test/home",
        "https://docs.example.org/reference",
    ]
    .into_iter()
    .map(|u| CString::new(u).unwrap())
    .collect();

    let cosmetic_stats = measure(cfg.iters, 8, cfg.warmup, |i| {
        let url = &cosmetic_urls[i % cosmetic_urls.len()];
        let json_ptr = unsafe { boring_adblock_url_cosmetic_resources(engine.0, url.as_ptr()) };
        black_box(json_ptr);
        if !json_ptr.is_null() {
            unsafe { boring_adblock_string_free(json_ptr) };
        }
    });

    // 2b. boring_adblock_url_cosmetic_resources_multi_2 (main + cookies in 1 FFI call)
    let cosmetic_multi_2_stats = measure(cfg.iters, 8, cfg.warmup, |i| {
        let url = &cosmetic_urls[i % cosmetic_urls.len()];
        let json_ptr = unsafe {
            boring_adblock_url_cosmetic_resources_multi(
                multi_handles.as_ptr(),
                multi_handles.len(),
                url.as_ptr(),
            )
        };
        black_box(json_ptr);
        if !json_ptr.is_null() {
            unsafe { boring_adblock_string_free(json_ptr) };
        }
    });

    // 2c. boring_adblock_hidden_class_id_selectors & _multi_2 (200 classes / 50 ids / 20 exceptions)
    let hidden_classes_cs: Vec<CString> = (0..200)
        .map(|i| match i {
            0 => CString::new("ad-banner").unwrap(),
            1 => CString::new("sponsored-card").unwrap(),
            2 => CString::new("cookie-consent-banner").unwrap(),
            _ => CString::new(format!("page-item-{i:03}")).unwrap(),
        })
        .collect();
    let hidden_ids_cs: Vec<CString> = (0..50)
        .map(|i| match i {
            0 => CString::new("ad-top-rail").unwrap(),
            1 => CString::new("cookie-notice-bar").unwrap(),
            _ => CString::new(format!("node-id-{i:02}")).unwrap(),
        })
        .collect();
    let hidden_exc_cs: Vec<CString> = (0..20)
        .map(|i| match i {
            0 => CString::new(".sponsored-card").unwrap(),
            _ => CString::new(format!(".exc-rule-{i:02}")).unwrap(),
        })
        .collect();
    let hidden_class_ptrs: Vec<*const c_char> =
        hidden_classes_cs.iter().map(|s| s.as_ptr()).collect();
    let hidden_id_ptrs: Vec<*const c_char> = hidden_ids_cs.iter().map(|s| s.as_ptr()).collect();
    let hidden_exc_ptrs: Vec<*const c_char> = hidden_exc_cs.iter().map(|s| s.as_ptr()).collect();

    let hidden_single_stats = measure(cfg.iters, 8, cfg.warmup, |_| {
        let json_ptr = unsafe {
            boring_adblock_hidden_class_id_selectors(
                engine.0,
                hidden_class_ptrs.as_ptr(),
                hidden_class_ptrs.len(),
                hidden_id_ptrs.as_ptr(),
                hidden_id_ptrs.len(),
                hidden_exc_ptrs.as_ptr(),
                hidden_exc_ptrs.len(),
            )
        };
        black_box(json_ptr);
        if !json_ptr.is_null() {
            unsafe { boring_adblock_string_free(json_ptr) };
        }
    });

    let hidden_multi_2_stats = measure(cfg.iters, 8, cfg.warmup, |_| {
        let json_ptr = unsafe {
            boring_adblock_hidden_class_id_selectors_multi(
                multi_handles.as_ptr(),
                multi_handles.len(),
                hidden_class_ptrs.as_ptr(),
                hidden_class_ptrs.len(),
                hidden_id_ptrs.as_ptr(),
                hidden_id_ptrs.len(),
                hidden_exc_ptrs.as_ptr(),
                hidden_exc_ptrs.len(),
            )
        };
        black_box(json_ptr);
        if !json_ptr.is_null() {
            unsafe { boring_adblock_string_free(json_ptr) };
        }
    });

    // 2c-packed. boring_adblock_hidden_class_id_selectors_multi_packed (zero-JSON packed buffer)
    let hidden_packed_stats = measure(cfg.iters, 8, cfg.warmup, |_| {
        let mut packed_len: usize = 0;
        let packed_ptr = unsafe {
            boring_adblock_hidden_class_id_selectors_multi_packed(
                multi_handles.as_ptr(),
                multi_handles.len(),
                hidden_class_ptrs.as_ptr(),
                hidden_class_ptrs.len(),
                hidden_id_ptrs.as_ptr(),
                hidden_id_ptrs.len(),
                hidden_exc_ptrs.as_ptr(),
                hidden_exc_ptrs.len(),
                &mut packed_len,
            )
        };
        black_box((packed_ptr, packed_len));
        if !packed_ptr.is_null() {
            unsafe { boring_adblock_bytes_free(packed_ptr, packed_len) };
        }
    });

    // 2d. boring_adblock_check_rules (custom filter list syntax validation)
    let custom_rules_sample = "! Custom user filters\n\
        ||ads.example.test^$third-party\n\
        ||tracker.example.test/pixel.gif$image\n\
        @@||cdn.example.test/safe.js$script\n\
        example.com##.promo-banner\n\
        example.com#@#.sponsored-card\n\
        example.com##div:has-text(Sponsored)\n\
        ||bad.example.test^$nosuchoption\n\
        example.com##+js(trusted-set-cookie, a, b)\n\
        news.example.test##.newsletter-modal\n";
    let check_rules_stats = measure(cfg.iters, 8, cfg.warmup, |_| {
        let json_ptr = unsafe {
            boring_adblock_check_rules(custom_rules_sample.as_ptr(), custom_rules_sample.len())
        };
        black_box(json_ptr);
        if !json_ptr.is_null() {
            unsafe { boring_adblock_string_free(json_ptr) };
        }
    });

    // 3. boring_adblock_deserialize
    let deserialize_warmup = cfg.warmup.min(16);
    let deserialize_stats = measure(cfg.deserialize_iters, 1, deserialize_warmup, |_| {
        let loaded = unsafe { boring_adblock_deserialize(serialized.as_ptr(), serialized.len()) };
        assert!(!loaded.is_null(), "boring_adblock_deserialize failed");
        black_box(loaded);
        unsafe { boring_adblock_free(loaded) };
    });

    // 4. boring_scamlist_contains (hot lowercase GURL::host() + deep subdomain + mixed case)
    let scam_hosts: Vec<CString> = [
        "secure-account-04242.scam-example.com",
        "sub.deep.login-verify-05000.phish.test",
        "www.wikipedia.org",
        "docs.python.org",
        "mail.example.co.uk",
        "secure-account-00001.scam-example.com",
        "github.io",
        "SUB.SECURE-ACCOUNT-01001.SCAM-EXAMPLE.COM",
    ]
    .into_iter()
    .map(|h| CString::new(h).unwrap())
    .collect();

    let scam_stats = measure(cfg.iters, 64, cfg.warmup, |i| {
        let host = &scam_hosts[i % scam_hosts.len()];
        let hit = unsafe { boring_scamlist_contains(scam.0, host.as_ptr()) };
        black_box(hit);
    });

    let crate_version = unsafe { std::ffi::CStr::from_ptr(boring_adblock_crate_version()) }
        .to_str()
        .unwrap_or("unknown");

    Ok(serde_json::json!({
        "schema_version": 1,
        "suite": "rust_adblock_ffi",
        "adblock_crate_version": crate_version,
        "corpus": {
            "filter_list_bytes": rules.len(),
            "serialized_engine_bytes": serialized.len(),
            "scam_list_bytes": scam_text.len(),
        },
        "benchmarks": {
            "boring_adblock_check_request": check_request_stats.to_json(),
            "boring_adblock_check_request_multi_2": check_request_multi_2_stats.to_json(),
            "boring_adblock_url_cosmetic_resources": cosmetic_stats.to_json(),
            "boring_adblock_url_cosmetic_resources_multi_2": cosmetic_multi_2_stats.to_json(),
            "boring_adblock_hidden_class_id_selectors": hidden_single_stats.to_json(),
            "boring_adblock_hidden_class_id_selectors_multi_2": hidden_multi_2_stats.to_json(),
            "adblock_hidden_selectors_packed": hidden_packed_stats.to_json(),
            "boring_adblock_check_rules": check_rules_stats.to_json(),
            "boring_adblock_deserialize": deserialize_stats.to_json(),
            "boring_scamlist_contains": scam_stats.to_json(),
        }
    }))
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match run_benchmarks(&cfg) {
        Ok(report) => {
            println!("{report:#}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("bench_adblock error: {err}");
            ExitCode::from(1)
        }
    }
}
