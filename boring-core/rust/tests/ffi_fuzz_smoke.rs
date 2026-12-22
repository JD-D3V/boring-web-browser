use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr::{self, NonNull};

use boring_adblock::{
    boring_adblock_bytes_free, boring_adblock_check, boring_adblock_check_request,
    boring_adblock_check_rules, boring_adblock_crate_version, boring_adblock_deserialize,
    boring_adblock_free, boring_adblock_hidden_class_id_selectors, boring_adblock_new,
    boring_adblock_new_lists, boring_adblock_serialize, boring_adblock_string_free,
    boring_adblock_url_cosmetic_resources, boring_adblock_use_resources, boring_resources_count,
    boring_resources_free, boring_resources_new, boring_scamlist_contains, boring_scamlist_free,
    boring_scamlist_new, boring_scamlist_size, BoringAdblockList, EngineHandle, ResourcesHandle,
    ScamList,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            *byte = (self.next_u64() & 0xff) as u8;
        }
    }

    fn mutate_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        let mut buf = base.to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(5) {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= 1u8 << (self.next_usize(8) as u8);
                }
                1 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] = (self.next_u64() & 0xff) as u8;
                }
                2 if !buf.is_empty() => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                3 if buf.len() < 4096 => {
                    let extra = 1 + self.next_usize(32);
                    for _ in 0..extra {
                        buf.push((self.next_u64() & 0xff) as u8);
                    }
                }
                _ if buf.len() >= 2 => {
                    let a = self.next_usize(buf.len());
                    let b = self.next_usize(buf.len());
                    buf.swap(a, b);
                }
                _ => buf.push((self.next_u64() & 0xff) as u8),
            }
        }
        buf
    }
}

struct OwnedEngine(*mut EngineHandle);

impl Drop for OwnedEngine {
    fn drop(&mut self) {
        unsafe { boring_adblock_free(self.0) };
    }
}

struct OwnedResources(*mut ResourcesHandle);

impl Drop for OwnedResources {
    fn drop(&mut self) {
        unsafe { boring_resources_free(self.0) };
    }
}

struct OwnedScamList(*mut ScamList);

impl Drop for OwnedScamList {
    fn drop(&mut self) {
        unsafe { boring_scamlist_free(self.0) };
    }
}

fn take_c_string(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned);
    unsafe { boring_adblock_string_free(ptr) };
    text
}

fn make_c_bytes_no_nul(raw: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = raw.iter().copied().filter(|&b| b != 0).collect();
    out.push(0);
    out
}

#[test]
fn ffi_null_and_zero_length_boundaries_are_safe() {
    let ver = unsafe { CStr::from_ptr(boring_adblock_crate_version()) }
        .to_str()
        .expect("crate version must be valid UTF-8");
    assert!(!ver.is_empty());

    // Zero-length inputs with non-null dangling pointer for slice-backed APIs.
    let empty_ptr = NonNull::<u8>::dangling().as_ptr();
    let empty_engine = OwnedEngine(unsafe { boring_adblock_new(empty_ptr, 0) });
    assert!(!empty_engine.0.is_null());

    let empty_scam = OwnedScamList(unsafe { boring_scamlist_new(empty_ptr, 0) });
    assert!(!empty_scam.0.is_null());
    assert_eq!(unsafe { boring_scamlist_size(empty_scam.0) }, 0);

    // Null / zero-length inputs on null-checked FFI entry points.
    let null_list_engine = OwnedEngine(unsafe { boring_adblock_new_lists(ptr::null(), 0) });
    assert!(!null_list_engine.0.is_null());

    let bad_entry = BoringAdblockList {
        text: ptr::null(),
        len: 42,
        trusted: 0,
    };
    let skipped_entry_engine = OwnedEngine(unsafe { boring_adblock_new_lists(&bad_entry, 1) });
    assert!(!skipped_entry_engine.0.is_null());

    assert!(unsafe { boring_adblock_deserialize(ptr::null(), 0) }.is_null());
    assert!(unsafe { boring_adblock_deserialize(ptr::null(), 128) }.is_null());
    assert!(unsafe { boring_adblock_deserialize(empty_ptr, 0) }.is_null());

    let mut len_out: usize = 999;
    assert!(unsafe { boring_adblock_serialize(ptr::null(), &mut len_out) }.is_null());
    assert_eq!(len_out, 0);
    assert!(unsafe { boring_adblock_serialize(empty_engine.0, ptr::null_mut()) }.is_null());

    let check_null = take_c_string(unsafe { boring_adblock_check_rules(ptr::null(), 0) });
    assert_eq!(check_null.as_deref(), Some("[]"));
    let check_zero = take_c_string(unsafe { boring_adblock_check_rules(empty_ptr, 0) });
    assert_eq!(check_zero.as_deref(), Some("[]"));

    assert!(unsafe { boring_resources_new(ptr::null(), 0) }.is_null());
    assert!(unsafe { boring_resources_new(ptr::null(), 64) }.is_null());
    assert!(unsafe { boring_resources_new(empty_ptr, 0) }.is_null());
    assert_eq!(unsafe { boring_resources_count(ptr::null()) }, 0);
    assert_eq!(
        unsafe { boring_adblock_use_resources(ptr::null_mut(), ptr::null()) },
        0
    );
    assert_eq!(
        unsafe { boring_adblock_use_resources(empty_engine.0, ptr::null()) },
        0
    );

    let mut redirect_out: *mut c_char = NonNull::<c_char>::dangling().as_ptr();
    assert_eq!(
        unsafe {
            boring_adblock_check_request(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                0,
                &mut redirect_out,
            )
        },
        0
    );
    assert!(redirect_out.is_null());
    assert_eq!(
        unsafe {
            boring_adblock_check_request(
                empty_engine.0,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                1,
                1,
                ptr::null_mut(),
            )
        },
        0
    );
    assert_eq!(
        unsafe { boring_adblock_check(ptr::null(), ptr::null(), ptr::null(), ptr::null()) },
        0
    );

    assert!(unsafe { boring_adblock_url_cosmetic_resources(ptr::null(), ptr::null()) }.is_null());
    assert!(
        unsafe { boring_adblock_url_cosmetic_resources(empty_engine.0, ptr::null()) }.is_null()
    );
    assert!(unsafe {
        boring_adblock_hidden_class_id_selectors(
            ptr::null(),
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
        )
    }
    .is_null());

    assert_eq!(
        unsafe { boring_scamlist_contains(ptr::null(), ptr::null()) },
        0
    );
    assert_eq!(
        unsafe { boring_scamlist_contains(empty_scam.0, ptr::null()) },
        0
    );
    assert_eq!(unsafe { boring_scamlist_size(ptr::null()) }, 0);

    // Freeing null pointers must be a safe no-op.
    unsafe {
        boring_adblock_free(ptr::null_mut());
        boring_resources_free(ptr::null_mut());
        boring_scamlist_free(ptr::null_mut());
        boring_adblock_string_free(ptr::null_mut());
        boring_adblock_bytes_free(ptr::null_mut(), 0);
    }
}

#[test]
fn ffi_deserialize_survives_corrupted_truncated_and_random_blobs() {
    let rules = b"||ads.example.com^$script\n@@||safe.example.com^$script\nexample.com##.banner\n";
    let engine = OwnedEngine(unsafe { boring_adblock_new(rules.as_ptr(), rules.len()) });
    assert!(!engine.0.is_null());

    let mut raw_len: usize = 0;
    let raw_ptr = unsafe { boring_adblock_serialize(engine.0, &mut raw_len) };
    assert!(!raw_ptr.is_null());
    assert!(raw_len > 0);
    let serialized = unsafe { std::slice::from_raw_parts(raw_ptr, raw_len) }.to_vec();
    unsafe { boring_adblock_bytes_free(raw_ptr, raw_len) };

    // Valid round-trip must succeed.
    let loaded =
        OwnedEngine(unsafe { boring_adblock_deserialize(serialized.as_ptr(), serialized.len()) });
    assert!(!loaded.0.is_null());

    // Prefix truncations across the serialized blob.
    let step = (serialized.len() / 24).max(1);
    let mut trunc = 1;
    while trunc < serialized.len() {
        let handle = unsafe { boring_adblock_deserialize(serialized.as_ptr(), trunc) };
        if !handle.is_null() {
            unsafe { boring_adblock_free(handle) };
        }
        trunc += step;
    }

    // Fixed pathological headers and lengths.
    let pathological: &[&[u8]] = &[
        b"\x00",
        b"\xff\xff\xff\xff\xff\xff\xff\xff",
        b"BADCACHE\x00\x00\x00\x00",
        &[0x80; 64],
        &[0xff; 256],
        &[0x00; 256],
    ];
    for blob in pathological {
        let handle = unsafe { boring_adblock_deserialize(blob.as_ptr(), blob.len()) };
        if !handle.is_null() {
            unsafe { boring_adblock_free(handle) };
        }
    }

    // Deterministic mutation + pure random fuzzing of deserialize.
    let mut rng = SplitMix64::new(0x5eed_cafe_13d0_0001);
    let probe_url = CString::new("https://ads.example.com/a.js").unwrap();
    let probe_src = CString::new("https://example.com/").unwrap();
    let probe_type = CString::new("script").unwrap();

    for i in 0..250 {
        let candidate = if i % 3 == 0 {
            let len = 1 + rng.next_usize(512);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            buf
        } else {
            rng.mutate_bytes(&serialized)
        };
        let handle = unsafe { boring_adblock_deserialize(candidate.as_ptr(), candidate.len()) };
        if !handle.is_null() {
            let owned = OwnedEngine(handle);
            let mut redirect: *mut c_char = ptr::null_mut();
            let _ = unsafe {
                boring_adblock_check_request(
                    owned.0,
                    probe_url.as_ptr(),
                    probe_src.as_ptr(),
                    probe_type.as_ptr(),
                    0,
                    0,
                    &mut redirect,
                )
            };
            let _ = take_c_string(redirect);
        }
    }
}

#[test]
fn ffi_adblock_rules_cosmetics_and_resources_handle_adversarial_inputs() {
    let adversarial_rules: &[&[u8]] = &[
        b"\xff\xfe\xfd||broken-utf8.example^\n\xc0\xaf##.ad\n",
        b"/(a+)+$/$script\n/((((((((((a))))))))))/i\n/unterminated-regex\n",
        b"example.com##div:has(span:has(a:not(.x))):has-text(/foo|bar/)\n",
        b"example.com##+js(trusted-set-cookie, name, val)\nexample.com##+js()\n",
        b"||tracker.example^$redirect=noopjs,important,domain=a.com|~b.com\n",
        b"@@||allow.example^$badoption=1,csp=script-src 'none',generichide\n",
        b"###\n##\n#@#\n#?#div:xpath(//script)\n$invalid\n",
        b"||nul\x00inside.example^$image\n",
    ];

    for raw in adversarial_rules {
        let json = take_c_string(unsafe { boring_adblock_check_rules(raw.as_ptr(), raw.len()) })
            .expect("check_rules must return valid JSON UTF-8");
        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("check_rules output must be valid JSON");
        assert!(parsed.is_array());

        let eng = OwnedEngine(unsafe { boring_adblock_new(raw.as_ptr(), raw.len()) });
        assert!(!eng.0.is_null());
    }

    // Long line stress test.
    let mut long_rule = String::from("||");
    for _ in 0..4000 {
        long_rule.push_str("a.");
    }
    long_rule.push_str("example^$script\n");
    let checked =
        take_c_string(unsafe { boring_adblock_check_rules(long_rule.as_ptr(), long_rule.len()) })
            .expect("long rule check must return JSON");
    assert!(serde_json::from_str::<serde_json::Value>(&checked).is_ok());

    // Malformed and mixed JSON resources.
    let adversarial_resources: &[&[u8]] = &[
        b"",
        b"{}",
        b"null",
        b"\"not-an-array\"",
        b"[",
        b"[1, 2, true, null, {\"name\": 42}]",
        b"\xff\xfe[{\"name\":\"x\"}]",
        b"[{\"name\":\"ok.js\",\"aliases\":[],\"kind\":{\"mime\":\"application/javascript\"},\"content\":\"YWxlcnQoMSk=\"},{\"name\":\"bad\",\"content\":\"!!!not-base64!!!\"}]",
        b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
    ];
    let target_engine = OwnedEngine(unsafe {
        let r = b"||ads.example^$redirect=ok.js\nexample.com##.ad\n";
        boring_adblock_new(r.as_ptr(), r.len())
    });
    assert!(!target_engine.0.is_null());

    for raw in adversarial_resources {
        let res = unsafe { boring_resources_new(raw.as_ptr(), raw.len()) };
        if !res.is_null() {
            let owned_res = OwnedResources(res);
            let _ = unsafe { boring_resources_count(owned_res.0) };
            let rc = unsafe { boring_adblock_use_resources(target_engine.0, owned_res.0) };
            assert_eq!(rc, 1);
        }
    }

    // Adversarial URLs, non-UTF-8 C strings, and cosmetic queries.
    let invalid_utf8_c = b"https://\xff\xfe.example/path\0";
    let mut redirect: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            boring_adblock_check_request(
                target_engine.0,
                invalid_utf8_c.as_ptr().cast::<c_char>(),
                invalid_utf8_c.as_ptr().cast::<c_char>(),
                invalid_utf8_c.as_ptr().cast::<c_char>(),
                0,
                0,
                &mut redirect,
            )
        },
        0
    );
    assert!(redirect.is_null());
    assert!(unsafe {
        boring_adblock_url_cosmetic_resources(
            target_engine.0,
            invalid_utf8_c.as_ptr().cast::<c_char>(),
        )
    }
    .is_null());

    let probe_urls = [
        "",
        "not a url",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "http://[::1]:8080/path?q=1#frag",
        "https://example.com/",
        "https://ads.example/banner.js",
        "https://sub.sub.sub.example.co.uk/a/b/c?x=1",
    ];
    let probe_types = ["script", "image", "document", "unknown-type", ""];
    for url in probe_urls {
        let c_url = CString::new(url).unwrap();
        let cosmetic = take_c_string(unsafe {
            boring_adblock_url_cosmetic_resources(target_engine.0, c_url.as_ptr())
        });
        if let Some(json) = cosmetic {
            assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
        }
        for rtype in probe_types {
            let c_type = CString::new(rtype).unwrap();
            let mut redir: *mut c_char = ptr::null_mut();
            let _ = unsafe {
                boring_adblock_check_request(
                    target_engine.0,
                    c_url.as_ptr(),
                    c_url.as_ptr(),
                    c_type.as_ptr(),
                    0,
                    0,
                    &mut redir,
                )
            };
            let _ = take_c_string(redir);
        }
    }

    // Class/id selector lookup with mixed null + invalid UTF-8 entries.
    let valid_cls = CString::new("ad").unwrap();
    let cls_ptrs: [*const c_char; 3] = [
        ptr::null(),
        invalid_utf8_c.as_ptr().cast::<c_char>(),
        valid_cls.as_ptr(),
    ];
    let selectors = take_c_string(unsafe {
        boring_adblock_hidden_class_id_selectors(
            target_engine.0,
            cls_ptrs.as_ptr(),
            cls_ptrs.len(),
            cls_ptrs.as_ptr(),
            cls_ptrs.len(),
            cls_ptrs.as_ptr(),
            cls_ptrs.len(),
        )
    })
    .expect("hidden_class_id_selectors should return JSON array");
    assert!(serde_json::from_str::<serde_json::Value>(&selectors).is_ok());
}

#[test]
fn ffi_scamlist_and_prng_fuzz_loop() {
    let seed_list = concat!(
        "# comment\n",
        "! adblock comment\n",
        "0.0.0.0 phish.example.com\n",
        "*.sub.bad-site.org.\n",
        "co.uk\n",
        "github.io\n",
        "not-a-host-with/slash\n",
        "nodot\n",
    );
    let scam = OwnedScamList(unsafe { boring_scamlist_new(seed_list.as_ptr(), seed_list.len()) });
    assert!(!scam.0.is_null());
    assert!(unsafe { boring_scamlist_size(scam.0) } >= 2);

    // Public suffixes must never block arbitrary sites.
    for safe_host in [
        "example.co.uk",
        "user.github.io",
        "co.uk",
        "",
        ".",
        "...",
        "example.com",
    ] {
        let c_host = CString::new(safe_host).unwrap();
        assert_eq!(
            unsafe { boring_scamlist_contains(scam.0, c_host.as_ptr()) },
            0,
            "host {safe_host:?} should not be blocked"
        );
    }

    let bad_utf8_host = b"bad.\xff\xfe.example.com\0";
    assert_eq!(
        unsafe { boring_scamlist_contains(scam.0, bad_utf8_host.as_ptr().cast::<c_char>()) },
        0
    );

    // Deterministic PRNG fuzz loop covering all core FFI entry points.
    let mut rng = SplitMix64::new(0x13d0_b012_beef_2026);
    let rule_seed = b"||ad.example.net^$script\nexample.net##.promo\n@@||ok.example.net^\n";
    let res_seed = br#"[{"name":"noop.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"Cg=="}]"#;
    let scam_seed = seed_list.as_bytes();
    let url_seed = b"https://sub.ad.example.net/script.js?x=1";
    let host_seed = b"login.phish.example.com.";

    for iter in 0..160 {
        let mutated_rules = rng.mutate_bytes(rule_seed);
        let checked = take_c_string(unsafe {
            boring_adblock_check_rules(mutated_rules.as_ptr(), mutated_rules.len())
        })
        .expect("check_rules must return JSON");
        assert!(checked.starts_with('['));

        let eng =
            OwnedEngine(unsafe { boring_adblock_new(mutated_rules.as_ptr(), mutated_rules.len()) });
        assert!(!eng.0.is_null());

        let mutated_res = rng.mutate_bytes(res_seed);
        let res = unsafe { boring_resources_new(mutated_res.as_ptr(), mutated_res.len()) };
        if !res.is_null() {
            let owned_res = OwnedResources(res);
            let _ = unsafe { boring_adblock_use_resources(eng.0, owned_res.0) };
        }

        let url_c = make_c_bytes_no_nul(&rng.mutate_bytes(url_seed));
        let src_c = make_c_bytes_no_nul(&rng.mutate_bytes(b"https://example.net/"));
        let typ_c = make_c_bytes_no_nul(&rng.mutate_bytes(b"script"));
        let mut redirect: *mut c_char = ptr::null_mut();
        let _ = unsafe {
            boring_adblock_check_request(
                eng.0,
                url_c.as_ptr().cast::<c_char>(),
                src_c.as_ptr().cast::<c_char>(),
                typ_c.as_ptr().cast::<c_char>(),
                c_int::from(iter % 2 == 0),
                c_int::from(iter % 3 == 0),
                &mut redirect,
            )
        };
        let _ = take_c_string(redirect);
        let _ = take_c_string(unsafe {
            boring_adblock_url_cosmetic_resources(eng.0, url_c.as_ptr().cast::<c_char>())
        });

        let mutated_scam = rng.mutate_bytes(scam_seed);
        let scam_h = OwnedScamList(unsafe {
            boring_scamlist_new(mutated_scam.as_ptr(), mutated_scam.len())
        });
        assert!(!scam_h.0.is_null());
        let host_c = make_c_bytes_no_nul(&rng.mutate_bytes(host_seed));
        let hit = unsafe { boring_scamlist_contains(scam_h.0, host_c.as_ptr().cast::<c_char>()) };
        assert!(hit == 0 || hit == 1);
    }
}
