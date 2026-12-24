// C interface around the adblock engine, built as a small DLL that the
// browser loads. Keeping it a DLL means its Rust runtime stays separate
// from the Rust that Chromium itself links.
//
// Strings handed back to C are allocated here and must be given back to
// `boring_adblock_string_free`, never to the C runtime's free().

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::hash::{BuildHasher, Hasher};
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::resources::{
    InMemoryResourceStorage, PermissionMask, Resource, ResourceImpl, ResourceStorageBackend,
};
use adblock::Engine;

pub mod check;

// Shared scriptlet/$redirect resource slot installed once into each Engine
// before wrapping it in an immutable Arc<Engine>. Hot-path checks read `&Engine`
// directly with zero locks and zero atomic RMWs; `boring_adblock_use_resources`
// hot-swaps the Arc<InMemoryResourceStorage> safely under concurrent reads.
struct SwappableResources {
    has_storage: AtomicBool,
    storage: RwLock<Option<Arc<InMemoryResourceStorage>>>,
}

impl SwappableResources {
    fn new() -> Self {
        Self {
            has_storage: AtomicBool::new(false),
            storage: RwLock::new(None),
        }
    }

    fn set(&self, next: Arc<InMemoryResourceStorage>) -> bool {
        match self.storage.write() {
            Ok(mut guard) => {
                *guard = Some(next);
                self.has_storage.store(true, Ordering::Release);
                true
            }
            Err(_) => false,
        }
    }
}

struct SharedResources(Arc<SwappableResources>);

impl ResourceStorageBackend for SharedResources {
    fn get_resource(&self, resource_ident: &str) -> Option<ResourceImpl> {
        if !self.0.has_storage.load(Ordering::Acquire) {
            return None;
        }
        let guard = self.0.storage.read().ok()?;
        guard.as_ref()?.get_resource(resource_ident)
    }
}

pub struct EngineHandle {
    engine: Arc<Engine>,
    resources: Arc<SwappableResources>,
}

impl EngineHandle {
    fn new(mut engine: Engine) -> Self {
        let resources = Arc::new(SwappableResources::new());
        engine.use_resource_storage(SharedResources(Arc::clone(&resources)));
        Self {
            engine: Arc::new(engine),
            resources,
        }
    }

    #[inline]
    fn engine(&self) -> &Engine {
        &self.engine
    }
}

/// The adblock crate this library is built with. A serialized engine
/// only loads into the same version, so the browser keys its engine
/// cache on this. A test checks it against Cargo.lock.
pub const ADBLOCK_CRATE_VERSION: &CStr = c"0.13.3";

// The engine is read from several browser threads at once. This fails to
// build if the adblock crate is ever built with its "single-thread"
// feature again, which would make those reads a data race.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
    assert_send_sync::<EngineHandle>();
};

fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

// Hands a string to C. Null when it holds a NUL, which JSON never does.
fn to_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

// Reads `count` C strings. Null entries and invalid UTF-8 are skipped.
//
// # Safety
// `items` must be null, or point to `count` pointers that are each null
// or a valid NUL-terminated C string.
unsafe fn str_array<'a>(items: *const *const c_char, count: usize) -> Vec<&'a str> {
    if items.is_null() || count == 0 {
        return Vec::new();
    }
    let items = unsafe { std::slice::from_raw_parts(items, count) };
    items.iter().filter_map(|p| cstr(*p)).collect()
}

fn engine_ref<'a>(handle: *const EngineHandle) -> Option<&'a EngineHandle> {
    if handle.is_null() {
        None
    } else {
        Some(unsafe { &*handle })
    }
}

/// Build an engine from filter list text (one or more lists joined with
/// newlines). Returns null on failure. The caller owns the handle and
/// must give it back to `boring_adblock_free`.
///
/// # Safety
/// `rules` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_new(rules: *const u8, len: usize) -> *mut EngineHandle {
    let result = catch_unwind(|| {
        let bytes = unsafe { std::slice::from_raw_parts(rules, len) };
        let text = String::from_utf8_lossy(bytes);
        Engine::new_with_list_text(text.as_ref())
    });
    match result {
        Ok(engine) => Box::into_raw(Box::new(EngineHandle::new(engine))),
        Err(_) => std::ptr::null_mut(),
    }
}

/// One filter list for `boring_adblock_new_lists`.
#[repr(C)]
pub struct BoringAdblockList {
    /// The list text, not NUL-terminated.
    pub text: *const u8,
    pub len: usize,
    /// Non-zero for a list we trust with every scriptlet permission
    /// (uBO's own lists). Zero for everything else, which then cannot
    /// use trusted scriptlets such as trusted-set-cookie.
    pub trusted: c_int,
}

// Every permission bit. uBO marks its powerful scriptlets
// "requiresTrust" and only runs them from its own lists; the resources
// file carries that as a permission bit, and a trusted list may use any.
const FULL_TRUST: PermissionMask = PermissionMask::from_bits(0xff);

/// Builds one engine from lists given as (text, trusted). The one place
/// lists become an engine, shared by the browser and the list checker.
pub fn build_engine<'a>(lists: impl IntoIterator<Item = (&'a str, bool)>) -> Engine {
    let mut set = FilterSet::new(false);
    for (text, trusted) in lists {
        if text.is_empty() {
            continue;
        }
        let permissions = if trusted {
            FULL_TRUST
        } else {
            PermissionMask::default()
        };
        set.add_filter_list(
            text.to_owned(),
            ParseOptions {
                permissions,
                ..ParseOptions::default()
            },
        );
    }
    Engine::new_with_filter_set(set)
}

/// Builds one engine from several filter lists, each with its own trust
/// level, so a rule in one list can be cancelled by an exception in
/// another. Returns null on failure. The caller owns the handle and must
/// give it back to `boring_adblock_free`.
///
/// # Safety
/// `lists` must be null or point to `count` entries, and each entry's
/// `text` must point to `len` readable bytes (or be null with `len` 0).
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_new_lists(
    lists: *const BoringAdblockList,
    count: usize,
) -> *mut EngineHandle {
    let result = catch_unwind(|| {
        let lists = if lists.is_null() || count == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(lists, count) }
        };
        let texts: Vec<(String, bool)> = lists
            .iter()
            .filter(|list| !list.text.is_null() && list.len != 0)
            .map(|list| {
                // SAFETY: the caller promises `text` points to `len`
                // readable bytes, and null entries were skipped above.
                let bytes = unsafe { std::slice::from_raw_parts(list.text, list.len) };
                (
                    String::from_utf8_lossy(bytes).into_owned(),
                    list.trusted != 0,
                )
            })
            .collect();
        build_engine(
            texts
                .iter()
                .map(|(text, trusted)| (text.as_str(), *trusted)),
        )
    });
    match result {
        Ok(engine) => Box::into_raw(Box::new(EngineHandle::new(engine))),
        Err(_) => std::ptr::null_mut(),
    }
}

// ---- Engine cache ----

/// The adblock crate version, as a static NUL-terminated string. Never
/// free it.
#[no_mangle]
pub extern "C" fn boring_adblock_crate_version() -> *const c_char {
    ADBLOCK_CRATE_VERSION.as_ptr()
}

/// Serializes an engine so it can be loaded again without parsing its
/// lists. Resources are not part of it: give them again after loading.
/// Returns null on failure. On success `*len_out` is the size; free the
/// bytes with `boring_adblock_bytes_free`.
///
/// # Safety
/// `handle` must be null, or an engine from `boring_adblock_new*` that
/// has not been freed. `len_out` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_serialize(
    handle: *const EngineHandle,
    len_out: *mut usize,
) -> *mut u8 {
    if len_out.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: checked for null above; the caller promises it is writable.
    unsafe { *len_out = 0 };
    let Some(engine) = engine_ref(handle) else {
        return std::ptr::null_mut();
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        engine.engine().serialize().into_boxed_slice()
    }));
    let Ok(bytes) = result else {
        return std::ptr::null_mut();
    };
    // SAFETY: as above.
    unsafe { *len_out = bytes.len() };
    Box::into_raw(bytes).cast()
}

/// Frees bytes from `boring_adblock_serialize`.
///
/// # Safety
/// `data` must be null, or bytes from `boring_adblock_serialize` with the
/// length it reported, not already freed.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_bytes_free(data: *mut u8, len: usize) {
    if data.is_null() {
        return;
    }
    // SAFETY: the caller promises this is the boxed slice handed out by
    // boring_adblock_serialize, with its length.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, len)) });
}

/// Loads an engine serialized by `boring_adblock_serialize`. Returns null
/// when the bytes are not one: another crate version, a damaged file or
/// anything else. The caller then builds from the lists instead. Free the
/// engine with `boring_adblock_free`.
///
/// # Safety
/// `data` must be null or point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_deserialize(
    data: *const u8,
    len: usize,
) -> *mut EngineHandle {
    if data.is_null() || len == 0 {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(|| {
        // SAFETY: the caller promises `len` readable bytes at `data`.
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        let mut engine = Engine::default();
        engine.deserialize(bytes).ok()?;
        Some(engine)
    });
    match result {
        Ok(Some(engine)) => Box::into_raw(Box::new(EngineHandle::new(engine))),
        _ => std::ptr::null_mut(),
    }
}

// ---- Checking rules ----

/// Checks filter rules the way a person's own rules are used: standard
/// permissions, never trusted scriptlets. Returns a JSON array of
/// {"line", "rule", "error"} for each line that is not a rule the engine
/// will use (lines are 1-based; comments and blank lines are fine), an
/// empty array when all are, or null on failure. Free the result with
/// `boring_adblock_string_free`.
///
/// # Safety
/// `text` must be null or point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_check_rules(text: *const u8, len: usize) -> *mut c_char {
    let result = catch_unwind(|| {
        let text = if text.is_null() || len == 0 {
            String::new()
        } else {
            // SAFETY: the caller promises `len` readable bytes at `text`.
            let bytes = unsafe { std::slice::from_raw_parts(text, len) };
            String::from_utf8_lossy(bytes).into_owned()
        };
        check::errors_json(&check::check_list(&text, false).errors)
    });
    match result {
        Ok(json) => to_c_string(json),
        Err(_) => std::ptr::null_mut(),
    }
}

// ---- Scriptlet and $redirect resources ----

/// Parsed resources.json, shared by every engine that uses it so the
/// scriptlets and stub files are held in memory once.
pub struct ResourcesHandle {
    storage: Arc<InMemoryResourceStorage>,
    count: usize,
}

// Parses an adblock-rust `Resource` array. An entry that does not parse
// or does not decode is skipped rather than failing the whole file, so
// one bad scriptlet cannot take the rest with it.
fn parse_resources(text: &str) -> Option<(InMemoryResourceStorage, usize)> {
    let entries: Vec<serde_json::Value> = serde_json::from_str(text).ok()?;
    let mut storage = InMemoryResourceStorage::default();
    let mut count = 0;
    for entry in entries {
        let Ok(resource) = serde_json::from_value::<Resource>(entry) else {
            continue;
        };
        if storage.add_resource(resource).is_ok() {
            count += 1;
        }
    }
    Some((storage, count))
}

/// Parses resources.json (a JSON array of adblock-rust `Resource`
/// objects). Returns null when the text is not a JSON array; entries
/// that are broken on their own are skipped. The caller owns the handle
/// and must give it back to `boring_resources_free`.
///
/// # Safety
/// `json` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn boring_resources_new(json: *const u8, len: usize) -> *mut ResourcesHandle {
    if json.is_null() {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(|| {
        let bytes = unsafe { std::slice::from_raw_parts(json, len) };
        let text = std::str::from_utf8(bytes).ok()?;
        parse_resources(text)
    });
    match result {
        Ok(Some((storage, count))) => Box::into_raw(Box::new(ResourcesHandle {
            storage: Arc::new(storage),
            count,
        })),
        _ => std::ptr::null_mut(),
    }
}

/// How many resources were loaded. Used for logging.
///
/// # Safety
/// `handle` must be null, or resources from `boring_resources_new` that
/// have not been freed.
#[no_mangle]
pub unsafe extern "C" fn boring_resources_count(handle: *const ResourcesHandle) -> usize {
    if handle.is_null() {
        return 0;
    }
    unsafe { &*handle }.count
}

/// Frees resources. Engines already given them keep their own reference.
///
/// # Safety
/// `handle` must be null, or resources from `boring_resources_new` that
/// have not already been freed. It must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn boring_resources_free(handle: *mut ResourcesHandle) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Gives an engine the scriptlets and $redirect stubs to use. Replaces
/// any it had. Returns 1 on success, 0 otherwise. Network blocking works
/// with or without resources; without them, ##+js rules inject nothing
/// and $redirect rules block instead of redirecting.
///
/// Safe while other threads are checking requests: `EngineHandle` holds an
/// immutable `Arc<Engine>` and swaps only the shared resource backend slot,
/// so concurrent request checks never block on an engine write lock.
///
/// # Safety
/// `handle` must be null, or an engine from `boring_adblock_new*` that
/// has not been freed. `resources` must be null, or resources from
/// `boring_resources_new` that have not been freed.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_use_resources(
    handle: *mut EngineHandle,
    resources: *const ResourcesHandle,
) -> c_int {
    if handle.is_null() || resources.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let engine = unsafe { &*handle };
        let storage = Arc::clone(&unsafe { &*resources }.storage);
        if engine.resources.set(storage) {
            1
        } else {
            0
        }
    }));
    result.unwrap_or(0)
}

// ---- Network requests ----

/// Returns 1 when the request should be blocked, 0 otherwise.
///
/// # Safety
/// `handle` must be null, or an engine from `boring_adblock_new` that has
/// not been freed. The three string arguments must be null or valid
/// NUL-terminated C strings.
///
/// request_type uses the adblock list names: script, image, stylesheet,
/// document, subdocument, xmlhttprequest, font, media, websocket, ping,
/// other.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_check(
    handle: *const EngineHandle,
    url: *const c_char,
    source_url: *const c_char,
    request_type: *const c_char,
) -> c_int {
    if handle.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let url = match cstr(url) {
            Some(u) => u,
            None => return 0,
        };
        let source = cstr(source_url).unwrap_or("");
        let rtype = cstr(request_type).unwrap_or("other");
        let request = match Request::new(url, source, rtype, "GET") {
            Ok(r) => r,
            Err(_) => return 0,
        };
        let engine = unsafe { &*handle }.engine();
        if engine.check_network_request(&request).should_block() {
            1
        } else {
            0
        }
    }));
    result.unwrap_or(0)
}

/// A blocking rule matched (it may still be cancelled by an exception).
pub const BORING_ADBLOCK_MATCHED: c_int = 1;
/// An exception rule matched.
pub const BORING_ADBLOCK_EXCEPTION: c_int = 2;
/// An $important rule matched: block, whatever any exception says, and
/// stop asking further engines.
pub const BORING_ADBLOCK_IMPORTANT: c_int = 4;

/// Checks a request and says what matched, as a mask of the
/// BORING_ADBLOCK_* bits above. 0 means nothing matched or the check
/// failed. The request is blocked when IMPORTANT is set, or when MATCHED
/// is set and EXCEPTION is not.
///
/// To check several engines as one, like uBO checks several lists, pass
/// what earlier engines found: `previously_matched` skips looking for
/// blocking rules and looks only for exceptions to that earlier match;
/// `force_check_exceptions` looks for exceptions even when nothing here
/// matched. Stop at the first IMPORTANT.
///
/// When `redirect_out` is not null it receives a `data:` URL to serve in
/// place of the request when a $redirect or $redirect-rule applies, else
/// null. A redirect alone does not mean the request is blocked: serve it
/// only when the request is blocked. Free it with
/// `boring_adblock_string_free`.
///
/// # Safety
/// `handle` must be null, or an engine from `boring_adblock_new*` that
/// has not been freed. The three string arguments must be null or valid
/// NUL-terminated C strings. `redirect_out` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_check_request(
    handle: *const EngineHandle,
    url: *const c_char,
    source_url: *const c_char,
    request_type: *const c_char,
    previously_matched: c_int,
    force_check_exceptions: c_int,
    redirect_out: *mut *mut c_char,
) -> c_int {
    if !redirect_out.is_null() {
        unsafe { *redirect_out = std::ptr::null_mut() };
    }
    let Some(engine) = engine_ref(handle) else {
        return 0;
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let url = cstr(url)?;
        let source = cstr(source_url).unwrap_or("");
        let rtype = cstr(request_type).unwrap_or("other");
        let request = Request::new(url, source, rtype, "GET").ok()?;
        Some(engine.engine().check_network_request_subset(
            &request,
            previously_matched != 0,
            force_check_exceptions != 0,
        ))
    }));
    let Ok(Some(checked)) = result else {
        return 0;
    };
    let mut flags = 0;
    if checked.filter.is_some() {
        flags |= BORING_ADBLOCK_MATCHED;
    }
    if checked.exception.is_some() {
        flags |= BORING_ADBLOCK_EXCEPTION;
    }
    if checked.important {
        flags |= BORING_ADBLOCK_IMPORTANT;
    }
    if !redirect_out.is_null() {
        if let Some(redirect) = checked.redirect {
            unsafe { *redirect_out = to_c_string(redirect) };
        }
    }
    flags
}

/// Maximum number of engines accepted by `boring_adblock_check_request_multi`.
pub const BORING_ADBLOCK_MAX_MULTI_ENGINES: usize = 8;

/// Checks a request across up to 8 engines in a single FFI crossing, parsing
/// `Request::new` once and applying multi-list uBO semantics: an exception in
/// any engine cancels a block from another, and an `$important` match stops
/// checking remaining engines immediately.
///
/// Null entries inside `engines` are safely skipped. Returns a bitmask of
/// `BORING_ADBLOCK_*` flags, or 0 on invalid arguments, empty/null handles,
/// `engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES`, or panic.
///
/// # Safety
/// `engines` must be null or point to `engine_count` pointers that are each
/// null or a valid unfreed engine from `boring_adblock_new*`. `url`,
/// `source_url`, and `request_type` must be null or valid NUL-terminated C
/// strings. `redirect_out` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_check_request_multi(
    engines: *const *const EngineHandle,
    engine_count: usize,
    url: *const c_char,
    source_url: *const c_char,
    request_type: *const c_char,
    redirect_out: *mut *mut c_char,
) -> c_int {
    if !redirect_out.is_null() {
        unsafe { *redirect_out = std::ptr::null_mut() };
    }
    if engines.is_null() || engine_count == 0 || engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let raw_ptrs = unsafe { std::slice::from_raw_parts(engines, engine_count) };
        let mut active: [Option<&EngineHandle>; BORING_ADBLOCK_MAX_MULTI_ENGINES] =
            [None; BORING_ADBLOCK_MAX_MULTI_ENGINES];
        let mut active_count = 0usize;
        for &ptr in raw_ptrs {
            if let Some(engine) = engine_ref(ptr) {
                active[active_count] = Some(engine);
                active_count += 1;
            }
        }
        if active_count == 0 {
            return None;
        }
        let url = cstr(url)?;
        let source = cstr(source_url).unwrap_or("");
        let rtype = cstr(request_type).unwrap_or("other");
        let request = Request::new(url, source, rtype, "GET").ok()?;
        let force_check_exceptions = active_count > 1;
        let mut matched = false;
        let mut exception = false;
        let mut important = false;
        let mut redirect: Option<String> = None;

        for engine in active[..active_count].iter().flatten() {
            let checked = engine.engine().check_network_request_subset(
                &request,
                matched,
                force_check_exceptions,
            );
            if redirect.is_none() {
                if let Some(r) = checked.redirect {
                    redirect = Some(r);
                }
            }
            matched |= checked.filter.is_some();
            exception |= checked.exception.is_some();
            if checked.important {
                important = true;
                break;
            }
        }

        let mut flags = 0;
        if matched {
            flags |= BORING_ADBLOCK_MATCHED;
        }
        if exception {
            flags |= BORING_ADBLOCK_EXCEPTION;
        }
        if important {
            flags |= BORING_ADBLOCK_IMPORTANT;
        }
        Some((flags, redirect))
    }));
    let Ok(Some((flags, redirect))) = result else {
        return 0;
    };
    if !redirect_out.is_null() {
        if let Some(r) = redirect {
            unsafe { *redirect_out = to_c_string(r) };
        }
    }
    flags
}

// ---- Cosmetic filters ----

/// The cosmetic filters for a page, as JSON:
/// `{"hide_selectors": [..], "procedural_actions": [..], "exceptions":
/// [..], "injected_script": "..", "generichide": false}`.
/// procedural_actions entries are themselves JSON strings in adblock-rust's
/// format. Returns null on failure. Free the result with
/// `boring_adblock_string_free`.
///
/// # Safety
/// `handle` must be null, or an engine from `boring_adblock_new*` that
/// has not been freed. `url` must be null or a valid NUL-terminated C
/// string.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_url_cosmetic_resources(
    handle: *const EngineHandle,
    url: *const c_char,
) -> *mut c_char {
    let Some(engine) = engine_ref(handle) else {
        return std::ptr::null_mut();
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let url = cstr(url)?;
        serde_json::to_string(&engine.engine().url_cosmetic_resources(url)).ok()
    }));
    match result {
        Ok(Some(json)) => to_c_string(json),
        _ => std::ptr::null_mut(),
    }
}

/// Generic hide selectors for the given class names and ids found on a
/// page, as a JSON array of strings. `exceptions` is the exceptions list
/// from `boring_adblock_url_cosmetic_resources`. Class names and ids are
/// passed bare, without the leading `.` or `#`. Returns null on failure.
/// Free the result with `boring_adblock_string_free`.
///
/// # Safety
/// `handle` must be null, or an engine from `boring_adblock_new*` that
/// has not been freed. Each array must be null or point to its count of
/// pointers, each null or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors(
    handle: *const EngineHandle,
    classes: *const *const c_char,
    class_count: usize,
    ids: *const *const c_char,
    id_count: usize,
    exceptions: *const *const c_char,
    exception_count: usize,
) -> *mut c_char {
    let Some(engine) = engine_ref(handle) else {
        return std::ptr::null_mut();
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let classes = unsafe { str_array(classes, class_count) };
        let ids = unsafe { str_array(ids, id_count) };
        let exceptions: HashSet<String> = unsafe { str_array(exceptions, exception_count) }
            .into_iter()
            .map(str::to_owned)
            .collect();
        let selectors = engine
            .engine()
            .hidden_class_id_selectors(classes, ids, &exceptions);
        serde_json::to_string(&selectors).ok()
    }));
    match result {
        Ok(Some(json)) => to_c_string(json),
        _ => std::ptr::null_mut(),
    }
}

// Writes a JSON string array from `items` directly into `buf` without
// allocating intermediate `serde_json::Value` trees.
fn write_json_str_array<'a>(
    buf: &mut Vec<u8>,
    items: impl IntoIterator<Item = &'a str>,
) -> serde_json::Result<()> {
    buf.push(b'[');
    let mut first = true;
    for item in items {
        if !first {
            buf.push(b',');
        }
        first = false;
        serde_json::to_writer(&mut *buf, item)?;
    }
    buf.push(b']');
    Ok(())
}

/// Cosmetic filters for `url` merged across up to `BORING_ADBLOCK_MAX_MULTI_ENGINES`
/// (8) engines in a single FFI crossing and single JSON encode: unions
/// `hide_selectors`, `procedural_actions`, and `exceptions` using
/// `FastHostBuildHasher`, subtracts cross-engine exceptions from
/// `hide_selectors`, concatenates non-empty `injected_script` entries with
/// newlines, and ORs `generichide`.
///
/// Null entries inside `engines` are safely skipped. Returns null on invalid
/// arguments, empty/all-null handles, `engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES`,
/// or panic. Free the result with `boring_adblock_string_free`.
///
/// # Safety
/// `engines` must be null or point to `engine_count` pointers that are each
/// null or a valid unfreed engine from `boring_adblock_new*`. `url` must be
/// null or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_url_cosmetic_resources_multi(
    engines: *const *const EngineHandle,
    engine_count: usize,
    url: *const c_char,
) -> *mut c_char {
    if engines.is_null() || engine_count == 0 || engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let raw_ptrs = unsafe { std::slice::from_raw_parts(engines, engine_count) };
        let mut active: [Option<&EngineHandle>; BORING_ADBLOCK_MAX_MULTI_ENGINES] =
            [None; BORING_ADBLOCK_MAX_MULTI_ENGINES];
        let mut active_count = 0usize;
        for &ptr in raw_ptrs {
            if let Some(engine) = engine_ref(ptr) {
                active[active_count] = Some(engine);
                active_count += 1;
            }
        }
        if active_count == 0 {
            return None;
        }
        let url = cstr(url)?;
        if active_count == 1 {
            return serde_json::to_string(&active[0]?.engine().url_cosmetic_resources(url)).ok();
        }

        let mut hide_selectors: HashSet<String, FastHostBuildHasher> =
            HashSet::with_hasher(FastHostBuildHasher);
        let mut procedural_actions: HashSet<String, FastHostBuildHasher> =
            HashSet::with_hasher(FastHostBuildHasher);
        let mut exceptions: HashSet<String, FastHostBuildHasher> =
            HashSet::with_hasher(FastHostBuildHasher);
        let mut injected_script = String::new();
        let mut generichide = false;

        for engine in active[..active_count].iter().flatten() {
            let res = engine.engine().url_cosmetic_resources(url);
            hide_selectors.extend(res.hide_selectors);
            procedural_actions.extend(res.procedural_actions);
            exceptions.extend(res.exceptions);
            if !res.injected_script.is_empty() {
                if !injected_script.is_empty() {
                    injected_script.push('\n');
                }
                injected_script.push_str(&res.injected_script);
            }
            generichide |= res.generichide;
        }
        for exception in &exceptions {
            hide_selectors.remove(exception);
        }

        let mut buf = Vec::with_capacity(256 + injected_script.len());
        buf.extend_from_slice(b"{\"hide_selectors\":");
        write_json_str_array(&mut buf, hide_selectors.iter().map(String::as_str)).ok()?;
        buf.extend_from_slice(b",\"procedural_actions\":");
        write_json_str_array(&mut buf, procedural_actions.iter().map(String::as_str)).ok()?;
        buf.extend_from_slice(b",\"exceptions\":");
        write_json_str_array(&mut buf, exceptions.iter().map(String::as_str)).ok()?;
        buf.extend_from_slice(b",\"injected_script\":");
        serde_json::to_writer(&mut buf, injected_script.as_str()).ok()?;
        buf.extend_from_slice(b",\"generichide\":");
        buf.extend_from_slice(if generichide { b"true}" } else { b"false}" });
        String::from_utf8(buf).ok()
    }));
    match result {
        Ok(Some(json)) => to_c_string(json),
        _ => std::ptr::null_mut(),
    }
}

/// Generic hide selectors for `classes` and `ids` merged across up to
/// `BORING_ADBLOCK_MAX_MULTI_ENGINES` (8) engines in a single FFI crossing.
/// Converts `classes`, `ids`, and `exceptions` once, deduplicates selectors
/// across all engines using `FastHostBuildHasher`, and returns a single JSON
/// array of strings.
///
/// Null entries inside `engines` are safely skipped. Returns null on invalid
/// arguments, empty/all-null handles, `engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES`,
/// or panic. Free the result with `boring_adblock_string_free`.
///
/// # Safety
/// `engines` must be null or point to `engine_count` pointers that are each
/// null or a valid unfreed engine from `boring_adblock_new*`. Each string
/// array must be null or point to its count of pointers, each null or a valid
/// NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors_multi(
    engines: *const *const EngineHandle,
    engine_count: usize,
    classes: *const *const c_char,
    class_count: usize,
    ids: *const *const c_char,
    id_count: usize,
    exceptions: *const *const c_char,
    exception_count: usize,
) -> *mut c_char {
    if engines.is_null() || engine_count == 0 || engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let raw_ptrs = unsafe { std::slice::from_raw_parts(engines, engine_count) };
        let mut active: [Option<&EngineHandle>; BORING_ADBLOCK_MAX_MULTI_ENGINES] =
            [None; BORING_ADBLOCK_MAX_MULTI_ENGINES];
        let mut active_count = 0usize;
        for &ptr in raw_ptrs {
            if let Some(engine) = engine_ref(ptr) {
                active[active_count] = Some(engine);
                active_count += 1;
            }
        }
        if active_count == 0 {
            return None;
        }
        let classes = unsafe { str_array(classes, class_count) };
        let ids = unsafe { str_array(ids, id_count) };
        let exceptions: HashSet<String> = unsafe { str_array(exceptions, exception_count) }
            .into_iter()
            .map(str::to_owned)
            .collect();
        if active_count == 1 {
            let selectors =
                active[0]?
                    .engine()
                    .hidden_class_id_selectors(classes, ids, &exceptions);
            return serde_json::to_string(&selectors).ok();
        }

        let mut merged: HashSet<String, FastHostBuildHasher> =
            HashSet::with_hasher(FastHostBuildHasher);
        for engine in active[..active_count].iter().flatten() {
            let selectors = engine
                .engine()
                .hidden_class_id_selectors(&classes, &ids, &exceptions);
            merged.extend(selectors);
        }
        let mut buf = Vec::with_capacity(64 + merged.len() * 24);
        write_json_str_array(&mut buf, merged.iter().map(String::as_str)).ok()?;
        String::from_utf8(buf).ok()
    }));
    match result {
        Ok(Some(json)) => to_c_string(json),
        _ => std::ptr::null_mut(),
    }
}

/// Frees a string returned by this library.
///
/// # Safety
/// `s` must be null, or a string returned by this library that has not
/// already been freed. It must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

// Packs non-empty UTF-8 selectors containing no embedded NUL into a flat
// NUL-terminated buffer (`sel1\0sel2\0...`). Returns None when empty.
fn pack_nul_separated<'a>(
    items: impl IntoIterator<Item = &'a str>,
    hint_count: usize,
) -> Option<Box<[u8]>> {
    let mut buf = Vec::with_capacity(hint_count.saturating_mul(24));
    for item in items {
        let bytes = item.as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            continue;
        }
        buf.extend_from_slice(bytes);
        buf.push(0);
    }
    if buf.is_empty() {
        None
    } else {
        Some(buf.into_boxed_slice())
    }
}

/// Zero-JSON packed-buffer variant of
/// `boring_adblock_hidden_class_id_selectors_multi`.
///
/// Writes matching UTF-8 CSS selectors as consecutive NUL-terminated entries
/// (`selector1\0selector2\0...`) into a single flat buffer, storing its byte
/// length in `*len_out`. Free non-null results with `boring_adblock_bytes_free`.
/// Returns null with `*len_out = 0` when zero selectors match or on invalid
/// arguments, oversize `engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES`, or
/// panic.
///
/// # Safety
/// `engines` must be null or point to `engine_count` pointers that are each
/// null or a valid unfreed engine from `boring_adblock_new*`. Each string
/// array must be null or point to its count of pointers, each null or a valid
/// NUL-terminated C string. `len_out` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors_multi_packed(
    engines: *const *const EngineHandle,
    engine_count: usize,
    classes: *const *const c_char,
    class_count: usize,
    ids: *const *const c_char,
    id_count: usize,
    exceptions: *const *const c_char,
    exception_count: usize,
    len_out: *mut usize,
) -> *mut u8 {
    if len_out.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: checked for null above; caller promises `len_out` is writable.
    unsafe { *len_out = 0 };
    if engines.is_null() || engine_count == 0 || engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let raw_ptrs = unsafe { std::slice::from_raw_parts(engines, engine_count) };
        let mut active: [Option<&EngineHandle>; BORING_ADBLOCK_MAX_MULTI_ENGINES] =
            [None; BORING_ADBLOCK_MAX_MULTI_ENGINES];
        let mut active_count = 0usize;
        for &ptr in raw_ptrs {
            if let Some(engine) = engine_ref(ptr) {
                active[active_count] = Some(engine);
                active_count += 1;
            }
        }
        if active_count == 0 {
            return None;
        }
        let classes = unsafe { str_array(classes, class_count) };
        let ids = unsafe { str_array(ids, id_count) };
        let exceptions: HashSet<String> = unsafe { str_array(exceptions, exception_count) }
            .into_iter()
            .map(str::to_owned)
            .collect();
        if active_count == 1 {
            let selectors =
                active[0]?
                    .engine()
                    .hidden_class_id_selectors(classes, ids, &exceptions);
            return pack_nul_separated(selectors.iter().map(String::as_str), selectors.len());
        }

        let mut merged: HashSet<String, FastHostBuildHasher> =
            HashSet::with_hasher(FastHostBuildHasher);
        for engine in active[..active_count].iter().flatten() {
            let selectors = engine
                .engine()
                .hidden_class_id_selectors(&classes, &ids, &exceptions);
            merged.extend(selectors);
        }
        pack_nul_separated(merged.iter().map(String::as_str), merged.len())
    }));
    let Ok(Some(bytes)) = result else {
        return std::ptr::null_mut();
    };
    // SAFETY: checked for null above.
    unsafe { *len_out = bytes.len() };
    Box::into_raw(bytes).cast()
}

/// Frees an engine.
///
/// # Safety
/// `handle` must be null, or an engine from `boring_adblock_new*` that
/// has not already been freed. It must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn boring_adblock_free(handle: *mut EngineHandle) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

// ---- Scam and phishing blocklist ----

// Fast zero-dependency FxHash-style 64-bit hasher for read-only ScamList host
// lookups. ScamList is built once from our signed/shipped blocklist and queried
// concurrently without attacker-controlled insertion, so avoiding SipHash cuts
// per-lookup hash overhead while keeping zero external crates.
const FX_HASH_K: u64 = 0x517cc1b727220a95;

#[derive(Default)]
struct FastHostHasher(u64);

impl FastHostHasher {
    #[inline]
    fn mix_word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(FX_HASH_K);
    }
}

impl Hasher for FastHostHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix_word(i as u64);
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            self.mix_word(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            self.mix_word(word);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as u64;
            self.mix_word(word);
            bytes = &bytes[2..];
        }
        if let Some(&last) = bytes.first() {
            self.mix_word(last as u64);
        }
    }
}

#[derive(Clone, Default)]
struct FastHostBuildHasher;

impl BuildHasher for FastHostBuildHasher {
    type Hasher = FastHostHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHostHasher(0)
    }
}

pub struct ScamList(HashSet<String, FastHostBuildHasher>);

/// Builds a blocklist from text with one host per line. Lines starting
/// with # are comments. A "127.0.0.1 host" hosts file layout also works.
/// The caller owns the list and must give it back to
/// `boring_scamlist_free`.
///
/// # Safety
/// `text` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn boring_scamlist_new(text: *const u8, len: usize) -> *mut ScamList {
    let result = catch_unwind(|| {
        let bytes = unsafe { std::slice::from_raw_parts(text, len) };
        let text = String::from_utf8_lossy(bytes);
        let estimated = (len / 24).min(1_000_000);
        let mut set = HashSet::with_capacity_and_hasher(estimated, FastHostBuildHasher);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            // Take the last field so hosts file lines work too.
            let host = line.split_whitespace().last().unwrap_or("");
            let host = host.trim_start_matches("*.").trim_end_matches('.');
            if host.contains('.') && !host.contains('/') {
                set.insert(host.to_ascii_lowercase());
            }
        }
        set
    });
    match result {
        Ok(set) => Box::into_raw(Box::new(ScamList(set))),
        Err(_) => std::ptr::null_mut(),
    }
}

// Avoids heap String allocation when Chromium's GURL::host() is already
// lowercase (the overwhelming hot-path case).
#[inline]
fn lowercase_ascii_cow(raw: &str) -> Cow<'_, str> {
    if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(raw.to_ascii_lowercase())
    } else {
        Cow::Borrowed(raw)
    }
}

/// Returns 1 when the host, or any parent domain of it, is on the list.
///
/// # Safety
/// `handle` must be null, or a list from `boring_scamlist_new` that has
/// not been freed. `host` must be null or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn boring_scamlist_contains(
    handle: *const ScamList,
    host: *const c_char,
) -> c_int {
    if handle.is_null() {
        return 0;
    }
    let result = catch_unwind(|| {
        let raw = match cstr(host) {
            Some(h) if !h.is_empty() => h,
            _ => return 0,
        };
        let host = lowercase_ascii_cow(raw);
        let set = &unsafe { &*handle }.0;
        let host: &str = host.trim_end_matches('.');
        if host.is_empty() {
            return 0;
        }
        // The walk up stops at the registrable domain (example.com,
        // example.co.uk, name.github.io), so an entry that is a public
        // suffix (co.uk, github.io) never blocks everything under it. A
        // host that is itself a suffix has no such domain and is not
        // blocked.
        let Some(registrable) = psl::domain_str(host) else {
            return 0;
        };
        let mut part = host;
        while part.len() >= registrable.len() {
            if set.contains(part) {
                return 1;
            }
            match part.split_once('.') {
                Some((_, rest)) => part = rest,
                None => break,
            }
        }
        0
    });
    result.unwrap_or(0)
}

/// Frees a blocklist.
///
/// # Safety
/// `handle` must be null, or a list from `boring_scamlist_new` that has
/// not already been freed. It must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn boring_scamlist_free(handle: *mut ScamList) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Returns the number of hosts on the list. Used for logging.
///
/// # Safety
/// `handle` must be null, or a list from `boring_scamlist_new` that has
/// not been freed.
#[no_mangle]
pub unsafe extern "C" fn boring_scamlist_size(handle: *const ScamList) -> usize {
    if handle.is_null() {
        return 0;
    }
    unsafe { &*handle }.0.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    struct Owned(*mut EngineHandle);

    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { boring_adblock_free(self.0) };
        }
    }

    fn engine(lists: &[(&str, bool)]) -> Owned {
        let entries: Vec<BoringAdblockList> = lists
            .iter()
            .map(|(text, trusted)| BoringAdblockList {
                text: text.as_ptr(),
                len: text.len(),
                trusted: c_int::from(*trusted),
            })
            .collect();
        let handle = unsafe { boring_adblock_new_lists(entries.as_ptr(), entries.len()) };
        assert!(!handle.is_null());
        Owned(handle)
    }

    fn scam_list_blocks(list: &str, host: &str) -> bool {
        let handle = unsafe { boring_scamlist_new(list.as_ptr(), list.len()) };
        assert!(!handle.is_null());
        let host = std::ffi::CString::new(host).unwrap();
        let hit = unsafe { boring_scamlist_contains(handle, host.as_ptr()) } == 1;
        unsafe { boring_scamlist_free(handle) };
        hit
    }

    // CERT Polska's rule for its Warning List: block the listed host and
    // its subdomains, never the parent domain.
    #[test]
    fn scam_list_blocks_a_listed_host_and_its_subdomains_but_not_the_parent() {
        let list = "# a list
a.example.com
bad.test
";
        assert!(scam_list_blocks(list, "a.example.com"));
        assert!(scam_list_blocks(list, "b.a.example.com"));
        assert!(scam_list_blocks(list, "x.y.a.example.com"));
        assert!(scam_list_blocks(list, "A.Example.COM."));
        assert!(!scam_list_blocks(list, "example.com"));
        assert!(!scam_list_blocks(list, "b.example.com"));
        assert!(!scam_list_blocks(list, "com"));
        assert!(!scam_list_blocks(list, "notbad.test"));
        assert!(scam_list_blocks(list, "bad.test"));
        assert!(scam_list_blocks(list, "www.bad.test"));
    }

    // An entry that is a public suffix must not block every site under it.
    #[test]
    fn scam_list_entry_that_is_a_public_suffix_blocks_nothing() {
        let list = "co.uk
*.com.au
github.io
blogspot.com
com
bad.example.net
";
        assert!(!scam_list_blocks(list, "shop.co.uk"));
        assert!(!scam_list_blocks(list, "www.shop.co.uk"));
        assert!(!scam_list_blocks(list, "co.uk"));
        assert!(!scam_list_blocks(list, "bank.com.au"));
        assert!(!scam_list_blocks(list, "someone.github.io"));
        assert!(!scam_list_blocks(list, "a.b.someone.github.io"));
        assert!(!scam_list_blocks(list, "blog.blogspot.com"));
        assert!(!scam_list_blocks(list, "example.com"));
        // Ordinary entries still work beside them.
        assert!(scam_list_blocks(list, "bad.example.net"));
        assert!(scam_list_blocks(list, "www.bad.example.net"));
    }

    // A single site on a shared suffix can still be listed, and so can
    // everything under it.
    #[test]
    fn scam_list_blocks_one_site_on_a_shared_suffix() {
        let list = "paypal-login.github.io
fake-shop.co.uk
";
        assert!(scam_list_blocks(list, "paypal-login.github.io"));
        assert!(scam_list_blocks(list, "www.paypal-login.github.io"));
        assert!(!scam_list_blocks(list, "other.github.io"));
        assert!(scam_list_blocks(list, "fake-shop.co.uk"));
        assert!(scam_list_blocks(list, "www.fake-shop.co.uk"));
        assert!(!scam_list_blocks(list, "good-shop.co.uk"));
    }

    #[test]
    fn scam_list_reads_hosts_file_lines() {
        let list = "0.0.0.0 a.example.com
127.0.0.1	b.example.org
";
        assert!(scam_list_blocks(list, "www.a.example.com"));
        assert!(scam_list_blocks(list, "b.example.org"));
        assert!(!scam_list_blocks(list, "example.org"));
    }

    fn resource(name: &str, kind: serde_json::Value, body: &str, permission: u8) -> String {
        serde_json::json!({
            "name": name,
            "aliases": [],
            "kind": kind,
            "content": STANDARD.encode(body),
            "permission": permission,
        })
        .to_string()
    }

    fn give_resources(engine: &Owned, json: &str) {
        unsafe {
            let resources = boring_resources_new(json.as_ptr(), json.len());
            assert!(!resources.is_null());
            assert_eq!(boring_adblock_use_resources(engine.0, resources), 1);
            // The engine keeps its own reference.
            boring_resources_free(resources);
        }
    }

    fn take_string(p: *mut c_char) -> String {
        assert!(!p.is_null());
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        unsafe { boring_adblock_string_free(p) };
        s
    }

    fn cosmetic(engine: &Owned, url: &str) -> serde_json::Value {
        let url = CString::new(url).unwrap();
        let json =
            take_string(unsafe { boring_adblock_url_cosmetic_resources(engine.0, url.as_ptr()) });
        serde_json::from_str(&json).unwrap()
    }

    fn check(engine: &Owned, url: &str, rtype: &str) -> (c_int, Option<String>) {
        let url = CString::new(url).unwrap();
        let source = CString::new("https://page.test/").unwrap();
        let rtype = CString::new(rtype).unwrap();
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
        let redirect = (!redirect.is_null()).then(|| take_string(redirect));
        (flags, redirect)
    }

    // A template scriptlet that needs trust bit 1, like uBO's trusted-*.
    fn trusted_scriptlet() -> String {
        format!(
            "[{}]",
            resource(
                "trusted-test.js",
                serde_json::json!("template"),
                "window.trustedRan = '{{1}}';",
                1,
            )
        )
    }

    #[test]
    fn hide_rule_reaches_hide_selectors() {
        let e = engine(&[("example.com##.ad-banner\n", false)]);
        let res = cosmetic(&e, "https://example.com/page");
        let selectors = res["hide_selectors"].as_array().unwrap();
        assert!(selectors.iter().any(|s| s == ".ad-banner"));
        assert_eq!(res["generichide"], false);

        let other = cosmetic(&e, "https://other.test/");
        assert!(other["hide_selectors"].as_array().unwrap().is_empty());
    }

    // Needs the crate's css-validation feature. Without it the rule comes
    // back as a plain selector, which the page's CSS parser rejects, and
    // the element stays visible.
    #[test]
    fn procedural_rule_reaches_procedural_actions() {
        let e = engine(&[("example.com##div:has-text(Sponsored)\n", false)]);
        let res = cosmetic(&e, "https://example.com/page");
        assert!(res["hide_selectors"].as_array().unwrap().is_empty());
        let actions = res["procedural_actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1);
        assert!(actions[0].as_str().unwrap().contains("has-text"));
    }

    #[test]
    fn generic_hide_rule_found_by_class() {
        let e = engine(&[("##.sponsored-card\n", false)]);
        let class = CString::new("sponsored-card").unwrap();
        let classes = [class.as_ptr()];
        let json = take_string(unsafe {
            boring_adblock_hidden_class_id_selectors(
                e.0,
                classes.as_ptr(),
                1,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        });
        let selectors: Vec<String> = serde_json::from_str(&json).unwrap();
        assert_eq!(selectors, vec![".sponsored-card".to_string()]);
    }

    #[test]
    fn scriptlet_rule_injects_script() {
        let e = engine(&[("example.com##+js(boring-test, 42)\n", false)]);
        let resources = format!(
            "[{}]",
            resource(
                "boring-test.js",
                serde_json::json!("template"),
                "window.boringTest = '{{1}}';",
                0,
            )
        );
        give_resources(&e, &resources);
        let res = cosmetic(&e, "https://example.com/");
        let script = res["injected_script"].as_str().unwrap();
        assert!(script.contains("window.boringTest = '42';"), "{script}");
    }

    #[test]
    fn redirect_rule_returns_data_url() {
        let e = engine(&[("||ads.test/player.js$script,redirect=noop.js\n", false)]);
        let resources = format!(
            "[{}]",
            resource(
                "noop.js",
                serde_json::json!({ "mime": "application/javascript" }),
                "(function() {})();",
                0,
            )
        );
        give_resources(&e, &resources);
        let (flags, redirect) = check(&e, "https://ads.test/player.js", "script");
        assert_ne!(flags & BORING_ADBLOCK_MATCHED, 0);
        let redirect = redirect.expect("a redirect");
        assert!(
            redirect.starts_with("data:application/javascript;base64,"),
            "{redirect}"
        );
    }

    // uBO answers fetch and XHR calls to Google's ad server with a stub.
    // A <script> from the same server must not get that stub from an
    // $xhr rule; another rule blocks it.
    #[test]
    fn xhr_redirect_does_not_reach_scripts() {
        let e = engine(&[(
            "||pagead2.googlesyndication.com^\n\
             ||pagead2.googlesyndication.com^$xhr,redirect=noop.js\n",
            false,
        )]);
        let resources = format!(
            "[{}]",
            resource(
                "noop.js",
                serde_json::json!({ "mime": "application/javascript" }),
                "(function() {})();",
                0,
            )
        );
        give_resources(&e, &resources);
        let url = "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js";
        let (xhr_flags, xhr_redirect) = check(&e, url, "xmlhttprequest");
        assert_ne!(xhr_flags & BORING_ADBLOCK_MATCHED, 0);
        assert!(xhr_redirect.is_some());
        let (script_flags, script_redirect) = check(&e, url, "script");
        assert_ne!(script_flags & BORING_ADBLOCK_MATCHED, 0);
        assert!(script_redirect.is_none(), "{script_redirect:?}");
    }

    #[test]
    fn redirect_without_resources_still_blocks() {
        let e = engine(&[("||ads.test/player.js$script,redirect=noop.js\n", false)]);
        let (flags, redirect) = check(&e, "https://ads.test/player.js", "script");
        assert_ne!(flags & BORING_ADBLOCK_MATCHED, 0);
        assert!(redirect.is_none());
    }

    #[test]
    fn trusted_scriptlet_needs_trusted_list() {
        let rule = "example.com##+js(trusted-test, yes)\n";

        let standard = engine(&[(rule, false)]);
        give_resources(&standard, &trusted_scriptlet());
        let res = cosmetic(&standard, "https://example.com/");
        assert!(!res["injected_script"]
            .as_str()
            .unwrap()
            .contains("trustedRan"));

        let trusted = engine(&[("", false), (rule, true)]);
        give_resources(&trusted, &trusted_scriptlet());
        let res = cosmetic(&trusted, "https://example.com/");
        assert!(res["injected_script"]
            .as_str()
            .unwrap()
            .contains("window.trustedRan = 'yes';"));
    }

    #[test]
    fn exception_in_one_list_cancels_block_in_another() {
        let e = engine(&[
            ("||tracker.test^\n", false),
            ("@@||tracker.test/ok.js\n", true),
        ]);
        let (flags, _) = check(&e, "https://tracker.test/ok.js", "script");
        assert_ne!(flags & BORING_ADBLOCK_MATCHED, 0);
        assert_ne!(flags & BORING_ADBLOCK_EXCEPTION, 0);
        let (flags, _) = check(&e, "https://tracker.test/bad.js", "script");
        assert_eq!(flags, BORING_ADBLOCK_MATCHED);
    }

    #[test]
    fn earlier_match_is_excepted_by_later_engine() {
        let later = engine(&[("@@||tracker.test/ok.js\n", false)]);
        let url = CString::new("https://tracker.test/ok.js").unwrap();
        let rtype = CString::new("script").unwrap();
        let flags = unsafe {
            boring_adblock_check_request(
                later.0,
                url.as_ptr(),
                std::ptr::null(),
                rtype.as_ptr(),
                1,
                0,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(flags & BORING_ADBLOCK_EXCEPTION, 0);
    }

    #[test]
    fn bad_resources_do_not_break_blocking() {
        let bad = "not json";
        assert!(unsafe { boring_resources_new(bad.as_ptr(), bad.len()) }.is_null());

        // One broken entry is skipped, the good one still loads.
        let mixed = format!(
            "[{{\"name\": 5}}, {}]",
            resource(
                "noop.js",
                serde_json::json!({ "mime": "application/javascript" }),
                "",
                0
            )
        );
        let resources = unsafe { boring_resources_new(mixed.as_ptr(), mixed.len()) };
        assert_eq!(unsafe { boring_resources_count(resources) }, 1);
        unsafe { boring_resources_free(resources) };

        let e = engine(&[("||ads.test^\n", false)]);
        let (flags, _) = check(&e, "https://ads.test/x.js", "script");
        assert_eq!(flags, BORING_ADBLOCK_MATCHED);
    }

    #[test]
    fn null_arguments_are_safe() {
        unsafe {
            let mut out: *mut c_char = std::ptr::null_mut();
            assert_eq!(
                boring_adblock_check_request(
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    0,
                    &mut out,
                ),
                0
            );
            assert!(out.is_null());
            assert!(
                boring_adblock_url_cosmetic_resources(std::ptr::null(), std::ptr::null()).is_null()
            );
            assert_eq!(
                boring_adblock_use_resources(std::ptr::null_mut(), std::ptr::null()),
                0
            );
            boring_adblock_string_free(std::ptr::null_mut());
            boring_resources_free(std::ptr::null_mut());
            let e = boring_adblock_new_lists(std::ptr::null(), 0);
            assert!(!e.is_null());
            boring_adblock_free(e);
        }
    }

    #[test]
    fn old_single_list_functions_still_work() {
        let rules = "||ads.test^\n";
        let e = Owned(unsafe { boring_adblock_new(rules.as_ptr(), rules.len()) });
        let url = CString::new("https://ads.test/a.js").unwrap();
        let rtype = CString::new("script").unwrap();
        let blocked =
            unsafe { boring_adblock_check(e.0, url.as_ptr(), std::ptr::null(), rtype.as_ptr()) };
        assert_eq!(blocked, 1);
    }
    // The cache key names this version, so it has to be the one built.
    #[test]
    fn crate_version_matches_cargo_lock() {
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
        let version = ADBLOCK_CRATE_VERSION.to_str().unwrap();
        assert!(
            lock.contains(&format!("name = \"adblock\"\nversion = \"{version}\"")),
            "Cargo.lock does not pin adblock {version}; update ADBLOCK_CRATE_VERSION"
        );
        let exported = unsafe { CStr::from_ptr(boring_adblock_crate_version()) };
        assert_eq!(exported, ADBLOCK_CRATE_VERSION);
    }

    fn roundtrip(e: &Owned) -> Owned {
        let mut len = 0;
        let bytes = unsafe { boring_adblock_serialize(e.0, &mut len) };
        assert!(!bytes.is_null());
        assert!(len > 0);
        let loaded = unsafe { boring_adblock_deserialize(bytes, len) };
        unsafe { boring_adblock_bytes_free(bytes, len) };
        assert!(!loaded.is_null());
        Owned(loaded)
    }

    #[test]
    fn serialized_engine_blocks_and_hides_the_same() {
        let e = engine(&[
            ("||tracker.test^\nexample.com##.ad-banner\n", false),
            ("@@||tracker.test/ok.js\n", true),
        ]);
        let loaded = roundtrip(&e);
        let (flags, _) = check(&loaded, "https://tracker.test/bad.js", "script");
        assert_eq!(flags, BORING_ADBLOCK_MATCHED);
        let (flags, _) = check(&loaded, "https://tracker.test/ok.js", "script");
        assert_ne!(flags & BORING_ADBLOCK_EXCEPTION, 0);
        let res = cosmetic(&loaded, "https://example.com/");
        assert!(res["hide_selectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == ".ad-banner"));
    }

    // Resources are not in the serialized engine. The browser gives them
    // again after loading, and then scriptlets and trust work as before.
    #[test]
    fn resources_given_after_loading_still_apply_with_trust() {
        let rule = "example.com##+js(trusted-test, yes)\n";
        let trusted = engine(&[("", false), (rule, true)]);
        let loaded = roundtrip(&trusted);
        give_resources(&loaded, &trusted_scriptlet());
        let res = cosmetic(&loaded, "https://example.com/");
        assert!(res["injected_script"]
            .as_str()
            .unwrap()
            .contains("window.trustedRan = 'yes';"));

        let standard = engine(&[(rule, false)]);
        let loaded = roundtrip(&standard);
        give_resources(&loaded, &trusted_scriptlet());
        let res = cosmetic(&loaded, "https://example.com/");
        assert!(!res["injected_script"]
            .as_str()
            .unwrap()
            .contains("trustedRan"));
    }

    #[test]
    fn damaged_cache_is_refused() {
        let e = engine(&[("||tracker.test^\n", false)]);
        let mut len = 0;
        let bytes = unsafe { boring_adblock_serialize(e.0, &mut len) };
        let mut copy = unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec();
        unsafe { boring_adblock_bytes_free(bytes, len) };
        let middle = copy.len() / 2;
        copy[middle] ^= 0xff;
        assert!(unsafe { boring_adblock_deserialize(copy.as_ptr(), copy.len()) }.is_null());
        let junk = b"not an engine at all";
        assert!(unsafe { boring_adblock_deserialize(junk.as_ptr(), junk.len()) }.is_null());
        assert!(unsafe { boring_adblock_deserialize(std::ptr::null(), 0) }.is_null());
        assert!(unsafe { boring_adblock_serialize(std::ptr::null(), &mut len) }.is_null());
        assert_eq!(len, 0);
    }

    #[test]
    fn scam_list_zero_alloc_lowercase_cow_avoids_heap_for_lowercase_hosts() {
        let borrowed = lowercase_ascii_cow("sub.example.com");
        assert!(matches!(borrowed, Cow::Borrowed("sub.example.com")));
        let owned = lowercase_ascii_cow("Sub.Example.COM");
        assert!(matches!(owned, Cow::Owned(ref s) if s == "sub.example.com"));

        // Edge cases on FFI entry point: empty, dots-only, null host/handle.
        let list = "phish.example.com\n";
        let handle = unsafe { boring_scamlist_new(list.as_ptr(), list.len()) };
        assert!(!handle.is_null());
        let empty = CString::new("").unwrap();
        let dots = CString::new("...").unwrap();
        let lower = CString::new("login.phish.example.com").unwrap();
        let upper = CString::new("LOGIN.PHISH.EXAMPLE.COM.").unwrap();
        assert_eq!(
            unsafe { boring_scamlist_contains(handle, empty.as_ptr()) },
            0
        );
        assert_eq!(
            unsafe { boring_scamlist_contains(handle, dots.as_ptr()) },
            0
        );
        assert_eq!(
            unsafe { boring_scamlist_contains(handle, std::ptr::null()) },
            0
        );
        assert_eq!(
            unsafe { boring_scamlist_contains(std::ptr::null(), lower.as_ptr()) },
            0
        );
        assert_eq!(
            unsafe { boring_scamlist_contains(handle, lower.as_ptr()) },
            1
        );
        assert_eq!(
            unsafe { boring_scamlist_contains(handle, upper.as_ptr()) },
            1
        );
        unsafe { boring_scamlist_free(handle) };
    }

    #[test]
    fn check_request_multi_matches_single_engine_loop_semantics() {
        let e_main = engine(&[(
            "||tracker.test^\n\
             ||ads.test/player.js$script,redirect=noop.js\n\
             ||forced.test^$important\n",
            false,
        )]);
        let e_cookies = engine(&[(
            "||cookie-cmp.test^\n\
             @@||tracker.test/allowed.js\n\
             @@||forced.test/try-allow.js\n",
            false,
        )]);
        let resources = format!(
            "[{}]",
            resource(
                "noop.js",
                serde_json::json!({ "mime": "application/javascript" }),
                "(function() {})();",
                0,
            )
        );
        give_resources(&e_main, &resources);

        let handles: [*const EngineHandle; 2] = [e_main.0, e_cookies.0];
        let run_multi = |url: &str, rtype: &str| -> (c_int, Option<String>) {
            let url = CString::new(url).unwrap();
            let source = CString::new("https://page.test/").unwrap();
            let rtype = CString::new(rtype).unwrap();
            let mut redirect: *mut c_char = std::ptr::null_mut();
            let flags = unsafe {
                boring_adblock_check_request_multi(
                    handles.as_ptr(),
                    handles.len(),
                    url.as_ptr(),
                    source.as_ptr(),
                    rtype.as_ptr(),
                    &mut redirect,
                )
            };
            let redirect = (!redirect.is_null()).then(|| take_string(redirect));
            (flags, redirect)
        };

        // 1. Blocked by main engine only.
        let (flags, redir) = run_multi("https://tracker.test/bad.js", "script");
        assert_eq!(flags, BORING_ADBLOCK_MATCHED);
        assert!(redir.is_none());

        // 2. Blocked by main, cancelled by exception in cookies engine.
        let (flags, _) = run_multi("https://tracker.test/allowed.js", "script");
        assert_ne!(flags & BORING_ADBLOCK_MATCHED, 0);
        assert_ne!(flags & BORING_ADBLOCK_EXCEPTION, 0);
        assert_eq!(flags & BORING_ADBLOCK_IMPORTANT, 0);

        // 3. Blocked by second engine (cookies).
        let (flags, _) = run_multi("https://cookie-cmp.test/banner.js", "script");
        assert_eq!(flags, BORING_ADBLOCK_MATCHED);

        // 4. $important in main short-circuits exception in cookies.
        let (flags, _) = run_multi("https://forced.test/try-allow.js", "script");
        assert_ne!(flags & BORING_ADBLOCK_IMPORTANT, 0);
        assert_eq!(flags & BORING_ADBLOCK_EXCEPTION, 0);

        // 5. $redirect stub propagated cleanly.
        let (flags, redir) = run_multi("https://ads.test/player.js", "script");
        assert_ne!(flags & BORING_ADBLOCK_MATCHED, 0);
        assert!(redir
            .expect("redirect data url")
            .starts_with("data:application/javascript;base64,"));

        // 6. Clean URL returns 0.
        let (flags, redir) = run_multi("https://clean.example.org/app.js", "script");
        assert_eq!(flags, 0);
        assert!(redir.is_none());

        // 7. Null entries inside array are skipped; null/zero/oversize count return 0.
        let mixed: [*const EngineHandle; 3] = [std::ptr::null(), e_cookies.0, std::ptr::null()];
        let url = CString::new("https://cookie-cmp.test/banner.js").unwrap();
        let source = CString::new("https://page.test/").unwrap();
        let rtype = CString::new("script").unwrap();
        let mut out: *mut c_char = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                boring_adblock_check_request_multi(
                    mixed.as_ptr(),
                    mixed.len(),
                    url.as_ptr(),
                    source.as_ptr(),
                    rtype.as_ptr(),
                    &mut out,
                )
            },
            BORING_ADBLOCK_MATCHED
        );
        assert!(out.is_null());

        let too_many = [e_main.0 as *const EngineHandle; BORING_ADBLOCK_MAX_MULTI_ENGINES + 1];
        assert_eq!(
            unsafe {
                boring_adblock_check_request_multi(
                    too_many.as_ptr(),
                    too_many.len(),
                    url.as_ptr(),
                    source.as_ptr(),
                    rtype.as_ptr(),
                    &mut out,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                boring_adblock_check_request_multi(
                    std::ptr::null(),
                    2,
                    url.as_ptr(),
                    source.as_ptr(),
                    rtype.as_ptr(),
                    &mut out,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                boring_adblock_check_request_multi(
                    handles.as_ptr(),
                    0,
                    url.as_ptr(),
                    source.as_ptr(),
                    rtype.as_ptr(),
                    &mut out,
                )
            },
            0
        );
        let all_null = [std::ptr::null::<EngineHandle>(); 2];
        assert_eq!(
            unsafe {
                boring_adblock_check_request_multi(
                    all_null.as_ptr(),
                    all_null.len(),
                    url.as_ptr(),
                    source.as_ptr(),
                    rtype.as_ptr(),
                    &mut out,
                )
            },
            0
        );
    }

    #[test]
    fn url_cosmetic_resources_multi_merges_and_subtracts_cross_engine_exceptions() {
        let e_main = engine(&[(
            "example.com##.ad-banner\n\
             example.com##.shared-promo\n\
             example.com##.excepted-in-custom\n\
             example.com##div:has-text(Sponsored)\n\
             example.com##+js(script-a, 1)\n",
            false,
        )]);
        let e_cookies = engine(&[(
            "example.com##.cookie-wall\n\
             example.com##.shared-promo\n\
             example.com##div:has-text(Cookies)\n\
             example.com##+js(script-b, 2)\n",
            false,
        )]);
        let e_custom = engine(&[(
            "example.com#@#.excepted-in-custom\n\
             @@||generichide.example^$generichide\n",
            false,
        )]);
        let resources = format!(
            "[{}, {}]",
            resource(
                "script-a.js",
                serde_json::json!("template"),
                "window.__a = '{{1}}';",
                0,
            ),
            resource(
                "script-b.js",
                serde_json::json!("template"),
                "window.__b = '{{1}}';",
                0,
            ),
        );
        give_resources(&e_main, &resources);
        give_resources(&e_cookies, &resources);

        let handles: [*const EngineHandle; 3] = [e_main.0, e_cookies.0, e_custom.0];
        let url = CString::new("https://example.com/article").unwrap();
        let json = take_string(unsafe {
            boring_adblock_url_cosmetic_resources_multi(
                handles.as_ptr(),
                handles.len(),
                url.as_ptr(),
            )
        });
        let res: serde_json::Value = serde_json::from_str(&json).unwrap();

        let mut hide: Vec<String> = res["hide_selectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        hide.sort();
        assert_eq!(
            hide,
            vec![
                ".ad-banner".to_string(),
                ".cookie-wall".to_string(),
                ".shared-promo".to_string()
            ]
        );
        let exceptions: Vec<String> = res["exceptions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert!(exceptions.contains(&".excepted-in-custom".to_string()));
        assert_eq!(res["procedural_actions"].as_array().unwrap().len(), 2);
        let script = res["injected_script"].as_str().unwrap();
        assert!(script.contains("window.__a = '1';"), "{script}");
        assert!(script.contains("window.__b = '2';"), "{script}");
        assert_eq!(res["generichide"], false);

        // $generichide in any engine propagates as true.
        let gh_url = CString::new("https://generichide.example/page").unwrap();
        let gh_json = take_string(unsafe {
            boring_adblock_url_cosmetic_resources_multi(
                handles.as_ptr(),
                handles.len(),
                gh_url.as_ptr(),
            )
        });
        let gh_res: serde_json::Value = serde_json::from_str(&gh_json).unwrap();
        assert_eq!(gh_res["generichide"], true);

        // Null entries inside engines array are skipped cleanly.
        let sparse: [*const EngineHandle; 3] = [std::ptr::null(), e_cookies.0, std::ptr::null()];
        let sparse_json = take_string(unsafe {
            boring_adblock_url_cosmetic_resources_multi(sparse.as_ptr(), sparse.len(), url.as_ptr())
        });
        let sparse_res: serde_json::Value = serde_json::from_str(&sparse_json).unwrap();
        assert!(sparse_res["hide_selectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == ".cookie-wall"));

        // Invalid args return null safely.
        unsafe {
            assert!(
                boring_adblock_url_cosmetic_resources_multi(std::ptr::null(), 1, url.as_ptr())
                    .is_null()
            );
            assert!(
                boring_adblock_url_cosmetic_resources_multi(handles.as_ptr(), 0, url.as_ptr())
                    .is_null()
            );
            let too_many = [e_main.0 as *const EngineHandle; BORING_ADBLOCK_MAX_MULTI_ENGINES + 1];
            assert!(boring_adblock_url_cosmetic_resources_multi(
                too_many.as_ptr(),
                too_many.len(),
                url.as_ptr()
            )
            .is_null());
            let all_null = [std::ptr::null::<EngineHandle>(); 2];
            assert!(boring_adblock_url_cosmetic_resources_multi(
                all_null.as_ptr(),
                all_null.len(),
                url.as_ptr()
            )
            .is_null());
            assert!(boring_adblock_url_cosmetic_resources_multi(
                handles.as_ptr(),
                handles.len(),
                std::ptr::null()
            )
            .is_null());
        }
    }

    #[test]
    fn hidden_class_id_selectors_multi_merges_dedups_and_respects_exceptions() {
        let e_main = engine(&[(
            "##.ad-banner\n\
             ##.shared-slot\n\
             ##.excepted-card\n\
             ###ad-header\n",
            false,
        )]);
        let e_cookies = engine(&[(
            "##.cookie-modal\n\
             ##.shared-slot\n\
             ###consent-bar\n",
            false,
        )]);

        let classes_cs: Vec<CString> = [
            "ad-banner",
            "shared-slot",
            "excepted-card",
            "cookie-modal",
            "unrelated",
        ]
        .into_iter()
        .map(|s| CString::new(s).unwrap())
        .collect();
        let ids_cs: Vec<CString> = ["ad-header", "consent-bar", "main-app"]
            .into_iter()
            .map(|s| CString::new(s).unwrap())
            .collect();
        let exc_cs: Vec<CString> = [".excepted-card"]
            .into_iter()
            .map(|s| CString::new(s).unwrap())
            .collect();

        let class_ptrs: Vec<*const c_char> = classes_cs.iter().map(|s| s.as_ptr()).collect();
        let id_ptrs: Vec<*const c_char> = ids_cs.iter().map(|s| s.as_ptr()).collect();
        let exc_ptrs: Vec<*const c_char> = exc_cs.iter().map(|s| s.as_ptr()).collect();
        let handles: [*const EngineHandle; 2] = [e_main.0, e_cookies.0];

        let json = take_string(unsafe {
            boring_adblock_hidden_class_id_selectors_multi(
                handles.as_ptr(),
                handles.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
            )
        });
        let mut got: Vec<String> = serde_json::from_str(&json).unwrap();
        got.sort();
        assert_eq!(
            got,
            vec![
                "#ad-header".to_string(),
                "#consent-bar".to_string(),
                ".ad-banner".to_string(),
                ".cookie-modal".to_string(),
                ".shared-slot".to_string(),
            ]
        );

        // Compare exact parity against single-engine loop.
        let mut expected = HashSet::new();
        for &h in &handles {
            let single_json = take_string(unsafe {
                boring_adblock_hidden_class_id_selectors(
                    h,
                    class_ptrs.as_ptr(),
                    class_ptrs.len(),
                    id_ptrs.as_ptr(),
                    id_ptrs.len(),
                    exc_ptrs.as_ptr(),
                    exc_ptrs.len(),
                )
            });
            let single: Vec<String> = serde_json::from_str(&single_json).unwrap();
            expected.extend(single);
        }
        let mut expected_sorted: Vec<String> = expected.into_iter().collect();
        expected_sorted.sort();
        assert_eq!(got, expected_sorted);

        // Null/zero/oversize bounds safety.
        unsafe {
            assert!(boring_adblock_hidden_class_id_selectors_multi(
                std::ptr::null(),
                2,
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
            )
            .is_null());
            assert!(boring_adblock_hidden_class_id_selectors_multi(
                handles.as_ptr(),
                0,
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
            )
            .is_null());
            let too_many = [e_main.0 as *const EngineHandle; BORING_ADBLOCK_MAX_MULTI_ENGINES + 1];
            assert!(boring_adblock_hidden_class_id_selectors_multi(
                too_many.as_ptr(),
                too_many.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
            )
            .is_null());
            let all_null = [std::ptr::null::<EngineHandle>(); 2];
            assert!(boring_adblock_hidden_class_id_selectors_multi(
                all_null.as_ptr(),
                all_null.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
            )
            .is_null());
        }
    }

    fn decode_packed_selectors(ptr: *mut u8, len: usize) -> Vec<String> {
        if ptr.is_null() || len == 0 {
            return Vec::new();
        }
        let raw = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        unsafe { boring_adblock_bytes_free(ptr, len) };
        raw.split(|&b| b == 0)
            .filter(|chunk| !chunk.is_empty())
            .map(|chunk| std::str::from_utf8(chunk).unwrap().to_owned())
            .collect()
    }

    #[test]
    fn hidden_class_id_selectors_multi_packed_matches_json_and_guards_bounds() {
        let e_main = engine(&[(
            "##.ad-banner\n\
             ##.shared-slot\n\
             ##.excepted-card\n\
             ###ad-header\n",
            false,
        )]);
        let e_cookies = engine(&[(
            "##.cookie-modal\n\
             ##.shared-slot\n\
             ###consent-bar\n",
            false,
        )]);

        let classes_cs: Vec<CString> = [
            "ad-banner",
            "shared-slot",
            "excepted-card",
            "cookie-modal",
            "unrelated",
        ]
        .into_iter()
        .map(|s| CString::new(s).unwrap())
        .collect();
        let ids_cs: Vec<CString> = ["ad-header", "consent-bar", "main-app"]
            .into_iter()
            .map(|s| CString::new(s).unwrap())
            .collect();
        let exc_cs: Vec<CString> = [".excepted-card"]
            .into_iter()
            .map(|s| CString::new(s).unwrap())
            .collect();
        let class_ptrs: Vec<*const c_char> = classes_cs.iter().map(|s| s.as_ptr()).collect();
        let id_ptrs: Vec<*const c_char> = ids_cs.iter().map(|s| s.as_ptr()).collect();
        let exc_ptrs: Vec<*const c_char> = exc_cs.iter().map(|s| s.as_ptr()).collect();
        let handles: [*const EngineHandle; 2] = [e_main.0, e_cookies.0];

        // 2-engine packed vs JSON exact parity.
        let mut packed_len: usize = 999;
        let packed_ptr = unsafe {
            boring_adblock_hidden_class_id_selectors_multi_packed(
                handles.as_ptr(),
                handles.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
                &mut packed_len,
            )
        };
        assert!(!packed_ptr.is_null());
        assert!(packed_len > 0);
        let mut got_packed = decode_packed_selectors(packed_ptr, packed_len);
        got_packed.sort();

        let json = take_string(unsafe {
            boring_adblock_hidden_class_id_selectors_multi(
                handles.as_ptr(),
                handles.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
            )
        });
        let mut got_json: Vec<String> = serde_json::from_str(&json).unwrap();
        got_json.sort();
        assert_eq!(got_packed, got_json);

        // Single-engine packed fast path parity.
        let single_handles: [*const EngineHandle; 1] = [e_main.0];
        let mut single_len: usize = 0;
        let single_ptr = unsafe {
            boring_adblock_hidden_class_id_selectors_multi_packed(
                single_handles.as_ptr(),
                single_handles.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
                &mut single_len,
            )
        };
        let mut got_single = decode_packed_selectors(single_ptr, single_len);
        got_single.sort();
        assert_eq!(
            got_single,
            vec![
                "#ad-header".to_string(),
                ".ad-banner".to_string(),
                ".shared-slot".to_string(),
            ]
        );

        // Zero matches return null + len_out == 0 (zero heap allocation).
        let miss_cs = CString::new("totally-unknown-class").unwrap();
        let miss_ptrs = [miss_cs.as_ptr()];
        let mut miss_len: usize = 123;
        let miss_ptr = unsafe {
            boring_adblock_hidden_class_id_selectors_multi_packed(
                handles.as_ptr(),
                handles.len(),
                miss_ptrs.as_ptr(),
                miss_ptrs.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                &mut miss_len,
            )
        };
        assert!(miss_ptr.is_null());
        assert_eq!(miss_len, 0);

        // Invalid args and oversize engine_count fail closed.
        unsafe {
            assert!(boring_adblock_hidden_class_id_selectors_multi_packed(
                handles.as_ptr(),
                handles.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
                std::ptr::null_mut(),
            )
            .is_null());
            let mut err_len: usize = 77;
            assert!(boring_adblock_hidden_class_id_selectors_multi_packed(
                std::ptr::null(),
                2,
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
                &mut err_len,
            )
            .is_null());
            assert_eq!(err_len, 0);
            let too_many = [e_main.0 as *const EngineHandle; BORING_ADBLOCK_MAX_MULTI_ENGINES + 1];
            assert!(boring_adblock_hidden_class_id_selectors_multi_packed(
                too_many.as_ptr(),
                too_many.len(),
                class_ptrs.as_ptr(),
                class_ptrs.len(),
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                exc_ptrs.as_ptr(),
                exc_ptrs.len(),
                &mut err_len,
            )
            .is_null());
            assert_eq!(err_len, 0);
        }
    }

    #[test]
    fn concurrent_reads_and_resource_hotswap_stay_lock_free_and_consistent() {
        let e = engine(&[(
            "||ads.test/player.js$script,redirect=noop.js\n\
             example.com##+js(boring-swap, ok)\n",
            false,
        )]);
        let res_v1 = format!(
            "[{}, {}]",
            resource(
                "noop.js",
                serde_json::json!({ "mime": "application/javascript" }),
                "/*v1*/",
                0,
            ),
            resource(
                "boring-swap.js",
                serde_json::json!("template"),
                "window.__v = 'v1-{{1}}';",
                0,
            ),
        );
        let res_v2 = format!(
            "[{}, {}]",
            resource(
                "noop.js",
                serde_json::json!({ "mime": "application/javascript" }),
                "/*v2*/",
                0,
            ),
            resource(
                "boring-swap.js",
                serde_json::json!("template"),
                "window.__v = 'v2-{{1}}';",
                0,
            ),
        );
        give_resources(&e, &res_v1);

        let raw_addr = e.0 as usize;
        std::thread::scope(|s| {
            for _ in 0..6 {
                s.spawn(move || {
                    let ptr = raw_addr as *const EngineHandle;
                    let url = CString::new("https://ads.test/player.js").unwrap();
                    let source = CString::new("https://page.test/").unwrap();
                    let rtype = CString::new("script").unwrap();
                    let cos_url = CString::new("https://example.com/").unwrap();
                    for _ in 0..200 {
                        let mut redirect: *mut c_char = std::ptr::null_mut();
                        let flags = unsafe {
                            boring_adblock_check_request(
                                ptr,
                                url.as_ptr(),
                                source.as_ptr(),
                                rtype.as_ptr(),
                                0,
                                0,
                                &mut redirect,
                            )
                        };
                        assert_ne!(flags & BORING_ADBLOCK_MATCHED, 0);
                        assert!(!redirect.is_null());
                        let r = take_string(redirect);
                        assert!(r.starts_with("data:application/javascript;base64,"));

                        let cos_json = take_string(unsafe {
                            boring_adblock_url_cosmetic_resources(ptr, cos_url.as_ptr())
                        });
                        assert!(
                            cos_json.contains("v1-ok") || cos_json.contains("v2-ok"),
                            "{cos_json}"
                        );
                    }
                });
            }
            // Swap resources concurrently on the main thread while 6 reader threads run.
            for iter in 0..40 {
                give_resources(&e, if iter % 2 == 0 { &res_v2 } else { &res_v1 });
            }
            give_resources(&e, &res_v2);
        });
        let final_res = cosmetic(&e, "https://example.com/");
        assert!(final_res["injected_script"]
            .as_str()
            .unwrap()
            .contains("v2-ok"));
    }

    #[test]
    fn check_rules_reports_bad_lines() {
        let text = "! mine\n||ads.test^\n||bad.test^$nosuchoption\nexample.com##+js(trusted-set-cookie, a, b)\n";
        let json = take_string(unsafe { boring_adblock_check_rules(text.as_ptr(), text.len()) });
        let errors: serde_json::Value = serde_json::from_str(&json).unwrap();
        let lines: Vec<u64> = errors
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["line"].as_u64().unwrap())
            .collect();
        assert_eq!(lines, vec![3, 4]);
        let json = take_string(unsafe { boring_adblock_check_rules(std::ptr::null(), 0) });
        assert_eq!(json, "[]");
    }

    // Build versus load time for the main engine, on the real lists.
    // Run with the lists the browser ships:
    //   set BORING_LISTS_DIR=E:\ung-153-47\build\src\out\Default\boring
    //   cargo test --release -- --ignored --nocapture engine_cache_timing
    #[test]
    #[ignore]
    fn engine_cache_timing() {
        let dir = std::env::var("BORING_LISTS_DIR").expect("set BORING_LISTS_DIR");
        let read = |name: &str| std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
        let easylist = read("easylist.txt");
        let ubo = read("ubo.txt");
        let runs = 5;
        let mut build_ms = Vec::new();
        let mut load_ms = Vec::new();
        let mut size = 0;
        for _ in 0..runs {
            let start = std::time::Instant::now();
            let built = build_engine([(easylist.as_str(), false), (ubo.as_str(), true)]);
            build_ms.push(start.elapsed().as_secs_f64() * 1000.0);
            let bytes = built.serialize();
            size = bytes.len();
            let start = std::time::Instant::now();
            let mut loaded = Engine::default();
            loaded.deserialize(&bytes).unwrap();
            load_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        build_ms.sort_by(f64::total_cmp);
        load_ms.sort_by(f64::total_cmp);
        println!(
            "main engine ({} + {} bytes of lists): build median {:.1} ms (min {:.1}), \
             load from cache median {:.1} ms (min {:.1}), cache {} bytes, {} runs",
            easylist.len(),
            ubo.len(),
            build_ms[runs / 2],
            build_ms[0],
            load_ms[runs / 2],
            load_ms[0],
            size,
            runs
        );
    }
}
