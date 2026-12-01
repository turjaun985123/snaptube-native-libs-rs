//! The per-session data the Crashlytics Java API collects and the
//! native `external_api_*` facade forwards: breadcrumbs, log lines,
//! custom keys and the user id.
//!
//! Evidence:
//!
//! * `libcrashlytics.so` exports `external_api_log`,
//!   `external_api_set` and `external_api_set_user_id`; disassembly
//!   shows each one null-checks the API context and then invokes a
//!   cached `jmethodID` on `FirebaseCrashlytics.getInstance()`:
//!   `log(Ljava/lang/String;)V`, `setCustomKey` and
//!   `setUserId(Ljava/lang/String;)V` (method names and signatures are
//!   `.rodata` strings resolved by `external_api_initialize`).
//! * `external_api_set` passes its key/value pair through the same
//!   call helper with discriminator `2`, `external_api_log` with `1`
//!   and `external_api_set_user_id` with `1` — i.e. all three are thin
//!   forwarders into the Java object, and the *storage* of keys, logs
//!   and breadcrumbs happens on the Java side, not in native code.
//!
//! This module models that storage in Rust: a bounded breadcrumb ring
//! (oldest entries evicted first), a bounded log ring, and a key/value
//! map for custom keys. The capacities are **port choices** — no
//! native or dex evidence for a numeric cap was recovered, so they are
//! named constants here rather than buried literals.

use std::collections::{BTreeMap, VecDeque};

/// Default breadcrumb ring capacity (port choice, see module docs).
pub const DEFAULT_BREADCRUMB_CAPACITY: usize = 100;

/// Default log ring capacity (port choice, see module docs).
pub const DEFAULT_LOG_CAPACITY: usize = 100;

/// One breadcrumb: a timestamped note left by the app, in the style of
/// `FirebaseCrashlytics.log` / breadcrumb APIs on the Java side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breadcrumb {
    /// Milliseconds since the Unix epoch, as supplied by the caller.
    pub timestamp_ms: i64,
    /// Free-form category (e.g. `"navigation"`, `"network"`).
    pub category: String,
    /// The breadcrumb message.
    pub message: String,
}

/// A fixed-capacity ring of breadcrumbs, oldest-first iteration,
/// oldest entry evicted when full.
#[derive(Debug, Clone)]
pub struct BreadcrumbBuffer {
    capacity: usize,
    entries: VecDeque<Breadcrumb>,
}

impl BreadcrumbBuffer {
    /// Creates an empty buffer. A capacity of 0 is treated as 1.
    pub fn new(capacity: usize) -> BreadcrumbBuffer {
        BreadcrumbBuffer {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
        }
    }

    /// Appends a breadcrumb, evicting the oldest entry if full.
    pub fn push(&mut self, crumb: Breadcrumb) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(crumb);
    }

    /// Number of stored breadcrumbs.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The configured capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Iterates oldest → newest.
    pub fn iter(&self) -> impl Iterator<Item = &Breadcrumb> {
        self.entries.iter()
    }

    /// Removes all breadcrumbs.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

impl Default for BreadcrumbBuffer {
    fn default() -> Self {
        BreadcrumbBuffer::new(DEFAULT_BREADCRUMB_CAPACITY)
    }
}

/// A custom-key value, mirroring the Java `setCustomKey` overloads
/// (`String`, `boolean`, `double`, `float`, `int`, `long` collapse to
/// these four shapes; the native forwarder passes a boxed `Object`).
#[derive(Debug, Clone, PartialEq)]
pub enum CustomValue {
    /// Boolean value.
    Bool(bool),
    /// Integer value.
    Int(i64),
    /// Floating-point value.
    Float(f64),
    /// String value.
    Text(String),
}

impl CustomValue {
    /// Renders the value the way it would be stringified for a report
    /// annotation: `true`/`false`, decimal integer, Rust float
    /// formatting, or the string itself.
    pub fn to_annotation_string(&self) -> String {
        match self {
            CustomValue::Bool(v) => v.to_string(),
            CustomValue::Int(v) => v.to_string(),
            CustomValue::Float(v) => v.to_string(),
            CustomValue::Text(v) => v.clone(),
        }
    }
}

/// Everything collected for one app session: breadcrumbs, log lines,
/// custom keys and the user id. This is the Rust counterpart of the
/// state behind `external_api_set` / `external_api_log` /
/// `external_api_set_user_id`.
#[derive(Debug, Clone)]
pub struct SessionContext {
    breadcrumbs: BreadcrumbBuffer,
    logs: VecDeque<(i64, String)>,
    log_capacity: usize,
    custom_keys: BTreeMap<String, CustomValue>,
    user_id: Option<String>,
}

impl SessionContext {
    /// A fresh, empty session context with default capacities.
    pub fn new() -> SessionContext {
        SessionContext {
            breadcrumbs: BreadcrumbBuffer::default(),
            logs: VecDeque::new(),
            log_capacity: DEFAULT_LOG_CAPACITY,
            custom_keys: BTreeMap::new(),
            user_id: None,
        }
    }

    /// Records a breadcrumb (`category` + `message` at `timestamp_ms`).
    pub fn add_breadcrumb(&mut self, timestamp_ms: i64, category: &str, message: &str) {
        self.breadcrumbs.push(Breadcrumb {
            timestamp_ms,
            category: category.to_string(),
            message: message.to_string(),
        });
    }

    /// The breadcrumb ring.
    pub fn breadcrumbs(&self) -> &BreadcrumbBuffer {
        &self.breadcrumbs
    }

    /// Appends a log line — the counterpart of
    /// `external_api_log` → `FirebaseCrashlytics.log(String)`.
    /// Evicts the oldest line when the log ring is full.
    pub fn log(&mut self, timestamp_ms: i64, message: &str) {
        if self.logs.len() == self.log_capacity {
            self.logs.pop_front();
        }
        self.logs.push_back((timestamp_ms, message.to_string()));
    }

    /// Log lines, oldest → newest, as `(timestamp_ms, message)`.
    pub fn logs(&self) -> impl Iterator<Item = &(i64, String)> {
        self.logs.iter()
    }

    /// Sets (or replaces) a custom key — the counterpart of
    /// `external_api_set` → `FirebaseCrashlytics.setCustomKey(...)`.
    pub fn set_custom_key(&mut self, key: &str, value: CustomValue) {
        self.custom_keys.insert(key.to_string(), value);
    }

    /// Removes a custom key, returning whether it existed.
    pub fn remove_custom_key(&mut self, key: &str) -> bool {
        self.custom_keys.remove(key).is_some()
    }

    /// All custom keys, sorted by key.
    pub fn custom_keys(&self) -> &BTreeMap<String, CustomValue> {
        &self.custom_keys
    }

    /// Sets the user id — the counterpart of
    /// `external_api_set_user_id` → `FirebaseCrashlytics.setUserId(String)`.
    /// An empty string clears the id, matching the Java API's
    /// documented behaviour of passing an empty/ null id to reset it
    /// (**inference** from the Java API contract; the native forwarder
    /// itself only null-checks and forwards).
    pub fn set_user_id(&mut self, user_id: &str) {
        if user_id.is_empty() {
            self.user_id = None;
        } else {
            self.user_id = Some(user_id.to_string());
        }
    }

    /// The current user id, if set.
    pub fn user_id(&self) -> Option<&str> {
        self.user_id.as_deref()
    }

    /// Flattens the session into Crashpad-style *simple annotations*
    /// (string → string): custom keys stringified, plus `user_id`
    /// when set. Crashpad's minidump writer stores exactly such a
    /// dictionary (`minidump_simple_string_dictionary_writer.cc` and
    /// the `"duplicate simple annotation"` check are string evidence);
    /// which keys Firebase puts in it was not recovered, so this
    /// mapping is a documented port decision.
    pub fn to_annotations(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in &self.custom_keys {
            out.insert(key.clone(), value.to_annotation_string());
        }
        if let Some(id) = &self.user_id {
            out.insert("user_id".to_string(), id.clone());
        }
        out
    }
}

impl Default for SessionContext {
    fn default() -> Self {
        SessionContext::new()
    }
}
