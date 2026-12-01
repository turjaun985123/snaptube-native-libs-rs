//! Core data types of the hook-registration API.
//!
//! These mirror the recovered C ABI of `libmatrix-hookcommon.so`, whose
//! public surface is the iQIYI **xHook 1.1.12** API (version strings in
//! `.rodata`: `"1.1.12"`, `"libxhook 1.1.12 (arm)"`):
//!
//! ```c
//! int  xhook_register(const char *pathname_regex, const char *symbol,
//!                     void *new_func, void **old_func);
//! int  xhook_grouped_register(unsigned int group, const char *pathname_regex,
//!                             const char *symbol, void *new_func, void **old_func);
//! int  xhook_ignore(const char *pathname_regex, const char *symbol);
//! int  xhook_grouped_ignore(unsigned int group, const char *pathname_regex,
//!                           const char *symbol);
//! int  xhook_refresh(int async);
//! void xhook_clear(void);
//! void xhook_enable_debug(int flag);
//! void xhook_enable_sigsegv_protection(int flag);
//! void xhook_block_refresh(void);
//! void xhook_unblock_refresh(void);
//! ```
//!
//! (Signatures stated at the level the disassembly supports: argument
//! counts and roles. The grouped calls are evidenced directly — the
//! pthread library calls `xhook_grouped_register(4, ".*/.*\\.so$",
//! "pthread_create", <replacement>, NULL)` and
//! `xhook_grouped_ignore(4, <pattern>, NULL)`.)
//!
//! In this safe port, function pointers become **data**: a
//! [`Replacement`] is a named, typed descriptor, never a code address.
//! Nothing here can patch a GOT/PLT entry; see the crate-level docs.

use core::fmt;

/// The group the pthread library registers and ignores under.
///
/// Evidenced twice in `libmatrix-pthreadhook.so`'s install path: the
/// first argument of both `xhook_grouped_ignore` and
/// `xhook_grouped_register` is the constant `4`.
pub const PTHREAD_HOOK_GROUP: u32 = 4;

/// The conventional default group used by the un-grouped
/// `xhook_register` / `xhook_ignore` entry points.
pub const DEFAULT_GROUP: u32 = 0;

/// The signature of a replacement callback, recorded as data.
///
/// The native ABI is untyped (`void *new_func`); the port keeps the
/// handful of signatures the two libraries actually deal in, so a
/// descriptor can be checked for plausibility without any code pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallbackSig {
    /// `int pthread_create(pthread_t *, const pthread_attr_t *,
    ///                     void *(*)(void *), void *)`
    PthreadCreate,
    /// `void *dlopen(const char *, int)` — hooked inside the linker by
    /// the SO-load monitor via its internal symbol names.
    Dlopen,
    /// `void *android_dlopen_ext(const char *, int, const void *)`
    AndroidDlopenExt,
    /// `int dlclose(void *)`
    Dlclose,
    /// Any other C function; the port does not model its prototype.
    Generic,
}

/// A replacement callback, as data: an opaque id, a human-readable name
/// (in the binaries this role is played by e.g. the internal
/// `pthread_create` replacement at `0x1371` in the pthread library), and
/// its signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Replacement {
    /// Opaque, caller-chosen identifier. Never an address.
    pub id: u64,
    /// Name of the replacement (for logs and diagnostics).
    pub name: String,
    /// The signature the replacement implements.
    pub signature: CallbackSig,
}

impl Replacement {
    pub fn new(id: u64, name: impl Into<String>, signature: CallbackSig) -> Self {
        Replacement {
            id,
            name: name.into(),
            signature,
        }
    }
}

/// One hook registration: the faithful data form of one
/// `xhook_(grouped_)register` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDescriptor {
    /// Hook group (`0` = default group).
    pub group: u32,
    /// Regex matched against the pathname of each loaded SO
    /// (e.g. `".*/.*\\.so$"`).
    pub pathname_regex: String,
    /// The symbol whose GOT/PLT entry is to be replaced
    /// (e.g. `"pthread_create"`).
    pub symbol: String,
    /// The replacement callback (as data).
    pub replacement: Replacement,
    /// Whether the caller asked for the original function back
    /// (the native `old_func` out-pointer was non-null).
    pub save_original: bool,
}

impl HookDescriptor {
    pub fn new(
        pathname_regex: impl Into<String>,
        symbol: impl Into<String>,
        replacement: Replacement,
    ) -> Self {
        HookDescriptor {
            group: DEFAULT_GROUP,
            pathname_regex: pathname_regex.into(),
            symbol: symbol.into(),
            replacement,
            save_original: false,
        }
    }

    /// The grouped form (`xhook_grouped_register`).
    pub fn grouped(
        group: u32,
        pathname_regex: impl Into<String>,
        symbol: impl Into<String>,
        replacement: Replacement,
    ) -> Self {
        HookDescriptor {
            group,
            pathname_regex: pathname_regex.into(),
            symbol: symbol.into(),
            replacement,
            save_original: false,
        }
    }

    pub fn with_save_original(mut self, save: bool) -> Self {
        self.save_original = save;
        self
    }
}

/// One ignore rule: the data form of one `xhook_(grouped_)ignore` call.
/// A `None` symbol means "ignore the whole library" — the form the
/// pthread library uses for its default creator-SO ignore list
/// (`xhook_grouped_ignore(4, pattern, NULL)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreRule {
    pub group: u32,
    pub pathname_regex: String,
    pub symbol: Option<String>,
}

impl IgnoreRule {
    pub fn new(pathname_regex: impl Into<String>) -> Self {
        IgnoreRule {
            group: DEFAULT_GROUP,
            pathname_regex: pathname_regex.into(),
            symbol: None,
        }
    }

    pub fn grouped(group: u32, pathname_regex: impl Into<String>) -> Self {
        IgnoreRule {
            group,
            pathname_regex: pathname_regex.into(),
            symbol: None,
        }
    }

    pub fn for_symbol(mut self, symbol: impl Into<String>) -> Self {
        self.symbol = Some(symbol.into());
        self
    }
}

/// A hook applied through an SO's **export symbol table** rather than a
/// client's GOT — the data form of `xhook_export_symtable_hook`, the
/// 484-byte non-veneer entry point at `0x136f5` in the common library.
/// The pthread library calls it as
/// `xhook_export_symtable_hook("libc.so", "pthread_create", <repl>, NULL)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportTableHook {
    /// The library whose export table is hooked (e.g. `"libc.so"`).
    pub library: String,
    /// The exported symbol (e.g. `"pthread_create"`).
    pub symbol: String,
    /// The replacement callback (as data).
    pub replacement: Replacement,
    /// Whether the caller asked for the original function back.
    pub save_original: bool,
}

/// Errors of the port's API model.
///
/// The native functions return `int` status codes (xHook) or log and
/// carry on (the JNI layer); the port makes the failure modes the RE
/// evidences explicit and typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookError {
    /// The pathname regex is empty or outside the supported subset —
    /// the native `regcomp` failure path (`Bad pattern: %s, compile
    /// error code: %d` in the pthread library; `pathname is null` /
    /// `pathname is empty` in the common library).
    BadPattern(String),
    /// The target symbol name is empty.
    EmptySymbol,
    /// The library name of an export-table hook is empty.
    EmptyLibrary,
    /// The same (group, pathname regex, symbol) was registered twice.
    /// Port-level rule: the native engine appends to its request list,
    /// so a duplicate would silently double-apply; the port refuses it
    /// instead. (Documented modelling decision, not a native behaviour.)
    DuplicateHook {
        group: u32,
        pathname_regex: String,
        symbol: String,
    },
    /// The same (group, pathname regex, symbol) ignore rule twice.
    DuplicateIgnore {
        group: u32,
        pathname_regex: String,
        symbol: Option<String>,
    },
    /// The same export-table hook twice.
    DuplicateExportHook { library: String, symbol: String },
    /// `do_final_initialize` was attempted before
    /// `do_pre_hook_initialize`. Port-level sequencing rule modelled on
    /// the HookManager two-phase JNI lifecycle (the native JNI entries
    /// individually guard only against being called twice).
    NotPreInitialized,
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HookError::BadPattern(p) => write!(f, "bad pathname pattern: {p:?}"),
            HookError::EmptySymbol => write!(f, "empty target symbol"),
            HookError::EmptyLibrary => write!(f, "empty library name"),
            HookError::DuplicateHook {
                group,
                pathname_regex,
                symbol,
            } => write!(
                f,
                "duplicate hook: group {group}, pattern {pathname_regex:?}, symbol {symbol:?}"
            ),
            HookError::DuplicateIgnore {
                group,
                pathname_regex,
                symbol,
            } => write!(
                f,
                "duplicate ignore: group {group}, pattern {pathname_regex:?}, symbol {symbol:?}"
            ),
            HookError::DuplicateExportHook { library, symbol } => {
                write!(f, "duplicate export-table hook: {library} {symbol}")
            }
            HookError::NotPreInitialized => {
                write!(f, "do_final_initialize before do_pre_hook_initialize")
            }
        }
    }
}

impl std::error::Error for HookError {}
