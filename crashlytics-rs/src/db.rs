//! The Crashpad report database: the on-disk layout the common
//! library creates and prunes.
//!
//! Direct string evidence from `libcrashlytics-common.so`:
//!
//! * `"settings.dat"` — a settings file in the database root; the
//!   reader validates it (`"Settings magic is not "`,
//!   `"Settings version is not "` — trailing spaces in the originals,
//!   the expected value is logged after the prefix);
//! * `"pending"` and `"completed"` — the two report state directories
//!   (also `"PruneCrashReportDatabase: Failed to get pending reports"`
//!   / `"…completed reports"`, `"PrepareNewCrashReport failed"`,
//!   `"FinishedWritingCrashReport failed"`);
//! * `".dmp"` — a report's minidump file, `<uuid>.dmp`;
//! * `".meta"` — a report's metadata sidecar, `<uuid>.meta`;
//! * `"attachments"` — per-report attachment storage;
//! * `".lock"` / `".__lock__"` — database lock files;
//! * handler flags `--database=PATH` (required: `"--database is required"`)
//!   and `--metrics-dir=DIR`.
//!
//! Recovered lifecycle (Crashpad's generic database, corroborated by
//! the log strings above): a report is *prepared* in `pending/`,
//! its minidump is written, writing is *finished*, and the report is
//! later moved to `completed/` once processed/uploaded; a background
//! pass prunes old reports.
//!
//! **Not recovered:** the native binary formats of `settings.dat`
//! (a versioned binary struct — only its magic/version *checks* are
//! evidenced) and `<uuid>.meta` (upstream Crashpad serializes report
//! metadata as a protobuf; no protobuf field evidence was extracted
//! from this stripped build). This port therefore defines its own
//! documented text encodings for both files (see [`Settings`] and
//! [`ReportMetadata`]) while keeping the evidenced file *names* and
//! *layout* exact. Do not mistake the port encodings for the native
//! byte formats.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::uuid::Uuid;

/// The two evidenced report states / directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportState {
    /// `pending/` — prepared or written, not yet processed.
    Pending,
    /// `completed/` — processed (in Crashpad: uploaded or discarded).
    Completed,
}

impl ReportState {
    /// The directory name, exactly as evidenced.
    pub fn dir_name(&self) -> &'static str {
        match self {
            ReportState::Pending => "pending",
            ReportState::Completed => "completed",
        }
    }
}

/// Database settings (native counterpart: `settings.dat`).
///
/// Port encoding (NOT the native binary format, see module docs):
/// UTF-8 lines of `key=value`, currently the single key
/// `uploads_enabled=true|false`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Settings {
    /// Whether crash-report uploads are enabled for this database.
    /// (Crashpad gates its upload thread on this flag; the handler's
    /// `--url` help text says reports are sent "only if uploads are
    /// enabled for the database".)
    pub uploads_enabled: bool,
}

impl Settings {
    /// Serializes to the port encoding.
    pub fn to_text(&self) -> String {
        format!("uploads_enabled={}\n", self.uploads_enabled)
    }

    /// Parses the port encoding. Unknown keys are ignored, matching
    /// the forward-tolerance a settings file needs.
    pub fn parse(text: &str) -> Result<Settings, DbError> {
        let mut uploads_enabled = false;
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if key == "uploads_enabled" {
                    uploads_enabled = match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err(DbError::BadSettings),
                    };
                }
            }
        }
        Ok(Settings { uploads_enabled })
    }
}

/// A report's metadata (native counterpart: `<uuid>.meta`).
///
/// Port encoding (NOT the native protobuf, see module docs): UTF-8
/// `key=value` lines — `creation_time_unix=<secs>`, one
/// `annotation.<key>=<value>` line per annotation (values escape `%`
/// as `%25` and newline as `%0A`), and one `attachment=<name>` line
/// per attachment file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportMetadata {
    /// Report id (also the file stem of the `.dmp`/`.meta` pair).
    pub id: Uuid,
    /// Creation time, seconds since the Unix epoch.
    pub creation_time_unix: i64,
    /// Simple annotations (Crashpad's string→string dictionary).
    pub annotations: BTreeMap<String, String>,
    /// Attachment file names stored for this report.
    pub attachments: Vec<String>,
}

fn escape_value(value: &str) -> String {
    value.replace('%', "%25").replace('\n', "%0A")
}

fn unescape_value(value: &str) -> String {
    value.replace("%0A", "\n").replace("%25", "%")
}

impl ReportMetadata {
    /// A new, empty metadata record.
    pub fn new(id: Uuid, creation_time_unix: i64) -> ReportMetadata {
        ReportMetadata {
            id,
            creation_time_unix,
            annotations: BTreeMap::new(),
            attachments: Vec::new(),
        }
    }

    /// Serializes to the port encoding described on the type.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("creation_time_unix={}\n", self.creation_time_unix));
        for (key, value) in &self.annotations {
            out.push_str(&format!(
                "annotation.{}={}\n",
                key,
                escape_value(value)
            ));
        }
        for name in &self.attachments {
            out.push_str(&format!("attachment={}\n", escape_value(name)));
        }
        out
    }

    /// Parses the port encoding for the report `id` (the id itself
    /// comes from the file name, as in the native database).
    pub fn parse(id: Uuid, text: &str) -> Result<ReportMetadata, DbError> {
        let mut meta = ReportMetadata::new(id, 0);
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(DbError::BadMetadata)?;
            if key == "creation_time_unix" {
                meta.creation_time_unix = value.parse().map_err(|_| DbError::BadMetadata)?;
            } else if let Some(annotation_key) = key.strip_prefix("annotation.") {
                meta.annotations
                    .insert(annotation_key.to_string(), unescape_value(value));
            } else if key == "attachment" {
                meta.attachments.push(unescape_value(value));
            } else {
                return Err(DbError::BadMetadata);
            }
        }
        Ok(meta)
    }
}

/// A Crashpad report database rooted at one directory — the directory
/// the handler receives as `--database=PATH`.
#[derive(Debug, Clone)]
pub struct CrashpadDb {
    root: PathBuf,
}

impl CrashpadDb {
    /// Opens (creating if needed) the database at `root`: creates the
    /// `pending/`, `completed/` and `attachments/` directories and a
    /// default `settings.dat` if none exists.
    pub fn create(root: &Path) -> Result<CrashpadDb, DbError> {
        let db = CrashpadDb {
            root: root.to_path_buf(),
        };
        fs::create_dir_all(db.state_dir(ReportState::Pending))?;
        fs::create_dir_all(db.state_dir(ReportState::Completed))?;
        fs::create_dir_all(db.attachments_root())?;
        if !db.settings_path().exists() {
            db.write_settings(&Settings::default())?;
        }
        Ok(db)
    }

    /// The database root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<root>/settings.dat`
    pub fn settings_path(&self) -> PathBuf {
        self.root.join("settings.dat")
    }

    /// `<root>/pending` or `<root>/completed`.
    pub fn state_dir(&self, state: ReportState) -> PathBuf {
        self.root.join(state.dir_name())
    }

    /// `<root>/attachments`
    pub fn attachments_root(&self) -> PathBuf {
        self.root.join("attachments")
    }

    /// `<root>/attachments/<uuid>/` — per-report attachment directory.
    /// (The `attachments` name is evidenced; its per-UUID nesting is
    /// the upstream Crashpad arrangement, marked **inference**.)
    pub fn attachments_dir(&self, id: Uuid) -> PathBuf {
        self.attachments_root().join(id.to_string())
    }

    /// `<root>/<state>/<uuid>.dmp`
    pub fn dump_path(&self, state: ReportState, id: Uuid) -> PathBuf {
        self.state_dir(state).join(format!("{}.dmp", id))
    }

    /// `<root>/<state>/<uuid>.meta`
    pub fn meta_path(&self, state: ReportState, id: Uuid) -> PathBuf {
        self.state_dir(state).join(format!("{}.meta", id))
    }

    /// Reads `settings.dat`.
    pub fn read_settings(&self) -> Result<Settings, DbError> {
        let text = fs::read_to_string(self.settings_path())?;
        Settings::parse(&text)
    }

    /// Writes `settings.dat`.
    pub fn write_settings(&self, settings: &Settings) -> Result<(), DbError> {
        fs::write(self.settings_path(), settings.to_text())?;
        Ok(())
    }

    /// Prepares a new report in `pending/`: writes its `.meta` file.
    /// The caller then writes the minidump to
    /// [`CrashpadDb::dump_path`] (or via
    /// [`CrashpadDb::write_dump`]) and calls
    /// [`CrashpadDb::finish_report`]. Native counterpart:
    /// `PrepareNewCrashReport`.
    pub fn prepare_report(&self, meta: &ReportMetadata) -> Result<(), DbError> {
        fs::create_dir_all(self.state_dir(ReportState::Pending))?;
        fs::write(
            self.meta_path(ReportState::Pending, meta.id),
            meta.to_text(),
        )?;
        Ok(())
    }

    /// Writes a pending report's minidump bytes to `<uuid>.dmp`.
    pub fn write_dump(&self, id: Uuid, dump_bytes: &[u8]) -> Result<(), DbError> {
        fs::write(self.dump_path(ReportState::Pending, id), dump_bytes)?;
        Ok(())
    }

    /// Marks a report finished: requires both the `.meta` and `.dmp`
    /// to exist in `pending/`. Native counterpart:
    /// `FinishedWritingCrashReport`. (In the native database finishing
    /// also stamps internal state inside the `.meta`; the port keeps
    /// no extra state, so this is an existence check.)
    pub fn finish_report(&self, id: Uuid) -> Result<(), DbError> {
        if !self.meta_path(ReportState::Pending, id).exists()
            || !self.dump_path(ReportState::Pending, id).exists()
        {
            return Err(DbError::ReportNotFound);
        }
        Ok(())
    }

    /// Moves a report from `pending/` to `completed/` (both files).
    pub fn complete_report(&self, id: Uuid) -> Result<(), DbError> {
        self.finish_report(id)?;
        fs::rename(
            self.meta_path(ReportState::Pending, id),
            self.meta_path(ReportState::Completed, id),
        )?;
        fs::rename(
            self.dump_path(ReportState::Pending, id),
            self.dump_path(ReportState::Completed, id),
        )?;
        Ok(())
    }

    /// Reads a report's metadata from the given state directory.
    pub fn read_metadata(
        &self,
        state: ReportState,
        id: Uuid,
    ) -> Result<ReportMetadata, DbError> {
        let text = fs::read_to_string(self.meta_path(state, id))?;
        ReportMetadata::parse(id, &text)
    }

    /// Lists report ids in a state directory, sorted. A report counts
    /// as present when its `.dmp` file exists; unparseable file stems
    /// are skipped (the native reader logs `"Couldn't interpret
    /// report uuid"` for those).
    pub fn list_reports(&self, state: ReportState) -> Result<Vec<Uuid>, DbError> {
        let mut ids = Vec::new();
        let dir = self.state_dir(state);
        if !dir.exists() {
            return Ok(ids);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("dmp") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if let Ok(id) = Uuid::parse(stem) {
                        ids.push(id);
                    }
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Deletes a report (`.dmp`, `.meta`, and its attachments
    /// directory) from a state directory. Returns whether a `.dmp`
    /// existed. Native pruning logs `"Database Pruning: Failed to
    /// remove report "` on failure.
    pub fn remove_report(&self, state: ReportState, id: Uuid) -> Result<bool, DbError> {
        let dump = self.dump_path(state, id);
        let existed = dump.exists();
        if existed {
            fs::remove_file(&dump)?;
        }
        let meta = self.meta_path(state, id);
        if meta.exists() {
            fs::remove_file(&meta)?;
        }
        let attachments = self.attachments_dir(id);
        if attachments.exists() {
            fs::remove_dir_all(&attachments)?;
        }
        Ok(existed)
    }

    /// Prunes `completed/` down to the newest `keep` reports (by
    /// metadata creation time, ties broken by id), returning how many
    /// were removed. Native counterpart: `PruneCrashReportDatabase`.
    /// (The native retention policy — age/count limits from database
    /// settings — was not recovered; `keep` is the port's explicit
    /// parameter.)
    pub fn prune_completed(&self, keep: usize) -> Result<usize, DbError> {
        let mut reports: Vec<(i64, Uuid)> = Vec::new();
        for id in self.list_reports(ReportState::Completed)? {
            let created = self
                .read_metadata(ReportState::Completed, id)
                .map(|m| m.creation_time_unix)
                .unwrap_or(0);
            reports.push((created, id));
        }
        reports.sort();
        let excess = reports.len().saturating_sub(keep);
        let mut removed = 0usize;
        for (_, id) in reports.iter().take(excess) {
            if self.remove_report(ReportState::Completed, *id)? {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Database failures.
#[derive(Debug)]
pub enum DbError {
    /// Underlying filesystem error.
    Io(io::Error),
    /// `settings.dat` did not match the port encoding.
    BadSettings,
    /// A `.meta` file did not match the port encoding.
    BadMetadata,
    /// The report's `.meta`/`.dmp` pair is incomplete.
    ReportNotFound,
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Io(e) => write!(f, "database io error: {}", e),
            DbError::BadSettings => f.write_str("settings.dat parse failed"),
            DbError::BadMetadata => f.write_str("report metadata parse failed"),
            DbError::ReportNotFound => f.write_str("report not found or incomplete"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<io::Error> for DbError {
    fn from(e: io::Error) -> DbError {
        DbError::Io(e)
    }
}
