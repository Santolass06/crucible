use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, Type, ValueRef};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::tools::ToolReport;

pub const SCRATCH_PROJECT_ID: &str = "scratch";
pub const SCRATCH_PROJECT_NAME: &str = "Scratch";

const SCHEMA_VERSION: i64 = 2;
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_json TEXT NOT NULL,
    cwd TEXT,
    status TEXT NOT NULL,
    exit_code INTEGER,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    output_path TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    kind,
    ref_id UNINDEXED,
    project_id UNINDEXED,
    title,
    body
);
CREATE TABLE IF NOT EXISTS cve_runs (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL,
    variant_id TEXT NOT NULL,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    variant_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL,
    project_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_started_idx ON jobs(started_at DESC);
CREATE INDEX IF NOT EXISTS jobs_project_started_idx ON jobs(project_id, started_at DESC);
CREATE INDEX IF NOT EXISTS projects_created_idx ON projects(created_at ASC);
CREATE INDEX IF NOT EXISTS cve_runs_started_idx ON cve_runs(started_at DESC);
";

const SEARCH_SQL: &str = "SELECT kind, ref_id, project_id, title, \
    snippet(search_fts, 4, '[', ']', ' ... ', 12), \
    highlight(search_fts, 3, '[', ']') \
    FROM search_fts \
    WHERE search_fts MATCH ?1 AND (?2 IS NULL OR project_id = ?2) \
    ORDER BY bm25(search_fts) LIMIT ?3";

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROJECT_NAME_CHARS: usize = 80;
const MAX_PROJECT_SCOPE_CHARS: usize = 500;
const MAX_LIMIT: usize = 100;
const MAX_CVE_RUNS: usize = 500;
const MAX_CVE_EVIDENCE_BYTES: usize = 8 * 1024;
const MAX_CVE_REASON_CHARS: usize = 200;
const MAX_QUERY_TERMS: usize = 16;
const MAX_TERM_CHARS: usize = 64;
const MAX_QUERY_CHARS: usize = 512;
const MAX_INDEX_TITLE_CHARS: usize = 500;
const MAX_INDEX_BODY_CHARS: usize = 4000;
const PROJECT_ID_ATTEMPTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobStatus {
    Running,
    Exited,
    Cancelled,
    Failed,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Running => "running",
            JobStatus::Exited => "exited",
            JobStatus::Cancelled => "cancelled",
            JobStatus::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "running" => Some(JobStatus::Running),
            "exited" => Some(JobStatus::Exited),
            "cancelled" => Some(JobStatus::Cancelled),
            "failed" => Some(JobStatus::Failed),
            _ => None,
        }
    }
}

impl FromSql for JobStatus {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        JobStatus::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SearchKind {
    Project,
    Tool,
    Job,
}

impl SearchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SearchKind::Project => "project",
            SearchKind::Tool => "tool",
            SearchKind::Job => "job",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "project" => Some(SearchKind::Project),
            "tool" => Some(SearchKind::Tool),
            "job" => Some(SearchKind::Job),
            _ => None,
        }
    }
}

impl FromSql for SearchKind {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        SearchKind::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRecord {
    pub id: String,
    pub project_id: String,
    pub tool: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub status: JobStatus,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    pub kind: SearchKind,
    pub id: String,
    pub title: String,
    pub snippet: String,
    pub project_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CveStatus {
    Vulnerable,
    Safe,
    Unknown,
    Error,
    Skipped,
}

impl CveStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CveStatus::Vulnerable => "vulnerable",
            CveStatus::Safe => "safe",
            CveStatus::Unknown => "unknown",
            CveStatus::Error => "error",
            CveStatus::Skipped => "skipped",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "vulnerable" => Some(CveStatus::Vulnerable),
            "safe" => Some(CveStatus::Safe),
            "unknown" => Some(CveStatus::Unknown),
            "error" => Some(CveStatus::Error),
            "skipped" => Some(CveStatus::Skipped),
            _ => None,
        }
    }
}

impl FromSql for CveStatus {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        CveStatus::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CveConfidence {
    Confirmed,
    Likely,
    Unknown,
}

impl CveConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            CveConfidence::Confirmed => "confirmed",
            CveConfidence::Likely => "likely",
            CveConfidence::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "confirmed" => Some(CveConfidence::Confirmed),
            "likely" => Some(CveConfidence::Likely),
            "unknown" => Some(CveConfidence::Unknown),
            _ => None,
        }
    }
}

impl FromSql for CveConfidence {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        CveConfidence::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CveEvidence {
    pub baseline_status: Option<u16>,
    pub probe_status: Option<u16>,
    pub content_type: Option<String>,
    pub body_sha256: Option<String>,
    pub body_bytes: Option<usize>,
    pub matched: Vec<String>,
    pub failed: Vec<String>,
    pub requests_sent: u8,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveRunRecord {
    pub id: String,
    pub entry_id: String,
    pub variant_id: String,
    pub target: String,
    pub mode: crate::settings::SafetyMode,
    pub variant_mode: crate::settings::SafetyMode,
    pub status: CveStatus,
    pub confidence: CveConfidence,
    pub reason: String,
    pub evidence: CveEvidence,
    pub started_at: i64,
    pub finished_at: i64,
    pub project_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolIndexRecord {
    pub id: String,
    pub title: String,
    pub body: String,
}

impl ToolIndexRecord {
    pub fn from_report(report: &ToolReport) -> Self {
        let body = match (report.installed, report.version.as_deref()) {
            (true, Some(version)) => format!("installed {} version {}", report.binary, version),
            (true, None) => format!("installed {}", report.binary),
            (false, _) => format!("missing {}", report.binary),
        };
        Self {
            id: report.id.clone(),
            title: report.id.clone(),
            body,
        }
    }
}

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
    data_dir: PathBuf,
    jobs_dir: PathBuf,
    reports_dir: PathBuf,
}

impl From<rusqlite::Error> for AppError {
    fn from(error: rusqlite::Error) -> Self {
        Self::new(format!("database error: {error}"))
    }
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let path = path.as_ref();
        let data_dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let jobs_dir = data_dir.join("jobs");
        let connection = open_database_file(path)?;
        Self::from_connection(connection, data_dir, jobs_dir, true)
    }

    pub fn open_in_memory() -> Result<Self, AppError> {
        let base = std::env::temp_dir().join(format!("crucible-memory-{}", new_project_id()));
        let connection = Connection::open_in_memory()?;
        Self::from_connection(connection, base.clone(), base.join("jobs"), false)
    }

    pub fn open_default() -> Result<Self, AppError> {
        let data_dir = data_home()?.join("crucible");
        let jobs_dir = state_home()?.join("crucible").join("jobs");
        let connection = open_database_file(&data_dir.join("crucible.sqlite3"))?;
        Self::from_connection(connection, data_dir, jobs_dir, true)
    }

    fn from_connection(
        connection: Connection,
        data_dir: PathBuf,
        jobs_dir: PathBuf,
        create_directories: bool,
    ) -> Result<Self, AppError> {
        configure_database(&connection)?;
        migrate(&connection)?;
        let reports_dir = data_dir.join("reports");
        if create_directories {
            create_private_dir(&data_dir)?;
            create_private_dir(&reports_dir)?;
            if let Some(parent) = jobs_dir.parent() {
                create_private_dir(parent)?;
            }
            create_private_dir(&jobs_dir)?;
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            data_dir,
            jobs_dir,
            reports_dir,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn jobs_dir(&self) -> &Path {
        &self.jobs_dir
    }

    pub fn reports_dir(&self) -> &Path {
        &self.reports_dir
    }

    pub fn job_output_path(&self, job_id: &str) -> PathBuf {
        self.jobs_dir
            .join(format!("{}.jsonl", safe_file_stem(job_id)))
    }

    pub fn job_stdout_path(&self, job_id: &str) -> PathBuf {
        self.jobs_dir
            .join(format!("{}.stdout", safe_file_stem(job_id)))
    }

    pub fn open_job_log(&self, job_id: &str) -> Result<File, AppError> {
        create_private_dir(&self.jobs_dir)?;
        let path = self.job_output_path(job_id);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    pub fn open_job_stdout(&self, job_id: &str) -> Result<File, AppError> {
        create_private_dir(&self.jobs_dir)?;
        let path = self.job_stdout_path(job_id);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    pub fn list_projects(&self) -> Result<Vec<Project>, AppError> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, name, scope, created_at, updated_at FROM projects \
                 ORDER BY created_at ASC, rowid ASC",
            )?;
            let rows = statement.query_map([], project_from_row)?;
            let mut projects = Vec::new();
            for project in rows {
                projects.push(project?);
            }
            Ok(projects)
        })
    }

    pub fn create_project(&self, name: &str, scope: &str) -> Result<Project, AppError> {
        let name = validate_project_name(name)?;
        let scope = validate_project_scope(scope)?;
        self.with_connection(|connection| {
            for _ in 0..PROJECT_ID_ATTEMPTS {
                let now = now_millis();
                let project = Project {
                    id: new_project_id(),
                    name: name.clone(),
                    scope: scope.clone(),
                    created_at: now,
                    updated_at: now,
                };
                let transaction = connection.unchecked_transaction()?;
                match transaction.execute(
                    "INSERT INTO projects (id, name, scope, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        project.id,
                        project.name,
                        project.scope,
                        project.created_at,
                        project.updated_at
                    ],
                ) {
                    Ok(_) => {
                        write_document(
                            &transaction,
                            SearchKind::Project,
                            &project.id,
                            Some(&project.id),
                            &project.name,
                            &project.scope,
                        )?;
                        transaction.commit()?;
                        return Ok(project);
                    }
                    Err(rusqlite::Error::SqliteFailure(error, _))
                        if error.code == ErrorCode::ConstraintViolation => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(AppError::new("could not allocate a project id"))
        })
    }

    pub fn get_project(&self, project_id: &str) -> Result<Option<Project>, AppError> {
        self.with_connection(|connection| Ok(project_by_id(connection, project_id)?))
    }

    pub fn insert_job(&self, record: &JobRecord) -> Result<(), AppError> {
        let args_json = serde_json::to_string(&record.args)?;
        self.with_connection(|connection| {
            let project = ensure_project(connection, &record.project_id)?;
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "INSERT INTO jobs (id, project_id, tool, args_json, cwd, status, exit_code, \
                 started_at, finished_at, output_path) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    record.id,
                    record.project_id,
                    record.tool,
                    args_json,
                    record.cwd,
                    record.status.as_str(),
                    record.exit_code,
                    record.started_at,
                    record.finished_at,
                    record.output_path
                ],
            )?;
            write_job_document(&transaction, record, &project)?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn finish_job(
        &self,
        job_id: &str,
        status: JobStatus,
        exit_code: Option<i32>,
    ) -> Result<JobRecord, AppError> {
        self.with_connection(|connection| {
            ensure_job(connection, job_id)?;
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "UPDATE jobs SET \
                 status = CASE WHEN status = 'cancelled' THEN status ELSE ?2 END, \
                 exit_code = ?3, finished_at = ?4 WHERE id = ?1",
                params![job_id, status.as_str(), exit_code, now_millis()],
            )?;
            let record = job_by_id(&transaction, job_id)?
                .ok_or_else(|| AppError::new(format!("unknown job: {job_id}")))?;
            let project = ensure_project(&transaction, &record.project_id)?;
            write_job_document(&transaction, &record, &project)?;
            transaction.commit()?;
            Ok(record)
        })
    }

    pub fn mark_cancelled(&self, job_id: &str) -> Result<JobRecord, AppError> {
        self.with_connection(|connection| {
            let record = ensure_job(connection, job_id)?;
            let transaction = connection.unchecked_transaction()?;
            if record.status == JobStatus::Running {
                transaction.execute(
                    "UPDATE jobs SET status = ?2 WHERE id = ?1",
                    params![job_id, JobStatus::Cancelled.as_str()],
                )?;
            }
            let record = job_by_id(&transaction, job_id)?
                .ok_or_else(|| AppError::new(format!("unknown job: {job_id}")))?;
            let project = ensure_project(&transaction, &record.project_id)?;
            write_job_document(&transaction, &record, &project)?;
            transaction.commit()?;
            Ok(record)
        })
    }

    pub fn list_jobs(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobRecord>, AppError> {
        let limit = clamp_limit(limit);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, tool, args_json, cwd, status, exit_code, started_at, \
                 finished_at, output_path FROM jobs \
                 WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY started_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![project_id, limit as i64], job_from_row)?;
            let mut jobs = Vec::new();
            for job in rows {
                jobs.push(job?);
            }
            Ok(jobs)
        })
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>, AppError> {
        self.with_connection(|connection| Ok(job_by_id(connection, job_id)?))
    }

    pub fn insert_cve_run(&self, run: &CveRunRecord) -> Result<(), AppError> {
        validate_cve_run(run)?;
        let evidence_json = serde_json::to_string(&run.evidence)?;
        if evidence_json.len() > MAX_CVE_EVIDENCE_BYTES {
            return Err(AppError::invalid(format!(
                "CVE evidence exceeds {MAX_CVE_EVIDENCE_BYTES} bytes"
            )));
        }
        self.with_connection(|connection| {
            ensure_project(connection, &run.project_id)?;
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "INSERT INTO cve_runs (id, entry_id, variant_id, target, mode, variant_mode, \
                 status, confidence, reason, evidence_json, started_at, finished_at, project_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    run.id,
                    run.entry_id,
                    run.variant_id,
                    run.target,
                    run.mode.as_str(),
                    run.variant_mode.as_str(),
                    run.status.as_str(),
                    run.confidence.as_str(),
                    run.reason,
                    evidence_json,
                    run.started_at,
                    run.finished_at,
                    run.project_id
                ],
            )?;
            transaction.execute(
                "DELETE FROM cve_runs WHERE id NOT IN \
                 (SELECT id FROM cve_runs ORDER BY started_at DESC, rowid DESC LIMIT ?1)",
                [MAX_CVE_RUNS as i64],
            )?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn list_cve_runs(&self, limit: usize) -> Result<Vec<CveRunRecord>, AppError> {
        let limit = limit.clamp(1, MAX_CVE_RUNS);
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, entry_id, variant_id, target, mode, variant_mode, status, \
                 confidence, reason, evidence_json, started_at, finished_at, project_id \
                 FROM cve_runs ORDER BY started_at DESC, rowid DESC LIMIT ?1",
            )?;
            let rows = statement.query_map([limit as i64], cve_run_from_row)?;
            let mut runs = Vec::new();
            for run in rows {
                runs.push(run?);
            }
            Ok(runs)
        })
    }

    pub fn index_document(
        &self,
        kind: SearchKind,
        ref_id: &str,
        project_id: Option<&str>,
        title: &str,
        body: &str,
    ) -> Result<(), AppError> {
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let transaction = connection.unchecked_transaction()?;
            write_document(&transaction, kind, ref_id, project_id, title, body)?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn reindex_tools(&self, reports: &[ToolReport]) -> Result<usize, AppError> {
        let records: Vec<ToolIndexRecord> =
            reports.iter().map(ToolIndexRecord::from_report).collect();
        self.reindex_tool_records(&records)
    }

    pub fn reindex_tool_records(&self, records: &[ToolIndexRecord]) -> Result<usize, AppError> {
        self.with_connection(|connection| {
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "DELETE FROM search_fts WHERE kind = ?1",
                [SearchKind::Tool.as_str()],
            )?;
            for record in records {
                write_document(
                    &transaction,
                    SearchKind::Tool,
                    &record.id,
                    None,
                    &record.title,
                    &record.body,
                )?;
            }
            transaction.commit()?;
            Ok(records.len())
        })
    }

    pub fn search(
        &self,
        query: &str,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SearchHit>, AppError> {
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(AppError::invalid(format!(
                "search query must be at most {MAX_QUERY_CHARS} characters"
            )));
        }
        let Some(match_query) = fts_query(query) else {
            return Ok(Vec::new());
        };
        let limit = clamp_limit(limit);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(SEARCH_SQL)?;
            let rows =
                statement.query_map(params![match_query, project_id, limit as i64], |row| {
                    let kind: SearchKind = row.get(0)?;
                    let id: String = row.get(1)?;
                    let project_id: Option<String> = row.get(2)?;
                    let title: String = row.get(3)?;
                    let body_snippet: String = row.get(4)?;
                    let title_highlight: String = row.get(5)?;
                    let snippet = if body_snippet.contains('[') {
                        body_snippet
                    } else if title_highlight.contains('[') {
                        title_highlight
                    } else {
                        title.clone()
                    };
                    Ok(SearchHit {
                        kind,
                        id,
                        title,
                        snippet,
                        project_id,
                    })
                })?;
            let mut hits = Vec::new();
            for hit in rows {
                hits.push(hit?);
            }
            Ok(hits)
        })
    }

    pub fn count_indexed(&self) -> Result<usize, AppError> {
        self.with_connection(|connection| {
            let count: i64 =
                connection.query_row("SELECT COUNT(*) FROM search_fts", [], |row| row.get(0))?;
            Ok(count.max(0) as usize)
        })
    }

    fn with_connection<T>(
        &self,
        action: impl FnOnce(&Connection) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        action(&connection)
    }
}

fn configure_database(connection: &Connection) -> Result<(), AppError> {
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;",
    )?;
    Ok(())
}

fn migrate(connection: &Connection) -> Result<(), AppError> {
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(AppError::new(
            "database schema is newer than this build understands",
        ));
    }
    connection.execute_batch(SCHEMA)?;
    connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    seed_scratch(connection)?;
    Ok(())
}

fn seed_scratch(connection: &Connection) -> Result<(), AppError> {
    let transaction = connection.unchecked_transaction()?;
    let now = now_millis();
    transaction.execute(
        "INSERT OR IGNORE INTO projects (id, name, scope, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![SCRATCH_PROJECT_ID, SCRATCH_PROJECT_NAME, "", now, now],
    )?;
    write_document(
        &transaction,
        SearchKind::Project,
        SCRATCH_PROJECT_ID,
        Some(SCRATCH_PROJECT_ID),
        SCRATCH_PROJECT_NAME,
        "",
    )?;
    transaction.commit()?;
    Ok(())
}

const SECRET_FLAGS: &[&str] = &[
    "--password",
    "--pass",
    "--token",
    "--secret",
    "--api-key",
    "--apikey",
    "--script-args",
];

fn redacted_args(tool: &str, args: &[String]) -> Vec<String> {
    let mut output = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for argument in args {
        if redact_next {
            output.push("[redacted]".to_string());
            redact_next = false;
            continue;
        }
        let lower = argument.to_ascii_lowercase();
        let hydra_secret = tool == "hydra" && matches!(lower.as_str(), "-p" | "-P");
        if hydra_secret || SECRET_FLAGS.iter().any(|flag| lower == *flag) {
            output.push(argument.clone());
            redact_next = true;
            continue;
        }
        if SECRET_FLAGS
            .iter()
            .any(|flag| lower.starts_with(&format!("{flag}=")))
        {
            output.push("[redacted]".to_string());
            continue;
        }
        output.push(argument.clone());
    }
    output
}

fn write_job_document(
    connection: &Connection,
    record: &JobRecord,
    project: &Project,
) -> rusqlite::Result<()> {
    let args = redacted_args(&record.tool, &record.args);
    let title = if args.is_empty() {
        record.tool.clone()
    } else {
        format!("{} {}", record.tool, args.join(" "))
    };
    let body = format!(
        "{} job {} project {} {}",
        record.status.as_str(),
        record.id,
        project.id,
        project.name
    );
    write_document(
        connection,
        SearchKind::Job,
        &record.id,
        Some(&record.project_id),
        &title,
        &body,
    )
}

fn write_document(
    connection: &Connection,
    kind: SearchKind,
    ref_id: &str,
    project_id: Option<&str>,
    title: &str,
    body: &str,
) -> rusqlite::Result<()> {
    connection.execute(
        "DELETE FROM search_fts WHERE kind = ?1 AND ref_id = ?2",
        params![kind.as_str(), ref_id],
    )?;
    connection.execute(
        "INSERT INTO search_fts (kind, ref_id, project_id, title, body) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            kind.as_str(),
            ref_id,
            project_id,
            truncate_chars(title, MAX_INDEX_TITLE_CHARS),
            truncate_chars(body, MAX_INDEX_BODY_CHARS)
        ],
    )?;
    Ok(())
}

fn project_from_row(row: &Row<'_>) -> rusqlite::Result<Project> {
    Ok(Project {
        id: row.get(0)?,
        name: row.get(1)?,
        scope: row.get(2)?,
        created_at: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

fn job_from_row(row: &Row<'_>) -> rusqlite::Result<JobRecord> {
    let args_json: String = row.get(3)?;
    let args: Vec<String> = serde_json::from_str(&args_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, Type::Text, Box::new(error))
    })?;
    Ok(JobRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        tool: row.get(2)?,
        args,
        cwd: row.get(4)?,
        status: row.get(5)?,
        exit_code: row.get(6)?,
        started_at: row.get(7)?,
        finished_at: row.get(8)?,
        output_path: row.get(9)?,
    })
}

fn cve_run_from_row(row: &Row<'_>) -> rusqlite::Result<CveRunRecord> {
    let evidence_json: String = row.get(9)?;
    let evidence: CveEvidence = serde_json::from_str(&evidence_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(9, Type::Text, Box::new(error))
    })?;
    let mode: String = row.get(4)?;
    let variant_mode: String = row.get(5)?;
    Ok(CveRunRecord {
        id: row.get(0)?,
        entry_id: row.get(1)?,
        variant_id: row.get(2)?,
        target: row.get(3)?,
        mode: crate::settings::SafetyMode::parse(&mode)
            .ok_or_else(|| rusqlite::Error::InvalidColumnType(4, mode, Type::Text))?,
        variant_mode: crate::settings::SafetyMode::parse(&variant_mode)
            .ok_or_else(|| rusqlite::Error::InvalidColumnType(5, variant_mode, Type::Text))?,
        status: row.get(6)?,
        confidence: row.get(7)?,
        reason: row.get(8)?,
        evidence,
        started_at: row.get(10)?,
        finished_at: row.get(11)?,
        project_id: row.get(12)?,
    })
}

fn validate_cve_run(run: &CveRunRecord) -> Result<(), AppError> {
    for (label, value) in [
        ("id", run.id.as_str()),
        ("entry id", run.entry_id.as_str()),
        ("variant id", run.variant_id.as_str()),
        ("target", run.target.as_str()),
        ("project id", run.project_id.as_str()),
    ] {
        if value.is_empty() || value.chars().count() > 128 || value.chars().any(char::is_control) {
            return Err(AppError::invalid(format!("CVE run {label} is invalid")));
        }
    }
    if run.reason.chars().count() > MAX_CVE_REASON_CHARS || run.reason.chars().any(char::is_control)
    {
        return Err(AppError::invalid("CVE run reason is invalid"));
    }
    if run.started_at <= 0 || run.finished_at < run.started_at {
        return Err(AppError::invalid("CVE run timestamps are invalid"));
    }
    if run
        .evidence
        .content_type
        .as_deref()
        .is_some_and(|value| value.chars().count() > 128 || value.chars().any(char::is_control))
    {
        return Err(AppError::invalid("CVE evidence content type is invalid"));
    }
    if run
        .evidence
        .body_sha256
        .as_deref()
        .is_some_and(|value| value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(AppError::invalid("CVE evidence body hash is invalid"));
    }
    Ok(())
}

fn project_by_id(connection: &Connection, project_id: &str) -> rusqlite::Result<Option<Project>> {
    connection
        .query_row(
            "SELECT id, name, scope, created_at, updated_at FROM projects WHERE id = ?1",
            [project_id],
            project_from_row,
        )
        .optional()
}

fn ensure_project(connection: &Connection, project_id: &str) -> Result<Project, AppError> {
    project_by_id(connection, project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))
}

fn job_by_id(connection: &Connection, job_id: &str) -> rusqlite::Result<Option<JobRecord>> {
    connection
        .query_row(
            "SELECT id, project_id, tool, args_json, cwd, status, exit_code, started_at, \
             finished_at, output_path FROM jobs WHERE id = ?1",
            [job_id],
            job_from_row,
        )
        .optional()
}

fn ensure_job(connection: &Connection, job_id: &str) -> Result<JobRecord, AppError> {
    job_by_id(connection, job_id)?.ok_or_else(|| AppError::new(format!("unknown job: {job_id}")))
}

fn validate_project_name(name: &str) -> Result<String, AppError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_PROJECT_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(AppError::invalid(format!(
            "project name must be 1 to {MAX_PROJECT_NAME_CHARS} printable characters"
        )));
    }
    Ok(name.to_string())
}

fn validate_project_scope(scope: &str) -> Result<String, AppError> {
    let scope = scope.trim();
    if scope.chars().count() > MAX_PROJECT_SCOPE_CHARS {
        return Err(AppError::invalid(format!(
            "project scope must be at most {MAX_PROJECT_SCOPE_CHARS} characters"
        )));
    }
    Ok(scope.to_string())
}

fn clamp_limit(limit: usize) -> usize {
    limit.clamp(1, MAX_LIMIT)
}

fn fts_query(query: &str) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    for term in query.split(|character: char| !character.is_alphanumeric()) {
        if term.is_empty() {
            continue;
        }
        let term: String = term.chars().take(MAX_TERM_CHARS).collect();
        let quoted = format!("\"{term}\"");
        if terms.contains(&quoted) {
            continue;
        }
        terms.push(quoted);
        if terms.len() >= MAX_QUERY_TERMS {
            break;
        }
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" AND "))
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

fn safe_file_stem(value: &str) -> String {
    let mut stem: String = value
        .chars()
        .take(96)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if stem.is_empty() {
        stem.push_str("job");
    }
    stem
}

fn new_project_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let millis = now_millis();
    format!("p-{millis:x}-{}-{counter:x}", std::process::id())
}

pub(crate) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

fn open_database_file(path: &Path) -> Result<Connection, AppError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    create_private_dir(&parent)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(AppError::new(format!(
                "database path is not a regular file: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) => return Err(error.into()),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(Connection::open(path)?)
}

pub(crate) fn create_private_dir(path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(AppError::new(format!(
            "directory path is a symlink: {}",
            path.display()
        ))),
        Ok(metadata) if metadata.is_dir() => {
            let effective = nix::unistd::geteuid().as_raw();
            if metadata.uid() != effective {
                return Err(AppError::new(format!(
                    "directory is not owned by the current user: {}",
                    path.display()
                )));
            }
            let mode = metadata.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(AppError::new(format!(
                    "directory is writable by group or others: {}",
                    path.display()
                )));
            }
            if mode & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Ok(_) => Err(AppError::new(format!(
            "not a directory: {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn data_home() -> Result<PathBuf, AppError> {
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME");
    let home = std::env::var_os("HOME");
    resolve_data_home(xdg_data_home.as_deref(), home.as_deref())
}

fn state_home() -> Result<PathBuf, AppError> {
    let xdg_state_home = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    resolve_state_home(xdg_state_home.as_deref(), home.as_deref())
}

fn resolve_data_home(
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    resolve_xdg_home(xdg_data_home, home, ".local/share")
}

fn resolve_state_home(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    resolve_xdg_home(xdg_state_home, home, ".local/state")
}

fn resolve_xdg_home(
    xdg_home: Option<&OsStr>,
    home: Option<&OsStr>,
    fallback: &str,
) -> Result<PathBuf, AppError> {
    if let Some(xdg_home) = xdg_home {
        let candidate = Path::new(xdg_home);
        if candidate.is_absolute() {
            return Ok(candidate.to_path_buf());
        }
    }
    let home = home.ok_or_else(|| {
        AppError::new("HOME is not set and the XDG directory is not an absolute path")
    })?;
    let home = Path::new(home);
    if !home.is_absolute() {
        return Err(AppError::new("HOME must be an absolute path"));
    }
    Ok(home.join(fallback))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_directories_prefer_absolute_values_and_fall_back_to_home() {
        assert_eq!(
            resolve_data_home(Some(OsStr::new("/custom/data")), None).expect("xdg data"),
            PathBuf::from("/custom/data")
        );
        assert_eq!(
            resolve_data_home(
                Some(OsStr::new("relative")),
                Some(OsStr::new("/home/tester"))
            )
            .expect("home data"),
            PathBuf::from("/home/tester/.local/share")
        );
        assert!(resolve_data_home(Some(OsStr::new("relative")), None).is_err());
        assert_eq!(
            resolve_state_home(Some(OsStr::new("/custom/state")), None).expect("xdg state"),
            PathBuf::from("/custom/state")
        );
        assert_eq!(
            resolve_state_home(
                Some(OsStr::new("relative")),
                Some(OsStr::new("/home/tester"))
            )
            .expect("home state"),
            PathBuf::from("/home/tester/.local/state")
        );
        assert!(resolve_state_home(None, None).is_err());
    }

    #[test]
    fn fts_query_quotes_terms_and_drops_punctuation() {
        assert_eq!(fts_query(""), None);
        assert_eq!(fts_query("   !!! ???   "), None);
        assert_eq!(
            fts_query("nmap -sT \"127.0.0.1\""),
            Some("\"nmap\" AND \"sT\" AND \"127\" AND \"0\" AND \"1\"".to_string())
        );
        assert_eq!(fts_query("nmap nmap"), Some("\"nmap\"".to_string()));
        assert_eq!(
            fts_query("OR NEAR *"),
            Some("\"OR\" AND \"NEAR\"".to_string())
        );
    }

    #[test]
    fn job_status_serde_and_storage_values_agree() {
        for (status, raw) in [
            (JobStatus::Running, "\"running\""),
            (JobStatus::Exited, "\"exited\""),
            (JobStatus::Cancelled, "\"cancelled\""),
            (JobStatus::Failed, "\"failed\""),
        ] {
            assert_eq!(serde_json::to_string(&status).expect("serialize"), raw);
            assert_eq!(
                serde_json::from_str::<JobStatus>(raw).expect("parse"),
                status
            );
            assert_eq!(JobStatus::parse(status.as_str()), Some(status));
        }
        assert!(serde_json::from_str::<JobStatus>("\"paused\"").is_err());
    }

    #[test]
    fn frontend_structs_serialize_with_camel_case_keys() {
        let project = Project {
            id: "scratch".to_string(),
            name: "Scratch".to_string(),
            scope: String::new(),
            created_at: 1,
            updated_at: 2,
        };
        let value = serde_json::to_value(&project).expect("project json");
        assert!(value.get("createdAt").is_some());
        assert!(value.get("created_at").is_none());

        let job = JobRecord {
            id: "job-1".to_string(),
            project_id: "scratch".to_string(),
            tool: "nmap".to_string(),
            args: vec!["127.0.0.1".to_string()],
            cwd: None,
            status: JobStatus::Running,
            exit_code: None,
            started_at: 1,
            finished_at: None,
            output_path: None,
        };
        let value = serde_json::to_value(&job).expect("job json");
        for key in [
            "projectId",
            "exitCode",
            "startedAt",
            "finishedAt",
            "outputPath",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }

        let hit = SearchHit {
            kind: SearchKind::Job,
            id: "job-1".to_string(),
            title: "nmap".to_string(),
            snippet: "[nmap]".to_string(),
            project_id: Some("scratch".to_string()),
        };
        let value = serde_json::to_value(&hit).expect("hit json");
        assert_eq!(
            value.get("projectId").and_then(|value| value.as_str()),
            Some("scratch")
        );
        assert_eq!(
            value.get("kind").and_then(|value| value.as_str()),
            Some("job")
        );
    }

    #[test]
    fn schema_migration_is_idempotent() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("open store");
        assert_eq!(store.list_projects().expect("projects").len(), 1);
        assert_eq!(store.count_indexed().expect("indexed"), 1);
        drop(store);

        let reopened = Store::open(&path).expect("reopen store");
        assert_eq!(reopened.list_projects().expect("projects").len(), 1);
        assert_eq!(reopened.count_indexed().expect("indexed"), 1);
    }

    #[test]
    fn reindex_tools_replaces_the_tool_documents() {
        let store = Store::open_in_memory().expect("store");
        let installed = ToolReport {
            id: "nmap".to_string(),
            binary: "/usr/bin/nmap".to_string(),
            installed: true,
            version: Some("7.95".to_string()),
            required: true,
        };
        assert_eq!(store.reindex_tools(&[installed]).expect("reindex"), 1);
        let hits = store.search("nmap", None, 10).expect("search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, SearchKind::Tool);

        let missing = ToolReport {
            id: "hydra".to_string(),
            binary: "hydra".to_string(),
            installed: false,
            version: None,
            required: false,
        };
        assert_eq!(store.reindex_tools(&[missing]).expect("replace"), 1);
        assert!(store.search("nmap", None, 10).expect("search").is_empty());
        assert_eq!(store.search("hydra", None, 10).expect("search").len(), 1);
    }

    #[test]
    fn store_creates_private_directories_and_files() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("crucible/crucible.sqlite3");
        let store = Store::open(&path).expect("open store");

        for directory in [store.data_dir(), store.reports_dir(), store.jobs_dir()] {
            let mode = fs::metadata(directory)
                .expect("directory metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{} is not private", directory.display());
        }
        let mode = fs::metadata(&path)
            .expect("database metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", path.display()));
            if sidecar.exists() {
                let mode = fs::metadata(&sidecar)
                    .expect("sidecar metadata")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o077, 0, "{} is not private", sidecar.display());
            }
        }

        let log = store.open_job_log("job-private").expect("job log");
        drop(log);
        let mode = fs::metadata(store.job_output_path("job-private"))
            .expect("log metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn private_directories_reject_symlinks_and_shared_write() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp dir");
        let shared = directory.path().join("shared");
        fs::create_dir(&shared).expect("create shared");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).expect("mode");
        assert!(create_private_dir(&shared).is_err());

        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).expect("mode");
        create_private_dir(&shared).expect("tighten mode");
        let mode = fs::metadata(&shared)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);

        let target = directory.path().join("target");
        fs::create_dir(&target).expect("target");
        let link = directory.path().join("link");
        symlink(&target, &link).expect("symlink");
        assert!(create_private_dir(&link).is_err());
    }

    #[test]
    fn job_output_paths_cannot_escape_the_jobs_directory() {
        let store = Store::open_in_memory().expect("store");
        let path = store.job_output_path("../../etc/passwd");
        assert_eq!(path.parent(), Some(store.jobs_dir()));
        assert!(path.starts_with(store.jobs_dir()));
        assert!(!path.to_string_lossy().contains(".."));
    }
}
