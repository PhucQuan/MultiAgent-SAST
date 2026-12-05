"""SQLite persistence for projects, scans, findings, and dashboard queries."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from ..workdir import configured

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 1
SEVERITIES = ("critical", "high", "medium", "low")
FINDING_STATUSES = {"open", "fixed", "false_positive", "accepted_risk"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source_path TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'folder',
    primary_language TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    source_path TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    duration_seconds REAL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    scan_metadata TEXT NOT NULL DEFAULT '{}',
    report_json TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    vulnerability_type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    cwe_id TEXT,
    severity TEXT NOT NULL DEFAULT 'unknown',
    confidence REAL,
    file_path TEXT NOT NULL,
    line_number INTEGER,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'fixed', 'false_positive', 'accepted_risk')),
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS scan_findings (
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(fingerprint) ON DELETE CASCADE,
    detection_result TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id)
);
CREATE TABLE IF NOT EXISTS finding_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(fingerprint) ON DELETE CASCADE,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    code_snippet TEXT,
    source_location TEXT,
    sink_location TEXT,
    taint_trace TEXT,
    agent_analysis TEXT,
    remediation_suggestion TEXT,
    additional_metadata TEXT NOT NULL DEFAULT '{}',
    UNIQUE (finding_id, scan_id)
);
CREATE TABLE IF NOT EXISTS finding_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(fingerprint) ON DELETE CASCADE,
    old_status TEXT,
    new_status TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    note TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_project_started ON scans(project_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_cwe ON findings(cwe_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_finding ON scan_findings(finding_id);
CREATE INDEX IF NOT EXISTS idx_status_history_finding ON finding_status_history(finding_id, changed_at);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def database_path() -> Path:
    configured_path = os.environ.get("AEGIS_DATABASE_PATH")
    if not configured_path:
        for env_file in (".env", ".env.local"):
            path = Path(env_file)
            if not path.is_file():
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("AEGIS_DATABASE_PATH="):
                    configured_path = line.split("=", 1)[1].strip().strip("\"'")
    if configured_path:
        return Path(configured_path).expanduser().resolve()
    work = configured() or ROOT / ".aegis_cache"
    return (work / "web_scans" / "aegis.sqlite3").resolve()


def initialize() -> None:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path, timeout=30) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(_SCHEMA)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, ?)",
            (SCHEMA_VERSION, _now()),
        )


def legacy_imported() -> bool:
    with transaction() as conn:
        row = conn.execute("SELECT value FROM app_metadata WHERE key='legacy_history_imported'").fetchone()
        return bool(row and row["value"] == "1")


def mark_legacy_imported() -> None:
    with transaction() as conn:
        conn.execute(
            """INSERT INTO app_metadata(key,value) VALUES('legacy_history_imported','1')
               ON CONFLICT(key) DO UPDATE SET value='1'"""
        )


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    initialize()
    conn = sqlite3.connect(database_path(), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def fingerprint_for(finding: dict) -> str:
    metadata = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
    cwe_values = metadata.get("cwe") if isinstance(metadata.get("cwe"), list) else []
    cwe = next((match.group(0).upper() for item in cwe_values
                if isinstance(item, str) and (match := re.search(r"CWE-\d+", item, re.IGNORECASE))), "")
    identity = "|".join((
        str(finding.get("rule_id") or finding.get("type") or "unknown").strip().lower(),
        cwe,
        os.path.normcase(str(finding.get("file") or "").replace("\\", "/").strip()),
        str(metadata.get("sink_function") or "").strip().lower(),
    ))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _finding_fields(finding: dict) -> dict:
    metadata = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
    cwe_values = metadata.get("cwe") if isinstance(metadata.get("cwe"), list) else []
    cwe_match = next((re.search(r"CWE-\d+", value, re.IGNORECASE) for value in cwe_values
                      if isinstance(value, str) and re.search(r"CWE-\d+", value, re.IGNORECASE)), None)
    return {
        "fingerprint": fingerprint_for(finding),
        "vulnerability_type": str(finding.get("type") or finding.get("rule_id") or "unknown"),
        "title": str(finding.get("message") or finding.get("type") or "Finding"),
        "description": str(finding.get("explanation") or ""),
        "cwe_id": cwe_match.group(0).upper() if cwe_match else None,
        "severity": str(finding.get("severity") or "unknown").lower(),
        "confidence": finding.get("confidence") if isinstance(finding.get("confidence"), (int, float)) else None,
        "file_path": str(finding.get("file") or ""),
        "line_number": finding.get("line") if isinstance(finding.get("line"), int) else None,
        "data_json": _json(finding),
    }


def upsert_project(project_id: str, name: str, source_path: str, source_type: str = "folder",
                   description: str = "", primary_language: str | None = None) -> None:
    now = _now()
    with transaction() as conn:
        conn.execute(
            """INSERT INTO projects(id,name,description,source_path,source_type,primary_language,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET
                 name=excluded.name, source_path=excluded.source_path, source_type=excluded.source_type,
                 primary_language=COALESCE(excluded.primary_language, projects.primary_language),
                 updated_at=excluded.updated_at""",
            (project_id, name, description, source_path, source_type, primary_language, now, now),
        )


def create_project(project_id: str, name: str, source_path: str, source_type: str = "folder",
                   description: str = "", primary_language: str | None = None) -> dict:
    now = _now()
    with transaction() as conn:
        conn.execute(
            """INSERT INTO projects(id,name,description,source_path,source_type,primary_language,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (project_id, name, description, source_path, source_type, primary_language, now, now),
        )
    return get_project(project_id) or {}


def update_project(project_id: str, name: str, source_path: str, source_type: str,
                   description: str, primary_language: str | None) -> dict | None:
    with transaction() as conn:
        cursor = conn.execute(
            """UPDATE projects SET name=?,source_path=?,source_type=?,description=?,primary_language=?,updated_at=?
               WHERE id=?""",
            (name, source_path, source_type, description, primary_language, _now(), project_id),
        )
        if not cursor.rowcount:
            return None
    return get_project(project_id)


def delete_project(project_id: str) -> bool:
    with transaction() as conn:
        cursor = conn.execute("DELETE FROM projects WHERE id=?", (project_id,))
        return bool(cursor.rowcount)


def record_scan_started(scan_id: str, project_id: str, scan_name: str, source_path: str,
                        started_at: str, metadata: dict | None = None) -> None:
    with transaction() as conn:
        conn.execute(
            """INSERT INTO scans(id,project_id,scan_name,status,source_path,started_at,scan_metadata)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(id) DO NOTHING""",
            (scan_id, project_id, scan_name, "queued", source_path, started_at, _json(metadata or {})),
        )


def record_scan_status(scan_id: str, status: str, error: str | None = None, finished_at: str | None = None) -> None:
    with transaction() as conn:
        conn.execute(
            """UPDATE scans SET status=?,error_message=?,completed_at=COALESCE(?,completed_at)
               WHERE id=?""",
            (status, error, finished_at, scan_id),
        )


def _evidence_parts(finding: dict) -> tuple[dict, dict]:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    sink = evidence.get("sink") if isinstance(evidence.get("sink"), dict) else {}
    source = evidence.get("source") if isinstance(evidence.get("source"), dict) else {}
    intermediate = evidence.get("intermediate_steps")
    agents = finding.get("agent_reviews") or finding.get("agent_analysis") or {}
    context = sink.get("context") if isinstance(sink.get("context"), dict) else {}
    snippet = sink.get("snippet") or "\n".join(context.get("lines", [])) or None
    details = {
        "code_snippet": snippet,
        "source_location": source,
        "sink_location": sink,
        "taint_trace": intermediate if isinstance(intermediate, list) else [],
        "agent_analysis": agents,
        "remediation_suggestion": finding.get("recommendation"),
        "additional_metadata": evidence.get("metadata") or {},
    }
    return details, evidence


def record_scan_completed(scan_id: str, report: dict, finished_at: str, status: str = "completed",
                          error: str | None = None) -> None:
    findings = report.get("findings") if isinstance(report.get("findings"), list) else []
    stored_report = {
        **report,
        "findings": [
            {**finding, "fingerprint": fingerprint_for(finding)} if isinstance(finding, dict) else finding
            for finding in findings
        ],
    }
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    severity = summary.get("by_severity") if isinstance(summary.get("by_severity"), dict) else {}
    metadata = report.get("scan_metadata") if isinstance(report.get("scan_metadata"), dict) else {}
    if not metadata.get("language"):
        languages = sorted({str(item.get("language")) for item in findings
                            if isinstance(item, dict) and item.get("language")})
        if languages:
            metadata = {**metadata, "language": languages[0] if len(languages) == 1 else ", ".join(languages)}
    complete = bool((summary.get("files_scanned") or 0) > 0 and not report.get("errors"))
    metadata = {**metadata, "complete_scan": complete}
    detected_at = finished_at
    with transaction() as conn:
        scan = conn.execute("SELECT project_id,started_at FROM scans WHERE id=?", (scan_id,)).fetchone()
        if scan is None:
            raise ValueError(f"Unknown scan: {scan_id}")
        started = scan["started_at"]
        try:
            duration = max(0.0, (datetime.fromisoformat(finished_at) - datetime.fromisoformat(started)).total_seconds())
        except ValueError:
            duration = summary.get("duration_seconds")
        conn.execute(
            """UPDATE scans SET status=?,completed_at=?,duration_seconds=?,total_findings=?,
               critical_count=?,high_count=?,medium_count=?,low_count=?,error_message=?,scan_metadata=?,report_json=?
               WHERE id=?""",
            (status, finished_at, duration, summary.get("total_vulnerabilities", len(findings)),
             severity.get("critical", 0), severity.get("high", 0), severity.get("medium", 0),
             severity.get("low", 0), error, _json(metadata), _json(stored_report), scan_id),
        )
        if metadata.get("language"):
            conn.execute("UPDATE projects SET primary_language=COALESCE(primary_language,?),updated_at=? WHERE id=?",
                         (metadata["language"], finished_at, scan["project_id"]))
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            fields = _finding_fields(finding)
            existing = conn.execute("SELECT status,first_seen_at FROM findings WHERE fingerprint=?",
                                    (fields["fingerprint"],)).fetchone()
            initial_status = "false_positive" if finding.get("triage_status") == "suppressed" else "open"
            status_value = existing["status"] if existing else initial_status
            conn.execute(
                """INSERT INTO findings(fingerprint,project_id,vulnerability_type,title,description,cwe_id,severity,
                   confidence,file_path,line_number,status,first_seen_at,last_seen_at,created_at,updated_at,data_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(fingerprint) DO UPDATE SET
                     title=excluded.title,description=excluded.description,cwe_id=excluded.cwe_id,
                     severity=excluded.severity,confidence=excluded.confidence,file_path=excluded.file_path,
                     line_number=excluded.line_number,last_seen_at=excluded.last_seen_at,
                     updated_at=excluded.updated_at,data_json=excluded.data_json""",
                (fields["fingerprint"], scan["project_id"], fields["vulnerability_type"], fields["title"],
                 fields["description"], fields["cwe_id"], fields["severity"], fields["confidence"],
                 fields["file_path"], fields["line_number"], status_value,
                 existing["first_seen_at"] if existing else detected_at, detected_at, detected_at, detected_at,
                 fields["data_json"]),
            )
            conn.execute(
                """INSERT OR REPLACE INTO scan_findings(scan_id,finding_id,detection_result,detected_at)
                   VALUES(?,?,?,?)""",
                (scan_id, fields["fingerprint"], fields["data_json"], detected_at),
            )
            parts, _ = _evidence_parts(finding)
            conn.execute(
                """INSERT OR REPLACE INTO finding_evidence(finding_id,scan_id,code_snippet,source_location,
                   sink_location,taint_trace,agent_analysis,remediation_suggestion,additional_metadata)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (fields["fingerprint"], scan_id, parts["code_snippet"], _json(parts["source_location"]),
                 _json(parts["sink_location"]), _json(parts["taint_trace"]), _json(parts["agent_analysis"]),
                 parts["remediation_suggestion"], _json(parts["additional_metadata"])),
            )
        if complete:
            previous = conn.execute(
                """SELECT id,scan_metadata FROM scans WHERE project_id=? AND id<>? AND status='completed'
                   AND started_at<?
                   ORDER BY started_at DESC LIMIT 1""",
                (scan["project_id"], scan_id, started),
            ).fetchone()
            if previous and json.loads(previous["scan_metadata"] or "{}").get("complete_scan"):
                previous_ids = {row[0] for row in conn.execute(
                    "SELECT finding_id FROM scan_findings WHERE scan_id=?", (previous["id"],))}
                current_ids = {fingerprint_for(item) for item in findings if isinstance(item, dict)}
                for fingerprint in previous_ids - current_ids:
                    old = conn.execute("SELECT status FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
                    if old and old["status"] == "open":
                        conn.execute("UPDATE findings SET status='fixed',updated_at=? WHERE fingerprint=?",
                                     (finished_at, fingerprint))
                        conn.execute(
                            """INSERT INTO finding_status_history(finding_id,old_status,new_status,changed_at,note)
                               VALUES(?,?,?,?,?)""",
                            (fingerprint, "open", "fixed", finished_at, f"Not detected in completed scan {scan_id}."),
                        )
                for fingerprint in current_ids:
                    old = conn.execute("SELECT status FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
                    if old and old["status"] == "fixed":
                        conn.execute("UPDATE findings SET status='open',updated_at=? WHERE fingerprint=?",
                                     (finished_at, fingerprint))
                        conn.execute(
                            """INSERT INTO finding_status_history(finding_id,old_status,new_status,changed_at,note)
                               VALUES(?,?,?,?,?)""",
                            (fingerprint, "fixed", "open", finished_at, f"Detected again in completed scan {scan_id}."),
                        )


def import_legacy_scan(job: dict, report: dict | None = None) -> None:
    scan_id = str(job.get("scan_id") or "")
    target = str(job.get("source") or job.get("target") or "")
    project_id = str(job.get("project_id") or "")
    if not project_id and target:
        canonical = os.path.normcase(str(Path(job.get("target") or target).expanduser().resolve()))
        project_id = f"project_{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:24]}"
    if not scan_id or not project_id or not target:
        return
    started = str(job.get("started_at") or _now())
    project_name = str(job.get("project_name") or Path(target).name or target)
    source_type = "upload" if str(job.get("source") or "").startswith("Uploaded:") else "folder"
    upsert_project(project_id, project_name, target, source_type)
    record_scan_started(scan_id, project_id, project_name, target, started, {
        "language": job.get("language"),
        "enable_ai": job.get("enable_ai"),
    })
    status = str(job.get("status") or "failed")
    if status == "completed" and report is not None:
        record_scan_completed(scan_id, report, str(job.get("finished_at") or started))
    elif status in {"failed", "partial", "queued", "running"}:
        record_scan_status(scan_id, status, job.get("error"), job.get("finished_at"))
    elif status == "completed":
        result = job.get("result") if isinstance(job.get("result"), dict) else {}
        summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
        severity = summary.get("by_severity") if isinstance(summary.get("by_severity"), dict) else {}
        with transaction() as conn:
            conn.execute(
                """UPDATE scans SET status='completed',completed_at=?,total_findings=?,
                   critical_count=?,high_count=?,medium_count=?,low_count=?
                   WHERE id=?""",
                (job.get("finished_at") or started, summary.get("total_vulnerabilities", 0),
                 severity.get("critical", 0), severity.get("high", 0), severity.get("medium", 0),
                 severity.get("low", 0), scan_id),
            )


def _scan_dict(row: sqlite3.Row) -> dict:
    metadata = json.loads(row["scan_metadata"] or "{}")
    return {
        "scan_id": row["id"], "project_id": row["project_id"], "scan_name": row["scan_name"],
        "source_path": row["source_path"], "started_at": row["started_at"],
        "finished_at": row["completed_at"], "completed_at": row["completed_at"],
        "duration_seconds": row["duration_seconds"], "status": row["status"],
        "files_scanned": metadata.get("files_scanned"),
        "total_findings": row["total_findings"],
        "by_severity": {key: row[f"{key}_count"] for key in SEVERITIES},
        "error": row["error_message"],
    }


def list_projects() -> list[dict]:
    with transaction() as conn:
        rows = conn.execute("SELECT * FROM projects ORDER BY updated_at DESC").fetchall()
        projects = []
        for row in rows:
            scans = conn.execute("SELECT * FROM scans WHERE project_id=? ORDER BY started_at DESC", (row["id"],)).fetchall()
            finding_counts = conn.execute(
                """SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) AS open_count,
                   SUM(CASE WHEN status='fixed' THEN 1 ELSE 0 END) AS fixed_count,
                   SUM(CASE WHEN status='open' AND lower(severity)='critical' THEN 1 ELSE 0 END) AS critical_count,
                   SUM(CASE WHEN status='open' AND lower(severity)='high' THEN 1 ELSE 0 END) AS high_count,
                   SUM(CASE WHEN status='open' AND lower(severity)='medium' THEN 1 ELSE 0 END) AS medium_count,
                   SUM(CASE WHEN status='open' AND lower(severity)='low' THEN 1 ELSE 0 END) AS low_count
                   FROM findings WHERE project_id=?""", (row["id"],)
            ).fetchone()
            languages = set()
            for scan in scans:
                metadata = json.loads(scan["scan_metadata"] or "{}")
                if metadata.get("language"):
                    languages.add(metadata["language"])
            projects.append({
                "id": row["id"], "name": row["name"], "description": row["description"],
                "path": row["source_path"], "source_path": row["source_path"], "source_type": row["source_type"],
                "primary_language": row["primary_language"], "languages": sorted(languages),
                "created_at": row["created_at"],
                "last_scanned_at": scans[0]["started_at"] if scans else None,
                "total_findings": finding_counts["total"] or 0,
                "open_findings": finding_counts["open_count"] or 0,
                "fixed_findings": finding_counts["fixed_count"] or 0,
                "by_severity": {key: finding_counts[f"{key}_count"] or 0 for key in SEVERITIES},
                "scans": [_scan_dict(scan) for scan in scans],
            })
        return projects


def get_project(project_id: str) -> dict | None:
    return next((project for project in list_projects() if project["id"] == project_id), None)


def get_scan(scan_id: str) -> dict | None:
    with transaction() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return None
        result = _scan_dict(row)
        result["report"] = json.loads(row["report_json"]) if row["report_json"] else None
        result["metadata"] = json.loads(row["scan_metadata"] or "{}")
        return result


def list_scans(project_id: str | None = None, status: str | None = None,
               search: str | None = None, started_after: str | None = None, started_before: str | None = None,
               limit: int = 50, offset: int = 0) -> dict:
    clauses, params = [], []
    if project_id:
        clauses.append("s.project_id=?")
        params.append(project_id)
    if status:
        clauses.append("s.status=?")
        params.append(status)
    if started_after:
        clauses.append("substr(s.started_at,1,10)>=?")
        params.append(started_after)
    if started_before:
        clauses.append("substr(s.started_at,1,10)<=?")
        params.append(started_before)
    if search:
        clauses.append("(s.id LIKE ? OR s.scan_name LIKE ? OR s.source_path LIKE ? OR p.name LIKE ?)")
        params.extend([f"%{search}%"] * 4)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    with transaction() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM scans s JOIN projects p ON p.id=s.project_id{where}", params).fetchone()[0]
        rows = conn.execute(
            f"""SELECT s.*, (SELECT scan_metadata FROM scans WHERE id=s.id) AS scan_metadata
                FROM scans s JOIN projects p ON p.id=s.project_id{where}
                ORDER BY s.started_at DESC LIMIT ? OFFSET ?""",
            [*params, limit, offset],
        ).fetchall()
        projects = {row["id"]: row["name"] for row in conn.execute("SELECT id,name FROM projects")}
        return {"items": [{**_scan_dict(row), "project_name": projects.get(row["project_id"])} for row in rows],
                "total": total, "limit": limit, "offset": offset}


def scan_report(scan_id: str) -> dict | None:
    with transaction() as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        return json.loads(row["report_json"]) if row and row["report_json"] else None


def list_findings(project_id: str | None = None, severity: str | None = None,
                  status: str | None = None, cwe_id: str | None = None,
                  search: str | None = None, limit: int = 50, offset: int = 0) -> dict:
    clauses, params = [], []
    for column, value in (("f.project_id", project_id), ("lower(f.severity)", severity.lower() if severity else None),
                          ("f.status", status), ("f.cwe_id", cwe_id.upper() if cwe_id else None)):
        if value:
            clauses.append(f"{column}=?")
            params.append(value)
    if search:
        clauses.append("(f.title LIKE ? OR f.file_path LIKE ? OR f.cwe_id LIKE ? OR f.fingerprint LIKE ?)")
        params.extend([f"%{search}%"] * 4)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    with transaction() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM findings f{where}", params).fetchone()[0]
        rows = conn.execute(
            f"""SELECT f.*,p.name AS project_name FROM findings f
                JOIN projects p ON p.id=f.project_id{where}
                ORDER BY CASE lower(f.severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                  WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.last_seen_at DESC
                LIMIT ? OFFSET ?""",
            [*params, limit, offset],
        ).fetchall()
        return {"items": [dict(row) for row in rows], "total": total, "limit": limit, "offset": offset}


def get_finding(fingerprint: str) -> dict | None:
    with transaction() as conn:
        row = conn.execute(
            "SELECT f.*,p.name AS project_name FROM findings f JOIN projects p ON p.id=f.project_id WHERE f.fingerprint=?",
            (fingerprint,),
        ).fetchone()
        if row is None:
            return None
        finding = dict(row)
        finding["data"] = json.loads(finding.pop("data_json"))
        finding["evidence_history"] = [dict(item) for item in conn.execute(
            """SELECT e.*,s.started_at FROM finding_evidence e JOIN scans s ON s.id=e.scan_id
               WHERE e.finding_id=? ORDER BY s.started_at DESC""", (fingerprint,)
        ).fetchall()]
        finding["status_history"] = [dict(item) for item in conn.execute(
            "SELECT old_status,new_status,changed_at,note FROM finding_status_history WHERE finding_id=? ORDER BY changed_at DESC",
            (fingerprint,),
        ).fetchall()]
        return finding


def update_finding_status(fingerprint: str, new_status: str, note: str | None = None) -> dict | None:
    with transaction() as conn:
        row = conn.execute("SELECT status FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
        if row is None:
            return None
        old_status = row["status"]
        if old_status != new_status:
            now = _now()
            conn.execute("UPDATE findings SET status=?,updated_at=? WHERE fingerprint=?", (new_status, now, fingerprint))
            conn.execute(
                "INSERT INTO finding_status_history(finding_id,old_status,new_status,changed_at,note) VALUES(?,?,?,?,?)",
                (fingerprint, old_status, new_status, now, note),
            )
    return get_finding(fingerprint)


def dashboard_overview() -> dict:
    with transaction() as conn:
        projects = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        fixed = conn.execute("SELECT COUNT(*) FROM findings WHERE status='fixed'").fetchone()[0]
        open_count = conn.execute("SELECT COUNT(*) FROM findings WHERE status='open'").fetchone()[0]
        severity = {key: conn.execute("SELECT COUNT(*) FROM findings WHERE lower(severity)=? AND status='open'", (key,)).fetchone()[0]
                    for key in SEVERITIES}
        top_projects = [dict(row) for row in conn.execute(
            """SELECT p.id,p.name,COUNT(f.fingerprint) AS open_findings,
               SUM(CASE WHEN lower(f.severity)='critical' THEN 1 ELSE 0 END) AS critical_count,
               SUM(CASE WHEN lower(f.severity)='high' THEN 1 ELSE 0 END) AS high_count
               FROM projects p LEFT JOIN findings f ON f.project_id=p.id AND f.status='open'
               GROUP BY p.id ORDER BY open_findings DESC,p.name LIMIT 10"""
        )]
        cwe_distribution = [dict(row) for row in conn.execute(
            """SELECT cwe_id,COUNT(*) AS count FROM findings
               WHERE cwe_id IS NOT NULL AND status='open' GROUP BY cwe_id ORDER BY count DESC LIMIT 10"""
        )]
        activity = [dict(row) for row in conn.execute(
            """SELECT substr(started_at,1,10) AS date,COUNT(*) AS scans FROM scans
               WHERE started_at >= date('now','-29 day') GROUP BY date ORDER BY date"""
        )]
        trend_scans = conn.execute(
            """SELECT id,project_id,status,scan_metadata FROM scans
               WHERE status IN ('completed','partial') ORDER BY project_id,started_at"""
        ).fetchall()
        finding_rows = conn.execute(
            """SELECT sf.scan_id,sf.finding_id FROM scan_findings sf
               JOIN scans s ON s.id=sf.scan_id WHERE s.status IN ('completed','partial')"""
        ).fetchall()
        findings_by_scan: dict[str, set[str]] = {}
        for row in finding_rows:
            findings_by_scan.setdefault(row["scan_id"], set()).add(row["finding_id"])
        previous: dict[str, set[str]] = {}
        trend = []
        for scan in trend_scans:
            current = findings_by_scan.get(scan["id"], set())
            prior = previous.get(scan["project_id"], set())
            metadata = json.loads(scan["scan_metadata"] or "{}")
            complete = scan["status"] == "completed" and metadata.get("complete_scan", False)
            trend.append({
                "scan_id": scan["id"], "project_id": scan["project_id"],
                "new_findings": len(current - prior) if prior else len(current),
                "fixed_findings": len(prior - current) if prior and complete else 0,
                "existing_findings": len(current & prior),
            })
            if complete:
                previous[scan["project_id"]] = current
        return {
            "total_projects": projects, "total_scans": scans, "total_findings": total_findings,
            "critical_count": severity["critical"], "high_count": severity["high"],
            "medium_count": severity["medium"], "low_count": severity["low"],
            "fixed_findings": fixed, "open_findings": open_count,
            "severity_distribution": severity, "top_projects": top_projects,
            "cwe_distribution": cwe_distribution, "scan_activity": activity,
            "findings_trend": trend,
        }


def compare_scans(scan_a: str, scan_b: str) -> dict | None:
    if scan_a == scan_b:
        raise ValueError("Choose two different scans to compare.")
    with transaction() as conn:
        a = conn.execute("SELECT * FROM scans WHERE id=?", (scan_a,)).fetchone()
        b = conn.execute("SELECT * FROM scans WHERE id=?", (scan_b,)).fetchone()
        if a is None or b is None or a["project_id"] != b["project_id"]:
            return None
        if a["started_at"] > b["started_at"]:
            raise ValueError("scan_a must be older than or equal to scan_b.")
        if a["status"] != "completed" or b["status"] != "completed":
            raise ValueError("Both scans must be completed before comparison.")
        meta_a, meta_b = json.loads(a["scan_metadata"] or "{}"), json.loads(b["scan_metadata"] or "{}")
        if not meta_a.get("complete_scan") or not meta_b.get("complete_scan"):
            raise ValueError("Incomplete scans cannot be used to identify fixed findings.")
        ids_a = {row[0] for row in conn.execute("SELECT finding_id FROM scan_findings WHERE scan_id=?", (scan_a,))}
        ids_b = {row[0] for row in conn.execute("SELECT finding_id FROM scan_findings WHERE scan_id=?", (scan_b,))}
        earlier = conn.execute("SELECT id FROM scans WHERE project_id=? AND status='completed' AND started_at<? ORDER BY started_at",
                               (a["project_id"], a["started_at"])).fetchall()
        previously_seen = set()
        for row in earlier:
            earlier_scan = conn.execute("SELECT scan_metadata FROM scans WHERE id=?", (row["id"],)).fetchone()
            if earlier_scan and json.loads(earlier_scan["scan_metadata"] or "{}").get("complete_scan"):
                previously_seen.update(item[0] for item in conn.execute(
                    "SELECT finding_id FROM scan_findings WHERE scan_id=?", (row["id"],)))
        return {
            "scan_a": scan_a, "scan_b": scan_b, "project_id": a["project_id"],
            "new_findings": sorted(ids_b - ids_a - previously_seen),
            "reopened_findings": sorted((ids_b - ids_a) & previously_seen),
            "fixed_findings": sorted(ids_a - ids_b),
            "persisting_findings": sorted(ids_a & ids_b),
        }

