"""Database store helper using SQLAlchemy 2.0 (SQLite default, PostgreSQL via AEGIS_DATABASE_URL)."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from sqlalchemy import create_engine, delete, inspect, select, text
from sqlalchemy.orm import sessionmaker

from .models import (
    ApiTokenRow,
    AuditLogRow,
    Base,
    CiIntegrationRow,
    GatePolicyRow,
    ProjectRow,
    RemediationPatchRow,
    ReviewDispositionRow,
    ReviewEventRow,
    ScanRow,
    UserRow,
)


def _source_type(source: str | None) -> str:
    if not source:
        return "local"
    if source.startswith("https://"):
        return "git"
    if source.startswith("Uploaded:"):
        return "zip"
    if source.startswith("Snippet:"):
        return "snippet"
    return "local"


class AegisStore:
    """Thread-safe SQLAlchemy repository for Aegis web & CI operations."""

    def __init__(self, db_url: str) -> None:
        self.db_url = db_url
        connect_args = {"check_same_thread": False} if db_url.startswith("sqlite") else {}
        self.engine = create_engine(db_url, future=True, connect_args=connect_args)
        Base.metadata.create_all(self.engine)
        self._add_missing_columns()
        self._Session = sessionmaker(bind=self.engine, expire_on_commit=False, future=True)
        self._lock = threading.Lock()

    def _add_missing_columns(self) -> None:
        """create_all không thêm cột vào bảng đã có; cơ sở dữ liệu tạo trước đây cần hai cột mới (cho phép NULL)."""
        have = {c["name"] for c in inspect(self.engine).get_columns("review_dispositions")}
        missing = [(n, t) for n, t in (("reason", "VARCHAR(64)"), ("expires_at", "VARCHAR(32)")) if n not in have]
        if missing:
            with self.engine.begin() as conn:
                for name, kind in missing:
                    conn.execute(text(f"ALTER TABLE review_dispositions ADD COLUMN {name} {kind}"))

    @classmethod
    def for_dir(cls, store_dir: Path) -> AegisStore:
        override = os.environ.get("AEGIS_DATABASE_URL") or os.environ.get("DATABASE_URL")
        if override:
            return cls(override)
        store_dir.mkdir(parents=True, exist_ok=True)
        db_path = (store_dir / "aegis.db").resolve().as_posix()
        return cls(f"sqlite:///{db_path}")

    def upsert_job(self, job: dict, languages: list[str] | None = None) -> None:
        with self._lock, self._Session() as s:
            pid = job["project_id"]
            proj = s.get(ProjectRow, pid)
            started = job.get("started_at") or ""
            if proj is None:
                proj = ProjectRow(
                    id=pid,
                    name=job.get("project_name") or Path(job["target"]).name or pid,
                    source_type=_source_type(job.get("source")),
                    source_uri=job.get("source") or str(job["target"]),
                    languages_json=json.dumps(sorted(set(languages or []))),
                    created_at=started,
                    last_scanned_at=started,
                )
                s.add(proj)
            else:
                if started and (not proj.last_scanned_at or started > proj.last_scanned_at):
                    proj.last_scanned_at = started
                if languages:
                    existing = set(json.loads(proj.languages_json or "[]"))
                    existing.update(languages)
                    proj.languages_json = json.dumps(sorted(existing))
                proj.deleted_at = None

            row = s.get(ScanRow, job["scan_id"])
            if row is None:
                row = ScanRow(scan_id=job["scan_id"], project_id=pid)
                s.add(row)
            row.project_name = job.get("project_name") or proj.name
            row.target = str(job.get("target") or "")
            row.source = job.get("source")
            row.trigger = job.get("trigger") or "web"
            row.commit_sha = job.get("commit_sha")
            row.branch = job.get("branch")
            row.enable_ai = bool(job.get("enable_ai"))
            row.language = job.get("language")
            row.status = job.get("status") or "queued"
            row.started_at = started
            row.finished_at = job.get("finished_at")
            row.progress_json = json.dumps(job.get("progress") or [], ensure_ascii=False)
            row.result_json = json.dumps(job["result"], ensure_ascii=False) if job.get("result") is not None else None
            row.error = job.get("error")
            s.commit()

    def delete_scan(self, scan_id: str) -> None:
        with self._lock, self._Session() as s:
            row = s.get(ScanRow, scan_id)
            if row is not None:
                pid = row.project_id
                s.execute(delete(RemediationPatchRow).where(RemediationPatchRow.scan_id == scan_id))
                s.delete(row)
                s.flush()
                remaining = s.scalars(select(ScanRow.scan_id).where(ScanRow.project_id == pid)).first()
                if remaining is None:
                    proj = s.get(ProjectRow, pid)
                    if proj is not None:
                        s.delete(proj)
            s.commit()

    def delete_project(self, project_id: str) -> None:
        with self._lock, self._Session() as s:
            scan_ids = list(s.scalars(select(ScanRow.scan_id).where(ScanRow.project_id == project_id)))
            if scan_ids:
                s.execute(delete(RemediationPatchRow).where(RemediationPatchRow.scan_id.in_(scan_ids)))
            s.execute(delete(ScanRow).where(ScanRow.project_id == project_id))
            proj = s.get(ProjectRow, project_id)
            if proj is not None:
                s.delete(proj)
            s.commit()

    def save_dispositions(self, fingerprints: list[str], disposition: str, note: str | None, reviewer: str, at: str,
                          reason: str | None = None, expires_at: str | None = None) -> None:
        """Ghi một quyết định cho một hay nhiều finding trong cùng giao dịch, kèm lịch sử. "reopen" xóa quyết định cũ."""
        with self._lock, self._Session() as s:
            for fingerprint in dict.fromkeys(fingerprints):
                row = s.get(ReviewDispositionRow, fingerprint)
                if disposition == "reopen":
                    if row is not None:
                        s.delete(row)
                else:
                    if row is None:
                        row = ReviewDispositionRow(fingerprint=fingerprint, disposition=disposition)
                        s.add(row)
                    row.disposition, row.note, row.reviewer, row.updated_at = disposition, note, reviewer, at
                    row.reason, row.expires_at = reason, expires_at
                s.add(ReviewEventRow(fingerprint=fingerprint, disposition=disposition, reason=reason, note=note,
                                     reviewer=reviewer, expires_at=expires_at, created_at=at))
            s.commit()

    @staticmethod
    def _disposition_dict(row: ReviewDispositionRow) -> dict:
        return {"disposition": row.disposition, "note": row.note, "reviewer": row.reviewer, "updated_at": row.updated_at,
                "reason": row.reason, "expires_at": row.expires_at}

    def get_dispositions(self, fingerprints: set[str]) -> dict[str, dict]:
        keys = sorted(fingerprints)
        dispositions = {}
        with self._Session() as s:
            for start in range(0, len(keys), 400):
                rows = s.scalars(select(ReviewDispositionRow).where(ReviewDispositionRow.fingerprint.in_(keys[start:start + 400])))
                dispositions.update({row.fingerprint: self._disposition_dict(row) for row in rows})
        return dispositions

    def all_dispositions(self) -> dict[str, dict]:
        with self._Session() as s:
            return {r.fingerprint: self._disposition_dict(r) for r in s.scalars(select(ReviewDispositionRow))}

    def review_history(self, fingerprints: list[str]) -> list[dict]:
        with self._Session() as s:
            rows = s.scalars(select(ReviewEventRow).where(ReviewEventRow.fingerprint.in_(fingerprints))
                             .order_by(ReviewEventRow.id.desc()))
            return [{"disposition": r.disposition, "reason": r.reason, "note": r.note, "reviewer": r.reviewer,
                     "expires_at": r.expires_at, "at": r.created_at} for r in rows]

    # ---- quality gate --------------------------------------------------------------------------------
    def gate_policies(self) -> dict[str, dict]:
        with self._Session() as s:
            return {r.project_id: json.loads(r.policy_json or "{}") for r in s.scalars(select(GatePolicyRow))}

    def save_gate_policy(self, project_id: str, policy: dict, by: str, at: str) -> None:
        with self._lock, self._Session() as s:
            row = s.get(GatePolicyRow, project_id)
            if row is None:
                row = GatePolicyRow(project_id=project_id)
                s.add(row)
            row.policy_json, row.updated_by, row.updated_at = json.dumps(policy), by, at
            s.commit()

    def save_patch(self, data: dict) -> dict:
        with self._lock, self._Session() as s:
            row = s.get(RemediationPatchRow, data["id"])
            if row is None:
                row = RemediationPatchRow(id=data["id"], scan_id=data["scan_id"], finding_id=data["finding_id"])
                s.add(row)
            row.fingerprint = data.get("fingerprint", "")
            row.file_path = data.get("file_path", "")
            row.cwe_id = data.get("cwe_id", "")
            row.title = data.get("title", "")
            row.unified_diff = data.get("unified_diff", "")
            row.fixed_content = data.get("fixed_content", "")
            row.explanation = data.get("explanation", "")
            row.generator = data.get("generator", "deterministic")
            row.verification_status = data.get("verification_status", "pending")
            row.verification_log_json = json.dumps(data.get("verification_log") or {}, ensure_ascii=False)
            row.git_branch = data.get("git_branch")
            row.commit_sha = data.get("commit_sha")
            row.pr_url = data.get("pr_url")
            row.status = data.get("status", "draft")
            row.created_at = data.get("created_at") or row.created_at or ""
            row.updated_at = data.get("updated_at") or ""
            s.commit()
            return self._patch_dict(row)

    def get_patch(self, patch_id: str) -> dict | None:
        with self._lock, self._Session() as s:
            row = s.get(RemediationPatchRow, patch_id)
            return self._patch_dict(row) if row else None

    def list_patches(self, scan_id: str) -> list[dict]:
        with self._lock, self._Session() as s:
            rows = list(
                s.scalars(
                    select(RemediationPatchRow)
                    .where(RemediationPatchRow.scan_id == scan_id)
                    .order_by(RemediationPatchRow.created_at.desc())
                )
            )
            return [self._patch_dict(r) for r in rows]

    def list_all_patches(self, limit: int = 50) -> list[dict]:
        with self._lock, self._Session() as s:
            rows = list(
                s.scalars(
                    select(RemediationPatchRow)
                    .order_by(RemediationPatchRow.created_at.desc())
                    .limit(limit)
                )
            )
            return [self._patch_dict(r) for r in rows]

    @staticmethod
    def _patch_dict(row: RemediationPatchRow) -> dict:
        return {
            "id": row.id,
            "scan_id": row.scan_id,
            "finding_id": row.finding_id,
            "fingerprint": row.fingerprint,
            "file_path": row.file_path,
            "cwe_id": row.cwe_id,
            "title": row.title,
            "unified_diff": row.unified_diff,
            "fixed_content": row.fixed_content,
            "explanation": row.explanation,
            "generator": row.generator,
            "verification_status": row.verification_status,
            "verification_log": json.loads(row.verification_log_json or "{}"),
            "git_branch": row.git_branch,
            "commit_sha": row.commit_sha,
            "pr_url": row.pr_url,
            "status": row.status,
            "created_at": row.created_at,
            "updated_at": row.updated_at,
        }

    # ---- CI/CD Integrations ------------------------------------------------------------------------
    def list_ci_integrations(self) -> list[dict]:
        with self._lock, self._Session() as s:
            rows = list(s.scalars(select(CiIntegrationRow).order_by(CiIntegrationRow.created_at.desc())))
            return [self._ci_dict(r) for r in rows]

    def upsert_ci_integration(self, data: dict) -> dict:
        with self._lock, self._Session() as s:
            row = s.get(CiIntegrationRow, data["id"])
            if row is None:
                row = s.scalars(
                    select(CiIntegrationRow).where(CiIntegrationRow.project_id == data["project_id"])
                ).first()
            if row is None:
                row = CiIntegrationRow(id=data["id"], project_id=data["project_id"])
                s.add(row)
            row.provider = data.get("provider", "github")
            row.repo_full_name = data.get("repo_full_name", "")
            row.auto_fix_enabled = bool(data.get("auto_fix_enabled", False))
            row.auto_fix_min_severity = data.get("auto_fix_min_severity", "high")
            row.auto_open_pr = bool(data.get("auto_open_pr", True))
            row.created_at = row.created_at or data.get("created_at") or ""
            s.commit()
            return self._ci_dict(row)

    def get_ci_integration(self, integration_id: str) -> dict | None:
        with self._lock, self._Session() as s:
            row = s.get(CiIntegrationRow, integration_id)
            return self._ci_dict(row) if row else None

    def update_ci_integration(
        self,
        integration_id: str,
        *,
        auto_fix_enabled: bool | None = None,
        auto_open_pr: bool | None = None,
        auto_fix_min_severity: str | None = None,
    ) -> dict | None:
        with self._lock, self._Session() as s:
            row = s.get(CiIntegrationRow, integration_id)
            if row is None:
                return None
            if auto_fix_enabled is not None:
                row.auto_fix_enabled = auto_fix_enabled
            if auto_open_pr is not None:
                row.auto_open_pr = auto_open_pr
            if auto_fix_min_severity is not None:
                row.auto_fix_min_severity = auto_fix_min_severity
            s.commit()
            return self._ci_dict(row)

    def delete_ci_integration(self, integration_id: str) -> bool:
        with self._lock, self._Session() as s:
            row = s.get(CiIntegrationRow, integration_id)
            if row is None:
                return False
            s.delete(row)
            s.commit()
            return True

    @staticmethod
    def _ci_dict(row: CiIntegrationRow) -> dict:
        return {
            "id": row.id,
            "project_id": row.project_id,
            "provider": row.provider,
            "repo_full_name": row.repo_full_name,
            "auto_fix_enabled": row.auto_fix_enabled,
            "auto_fix_min_severity": row.auto_fix_min_severity,
            "auto_open_pr": row.auto_open_pr,
            "created_at": row.created_at,
        }

    # ---- Users, RBAC, API Tokens & Audit Logs ------------------------------------------------------
    def list_users(self, now: str) -> list[dict]:
        with self._lock, self._Session() as s:
            rows = list(s.scalars(select(UserRow).order_by(UserRow.created_at.asc())))
            if not rows:
                admin = UserRow(
                    id="usr_admin_default",
                    name="Security Admin",
                    email="admin@aegis.local",
                    role="admin",
                    status="active",
                    created_at=now,
                    last_active_at=now,
                )
                s.add(admin)
                s.commit()
                rows = [admin]
            return [self._user_dict(r) for r in rows]

    def create_user(self, data: dict) -> dict:
        with self._lock, self._Session() as s:
            existing = s.scalars(select(UserRow).where(UserRow.email == data["email"])).first()
            if existing is not None:
                raise ValueError(f"User with email '{data['email']}' already exists.")
            row = UserRow(**data)
            s.add(row)
            s.commit()
            return self._user_dict(row)

    def update_user(self, user_id: str, role: str | None = None, status: str | None = None) -> dict | None:
        with self._lock, self._Session() as s:
            row = s.get(UserRow, user_id)
            if row is None:
                return None
            if role is not None:
                row.role = role
            if status is not None:
                row.status = status
            s.commit()
            return self._user_dict(row)

    def delete_user(self, user_id: str) -> bool:
        with self._lock, self._Session() as s:
            row = s.get(UserRow, user_id)
            if row is None:
                return False
            s.delete(row)
            s.commit()
            return True

    def get_user(self, user_id: str) -> dict | None:
        with self._Session() as s:
            row = s.get(UserRow, user_id)
            return self._user_dict(row) if row else None

    def touch_user(self, user_id: str, at: str) -> None:
        with self._lock, self._Session() as s:
            row = s.get(UserRow, user_id)
            if row is not None:
                row.last_active_at = at
                s.commit()

    def active_admins(self) -> int:
        with self._Session() as s:
            return len(list(s.scalars(select(UserRow.id).where(UserRow.role == "admin", UserRow.status == "active"))))

    def find_api_token(self, token_hash: str) -> dict | None:
        with self._Session() as s:
            row = s.scalars(select(ApiTokenRow).where(ApiTokenRow.token_hash == token_hash)).first()
            return self._token_dict(row) if row else None

    def list_api_tokens(self) -> list[dict]:
        with self._lock, self._Session() as s:
            rows = list(s.scalars(select(ApiTokenRow).order_by(ApiTokenRow.created_at.desc())))
            return [self._token_dict(r) for r in rows]

    def create_api_token(self, data: dict) -> dict:
        with self._lock, self._Session() as s:
            row = ApiTokenRow(**data)
            s.add(row)
            s.commit()
            return self._token_dict(row)

    def revoke_api_token(self, token_id: str) -> bool:
        with self._lock, self._Session() as s:
            row = s.get(ApiTokenRow, token_id)
            if row is None:
                return False
            row.revoked = True
            s.commit()
            return True

    def record_audit(self, log_id: str, actor: str, action: str, resource: str, detail: str, created_at: str) -> dict:
        with self._lock, self._Session() as s:
            row = AuditLogRow(
                id=log_id,
                actor=actor,
                action=action,
                resource=resource,
                detail=detail,
                created_at=created_at,
            )
            s.add(row)
            s.commit()
            return self._audit_dict(row)

    def list_audit_logs(self, limit: int = 50) -> list[dict]:
        with self._lock, self._Session() as s:
            rows = list(
                s.scalars(select(AuditLogRow).order_by(AuditLogRow.created_at.desc()).limit(limit))
            )
            return [self._audit_dict(r) for r in rows]

    @staticmethod
    def _user_dict(r: UserRow) -> dict:
        return {
            "id": r.id,
            "name": r.name,
            "email": r.email,
            "role": r.role,
            "status": r.status,
            "created_at": r.created_at,
            "last_active_at": r.last_active_at,
        }

    @staticmethod
    def _token_dict(r: ApiTokenRow) -> dict:
        return {
            "id": r.id,
            "name": r.name,
            "prefix": r.prefix,
            "scopes": r.scopes,
            "created_by": r.created_by,
            "created_at": r.created_at,
            "revoked": r.revoked,
        }

    @staticmethod
    def _audit_dict(r: AuditLogRow) -> dict:
        return {
            "id": r.id,
            "actor": r.actor,
            "action": r.action,
            "resource": r.resource,
            "detail": r.detail,
            "created_at": r.created_at,
        }
