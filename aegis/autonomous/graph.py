"""Shared Knowledge Graph state for the Autonomous Multi-Agent SAST architecture."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


def _ts() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class Goal:
    id: str
    title: str
    cwe_focus: list[str] = field(default_factory=list)
    status: str = "pending"  # pending | in_progress | met | partial
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "cwe_focus": self.cwe_focus,
            "status": self.status,
            "evidence": self.evidence,
        }


@dataclass
class Intent:
    id: str
    kind: str  # recon | static_scan | pattern_hunt | triage_verify | remediate | report
    description: str
    params: dict[str, Any] = field(default_factory=dict)
    status: str = "pending"  # pending | claimed | done | failed
    worker: str = ""
    result_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "description": self.description,
            "params": self.params,
            "status": self.status,
            "worker": self.worker,
            "result_summary": self.result_summary,
        }


@dataclass
class AgentStep:
    seq: int
    agent: str  # goals | planner | worker | graph | stop | reporter
    action: str
    message: str
    level: str = "info"  # info | success | warning | error
    timestamp: str = field(default_factory=_ts)
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "agent": self.agent,
            "action": self.action,
            "message": self.message,
            "level": self.level,
            "timestamp": self.timestamp,
            "data": self.data,
        }


@dataclass
class KnowledgeGraph:
    """Central graph of discovered assets, facts, intents, and verified vulnerabilities."""

    target: str
    objective: str
    goals: list[Goal] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    facts: list[dict[str, Any]] = field(default_factory=list)
    intents: list[Intent] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    patches: list[dict[str, Any]] = field(default_factory=list)
    completed_kinds: set[str] = field(default_factory=set)
    revision: int = 0

    def add_asset(self, kind: str, name: str, path: str, meta: dict[str, Any] | None = None) -> None:
        self.assets.append({"kind": kind, "name": name, "path": path, **(meta or {})})
        self.revision += 1

    def add_fact(self, category: str, summary: str, file: str | None = None, line: int | None = None) -> None:
        self.facts.append({"category": category, "summary": summary, "file": file, "line": line})
        self.revision += 1

    def add_intent(self, kind: str, description: str, params: dict[str, Any] | None = None) -> Intent:
        intent = Intent(id=f"int_{len(self.intents) + 1}", kind=kind, description=description, params=params or {})
        self.intents.append(intent)
        self.revision += 1
        return intent

    def merge_finding(self, finding: dict[str, Any]) -> bool:
        """Deduplicate by (file, line, type/cwe) so multi-worker coverage never duplicates alerts."""
        key = (
            str(finding.get("file", "")).replace("\\", "/"),
            int(finding.get("line") or 0),
            str(finding.get("cwe") or finding.get("type") or "").upper(),
        )
        for existing in self.findings:
            ekey = (
                str(existing.get("file", "")).replace("\\", "/"),
                int(existing.get("line") or 0),
                str(existing.get("cwe") or existing.get("type") or "").upper(),
            )
            if ekey == key:
                # Preserve higher confidence / richer explanation
                if (finding.get("confidence") or 0) > (existing.get("confidence") or 0):
                    existing.update(finding)
                return False
        self.findings.append(finding)
        self.revision += 1
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "objective": self.objective,
            "revision": self.revision,
            "counts": {
                "goals": len(self.goals),
                "goals_met": sum(1 for g in self.goals if g.status == "met"),
                "assets": len(self.assets),
                "facts": len(self.facts),
                "intents": len(self.intents),
                "findings": len(self.findings),
                "confirmed": sum(1 for f in self.findings if f.get("triage_status") in ("confirmed", "likely")),
                "suppressed": sum(1 for f in self.findings if f.get("triage_status") == "suppressed"),
                "patches": len(self.patches),
            },
            "goals": [g.to_dict() for g in self.goals],
            "assets": self.assets[:60],
            "facts": self.facts[:60],
            "intents": [i.to_dict() for i in self.intents],
        }
