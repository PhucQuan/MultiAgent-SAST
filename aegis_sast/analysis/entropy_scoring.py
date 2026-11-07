"""
Shannon Entropy-Based Security Risk Scoring for Code Regions.

Uses information-theoretic metrics (Shannon entropy, mutual information proxies)
to prioritize which code regions a multi-agent system should explore for
vulnerability discovery.

Key idea:
- High entropy regions (many branches, mixed types, many function calls)
  are "uncertain" from a security perspective — agents should prioritize them.
- Low entropy regions (simple pass-through, uniform structure) can be
  quickly dismissed.

This module is deterministic and LLM-free — it runs before any agent
exploration to produce a ranked list of target regions.

Research framing:
- Entropy H(X) measures the "security uncertainty" of a code region.
- Higher H → more potential vulnerability patterns to investigate.
- Used as an information-gain heuristic for agent exploration scheduling.
"""

from __future__ import annotations

import math
import ast
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class FunctionEntropy:
    """Entropy metrics for a single function/method."""
    name: str
    file_path: str
    line_start: int
    line_end: int
    control_flow_entropy: float = 0.0
    call_diversity_entropy: float = 0.0
    type_transition_entropy: float = 0.0
    num_statements: int = 0
    num_branches: int = 0
    num_function_calls: int = 0
    num_distinct_callees: int = 0
    num_assignments: int = 0
    sink_hits: int = 0
    risk_score: float = 0.0


@dataclass
class FileEntropy:
    """Entropy metrics for an entire source file."""
    file_path: str
    language: str
    functions: List[FunctionEntropy] = field(default_factory=list)
    total_statements: int = 0
    total_functions: int = 0
    import_count: int = 0
    statement_entropy: float = 0.0
    risk_score: float = 0.0


@dataclass
class EntropyReport:
    """Full entropy report for a codebase or directory."""
    files: List[FileEntropy] = field(default_factory=list)
    ranked_targets: List[Tuple[str, str, float]] = field(default_factory=list)
    metadata: Dict[str, object] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Entropy computation helpers
# ---------------------------------------------------------------------------

def _shannon_entropy(counts: Counter) -> float:
    """Compute Shannon entropy H(X) = -Σ p(x) * log2(p(x))."""
    total = sum(counts.values())
    if total == 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def _normalize(value: float, max_value: float) -> float:
    """Clamp and normalize to [0, 1]."""
    if max_value <= 0:
        return 0.0
    return min(1.0, max(0.0, value / max_value))


# ---------------------------------------------------------------------------
# Dangerous pattern detection
# ---------------------------------------------------------------------------

DANGEROUS_CALL_PATTERNS = {
    "os.system", "os.popen", "subprocess.run", "subprocess.call",
    "subprocess.Popen", "os.exec", "eval", "exec", "compile", "__import__",
    "execute", "executemany", "raw", "text",
    "open", "send_file", "os.remove", "os.rename",
    "pickle.loads", "yaml.load", "marshal.loads",
    "requests.get", "requests.post", "urllib.request.urlopen",
}

DANGEROUS_ATTR_PATTERNS = {
    "args.get", "form.get", "values.get", "GET.get", "POST.get",
    "request.data", "request.json", "get_json",
}


# ---------------------------------------------------------------------------
# AST visitor for function-level metrics
# ---------------------------------------------------------------------------

class _FunctionVisitor(ast.NodeVisitor):
    """Collect metrics from a single function's AST."""

    def __init__(self):
        self.callees: List[str] = []
        self.branches = 0
        self.assignments = 0
        self.sink_hits = 0
        self.type_hints: Counter = Counter()

    def _call_name(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            parts = []
            n = node.func
            while isinstance(n, ast.Attribute):
                parts.append(n.attr)
                n = n.value
            if isinstance(n, ast.Name):
                parts.append(n.id)
            return ".".join(reversed(parts))
        return ""

    def visit_Call(self, node: ast.Call):
        name = self._call_name(node)
        if name:
            self.callees.append(name)
            if name in DANGEROUS_CALL_PATTERNS:
                self.sink_hits += 1
            elif any(name.endswith(f".{p}") for p in DANGEROUS_CALL_PATTERNS):
                self.sink_hits += 1
        self.generic_visit(node)

    def visit_If(self, node):
        self.branches += 1
        self.generic_visit(node)

    def visit_For(self, node):
        self.branches += 1
        self.generic_visit(node)

    def visit_While(self, node):
        self.branches += 1
        self.generic_visit(node)

    def visit_Try(self, node):
        self.branches += 1
        self.generic_visit(node)

    def visit_With(self, node):
        self.branches += 1
        self.generic_visit(node)

    def visit_Assign(self, node):
        self.assignments += 1
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self.assignments += 1
        if isinstance(node.annotation, ast.Name):
            self.type_hints[node.annotation.id] += 1
        elif isinstance(node.annotation, ast.Attribute):
            self.type_hints[node.annotation.attr] += 1
        elif isinstance(node.annotation, ast.Subscript):
            v = node.annotation.value
            self.type_hints[v.id if isinstance(v, ast.Name) else "generic"] += 1
        else:
            self.type_hints["other"] += 1
        self.generic_visit(node)


# ---------------------------------------------------------------------------
# Main entropy scorer
# ---------------------------------------------------------------------------

class EntropyScorer:
    """Compute Shannon entropy metrics on source code to rank risk regions."""

    _MAX_ENTROPY_C = 5.0
    _MAX_CALL_DIV = 8.0
    _MAX_TYPE_TRANS = 4.0
    _MAX_SINK = 5.0
    W_CFLOW = 0.25
    W_CALL_DIV = 0.20
    W_TYPE_TRANS = 0.10
    W_SINK = 0.30
    W_COMPLEXITY = 0.15

    def score_file(self, file_path: Path) -> Optional[FileEntropy]:
        if file_path.suffix.lower() != ".py":
            return None
        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=str(file_path))
        except (SyntaxError, OSError, UnicodeDecodeError):
            return None
        functions: List[FunctionEntropy] = []
        import_count = 0
        statement_counter: Counter = Counter()
        total_statements = 0
        for node in ast.iter_child_nodes(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                import_count += 1
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append(self._score_function(node, str(file_path)))
                total_statements += sum(1 for _ in ast.walk(node) if isinstance(_, ast.stmt))
        for node in ast.walk(tree):
            if isinstance(node, ast.stmt):
                statement_counter[type(node).__name__] += 1
        fe = FileEntropy(
            file_path=str(file_path), language="python",
            functions=functions, total_statements=total_statements,
            total_functions=len(functions), import_count=import_count,
            statement_entropy=_shannon_entropy(statement_counter),
        )
        fe.risk_score = sum(f.risk_score for f in functions) / len(functions) if functions else 0.0
        return fe

    def score_directory(self, directory: Path, exclude_dirs: Sequence[str] = (
        "__pycache__", ".git", "node_modules", ".venv",
    ), max_files: int = 500) -> EntropyReport:
        files_scored: List[FileEntropy] = []
        exclude_set = set(exclude_dirs)
        count = 0
        for path in sorted(directory.rglob("*.py")):
            if count >= max_files:
                break
            parts = path.relative_to(directory).parts
            if any(p in exclude_set for p in parts[:-1]):
                continue
            count += 1
            fe = self.score_file(path)
            if fe is not None:
                files_scored.append(fe)
        all_targets: List[Tuple[str, str, float]] = []
        for fe in files_scored:
            for func in fe.functions:
                all_targets.append((func.file_path, func.name, func.risk_score))
        all_targets.sort(key=lambda x: x[2], reverse=True)
        return EntropyReport(
            files=files_scored, ranked_targets=all_targets,
            metadata={"total_files_scored": len(files_scored),
                      "total_functions": sum(f.total_functions for f in files_scored)},
        )

    def get_exploration_targets(self, report: EntropyReport, top_k: int = 10,
                                min_risk: float = 0.2,
                                exclude_files: Sequence[str] = ()) -> List[Dict[str, object]]:
        """Return top-K code regions for agent exploration."""
        exclude_set = set(exclude_files)
        targets: List[Dict[str, object]] = []
        file_count: Counter = Counter()
        for file_path, func_name, risk in report.ranked_targets:
            if len(targets) >= top_k:
                break
            if risk < min_risk:
                break
            if file_path in exclude_set or file_count[file_path] >= 2:
                continue
            file_count[file_path] += 1
            line_start, line_end = 0, 0
            for fe in report.files:
                if fe.file_path == file_path:
                    for f in fe.functions:
                        if f.name == func_name:
                            line_start, line_end = f.line_start, f.line_end
                            break
                    break
            targets.append({
                "file_path": file_path, "function": func_name,
                "line_start": line_start, "line_end": line_end,
                "risk_score": round(risk, 4),
                "reason": self._explain_risk(func_name, risk),
            })
        return targets

    def _score_function(self, func_node: ast.AST, file_path: str) -> FunctionEntropy:
        visitor = _FunctionVisitor()
        visitor.visit(func_node)
        stmt_count = sum(1 for _ in ast.walk(func_node) if isinstance(_, ast.stmt))
        branch_types: Counter = Counter()
        for node in ast.walk(func_node):
            if isinstance(node, ast.If):
                branch_types["if"] += 1
            elif isinstance(node, ast.For):
                branch_types["for"] += 1
            elif isinstance(node, ast.While):
                branch_types["while"] += 1
            elif isinstance(node, ast.Try):
                branch_types["try"] += 1
            elif isinstance(node, ast.With):
                branch_types["with"] += 1
        cf_entropy = _shannon_entropy(branch_types)
        call_div = _shannon_entropy(Counter(visitor.callees))
        type_trans = _shannon_entropy(visitor.type_hints)
        risk = (
            self.W_CFLOW * _normalize(cf_entropy, self._MAX_ENTROPY_C)
            + self.W_CALL_DIV * _normalize(call_div, self._MAX_CALL_DIV)
            + self.W_TYPE_TRANS * _normalize(type_trans, self._MAX_TYPE_TRANS)
            + self.W_SINK * _normalize(visitor.sink_hits, self._MAX_SINK)
            + self.W_COMPLEXITY * _normalize(stmt_count, 50.0)
        )
        return FunctionEntropy(
            name=func_node.name if hasattr(func_node, "name") else "<lambda>",
            file_path=file_path,
            line_start=func_node.lineno,
            line_end=getattr(func_node, "end_lineno", func_node.lineno),
            control_flow_entropy=round(cf_entropy, 4),
            call_diversity_entropy=round(call_div, 4),
            type_transition_entropy=round(type_trans, 4),
            num_statements=stmt_count,
            num_branches=visitor.branches,
            num_function_calls=len(visitor.callees),
            num_distinct_callees=len(set(visitor.callees)),
            num_assignments=visitor.assignments,
            sink_hits=visitor.sink_hits,
            risk_score=round(risk, 4),
        )

    @staticmethod
    def _explain_risk(func_name: str, risk: float) -> str:
        if risk >= 0.7:
            return f"High-risk: {func_name} shows high entropy and security sinks."
        if risk >= 0.4:
            return f"Medium-risk: {func_name} has moderate complexity."
        return f"Low-risk: {func_name} included for completeness."


def compute_codebase_entropy(
    directory: Path, top_k: int = 10,
) -> Tuple[EntropyReport, List[Dict[str, object]]]:
    """One-shot: score a directory and return (report, exploration_targets)."""
    scorer = EntropyScorer()
    report = scorer.score_directory(directory)
    targets = scorer.get_exploration_targets(report, top_k=top_k)
    return report, targets