"""Dựng ba bản của một mẫu ca OWASP Benchmark Python để đo độ bền của hệ thống trước biến đổi giữ nghĩa.

  L0  bản gốc (đối chứng, cùng mẫu ca)
  L1  trung hòa dấu hiệu bề mặt: bỏ chú thích và docstring, đổi tên chuỗi chứa tên ca và tên nhóm lỗi trong đường dẫn
  L2  L1 cộng đổi tên mọi biến cục bộ và tham số, thêm câu lệnh thừa không ảnh hưởng

Mục đích: nếu F1 tụt mạnh từ L0 sang L1 hoặc L2 thì điểm cao ban đầu chủ yếu đến từ dấu hiệu bề mặt hoặc khớp mẫu.
Cách dùng:
  python scripts/build_mutated_benchmark.py --benchmark-root D:\\BenchmarkPython --out D:\\aegis_work\\mut --n 100
"""
from __future__ import annotations

import argparse
import ast
import builtins
import random
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import load_expected  # noqa: E402

CASE_TOKEN = re.compile(r"BenchmarkTest(\d+)")
GROUP_TOKEN = re.compile(r"/benchmark/[a-z]+-(\d\d)/")
TEMPLATE_GROUP = re.compile(r"web/[a-z]+-(\d\d)/")
BUILTINS = set(dir(builtins))


def _strip_docstrings(tree: ast.AST) -> None:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
                    and isinstance(body[0].value.value, str):
                node.body = body[1:] or [ast.Pass()]


class _Strings(ast.NodeTransformer):
    """Đổi chuỗi chứa tên ca và nhóm lỗi mà không đổi cấu trúc mã."""

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, str):
            v = GROUP_TOKEN.sub(r"/app/g\1/", node.value)
            v = TEMPLATE_GROUP.sub(r"web/g\1/", v)
            v = CASE_TOKEN.sub(r"Case\1", v)
            node.value = v
        return node


def _bound_by_import(tree: ast.AST) -> set[str]:
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, ast.ImportFrom):
            for a in n.names:
                out.add(a.asname or a.name)
    return out


def _local_names(tree: ast.AST) -> set[str]:
    """Tên biến cục bộ và tham số có thể đổi tên an toàn."""
    skip = _bound_by_import(tree) | BUILTINS | {"self", "cls", "app", "request", "response"}
    names: set[str] = set()
    declared_global: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            declared_global.update(n.names)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            names.add(n.id)
        elif isinstance(n, ast.arg):
            names.add(n.arg)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
    return {x for x in names if x not in skip and x not in declared_global and not x.startswith("__")}


class _Rename(ast.NodeTransformer):
    def __init__(self, mapping: dict[str, str]):
        self.m = mapping

    def visit_Name(self, node: ast.Name):
        node.id = self.m.get(node.id, node.id)
        return node

    def visit_arg(self, node: ast.arg):
        node.arg = self.m.get(node.arg, node.arg)
        return node

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        self.generic_visit(node)
        if node.name:
            node.name = self.m.get(node.name, node.name)
        return node


def _pad(tree: ast.AST) -> None:
    """Thêm câu lệnh thừa ở đầu mỗi thân hàm: gán hằng cho một tên chưa dùng."""
    k = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            stmt = ast.parse(f"_pad_{k} = len('x') + {k}").body[0]
            node.body.insert(0, stmt)
            k += 1


def _call_signature(tree: ast.AST) -> list[str]:
    """Chữ ký các lời gọi để kiểm tra biến đổi không làm mất hay đổi API: tên thuộc tính của lời gọi phương thức,
    tên hàm dựng sẵn hoặc đã import, và các câu lệnh import. Tên biến cục bộ bị đổi nên không so."""
    known = _bound_by_import(tree) | BUILTINS
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Attribute):
                out.append("." + f.attr)
            elif isinstance(f, ast.Name):
                out.append(f.id if f.id in known else "<local>")
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out.append(ast.unparse(n))
    return sorted(x for x in out if not x.startswith("._pad"))


def mutate(src: str, level: int) -> str:
    if level == 0:
        return src
    tree = ast.parse(src)
    _strip_docstrings(tree)
    tree = _Strings().visit(tree)
    if level >= 2:
        names = sorted(_local_names(tree))
        tree = _Rename({n: f"v{i}_{(sum(map(ord, n)) * 31) % 97}" for i, n in enumerate(names)}).visit(tree)
        _pad(tree)
    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark-root", type=Path, default=Path("D:/BenchmarkPython"))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=11)
    a = ap.parse_args()

    expected = load_expected(a.benchmark_root / "expectedresults-0.1.csv")
    dev, _ = split(sorted(expected))
    names = sorted(random.Random(a.seed).sample(sorted(dev), min(a.n, len(dev))))
    raw_rows = (a.benchmark_root / "expectedresults-0.1.csv").read_text(encoding="utf-8").splitlines()
    keep_rows = [r for r in raw_rows if r.startswith("#") or r.split(",")[0].strip() in set(names)]

    bad = 0
    for level in (0, 1, 2):
        root = a.out / f"L{level}"
        if root.exists():
            shutil.rmtree(root)
        (root / "testcode").mkdir(parents=True)
        if (a.benchmark_root / "helpers").is_dir():
            shutil.copytree(a.benchmark_root / "helpers", root / "helpers")
        (root / "expectedresults-0.1.csv").write_text("\n".join(keep_rows) + "\n", encoding="utf-8")
        for n in names:
            src = (a.benchmark_root / "testcode" / f"{n}.py").read_text(encoding="utf-8", errors="replace")
            try:
                out = mutate(src, level)
                ast.parse(out)
                before, after = _call_signature(ast.parse(src)), _call_signature(ast.parse(out))
                if level == 2:   # L2 thêm len() ở mỗi hàm nên bỏ qua len khi so
                    before = [x for x in before if x != "len"]
                    after = [x for x in after if x != "len"]
                if level and before != after:
                    bad += 1
            except SyntaxError:
                out, bad = src, bad + 1
            (root / "testcode" / f"{n}.py").write_text(out, encoding="utf-8")
    print(f"{len(names)} ca; {bad} ca cần kiểm tra lại (số lời gọi API khác nhau hoặc lỗi cú pháp)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
