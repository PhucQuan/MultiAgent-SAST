"""Xuất cơ sở dữ liệu của Aegis ra một tệp .sql (PostgreSQL) để nộp kèm mã nguồn.

Tệp gồm lệnh tạo bảng và dữ liệu mẫu của các lượt quét được chọn. Không xuất người dùng,
token, nhật ký thao tác và quyết định rà soát. Đường dẫn tuyệt đối trên máy được thay bằng
đường dẫn tương đối để không lộ cấu trúc thư mục cá nhân.

    python scripts/export_database_sql.py -o database/aegis_sast.sql SCAN_ID [SCAN_ID ...]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateIndex, CreateTable

from aegis.db.models import Base, ProjectRow, ScanRow

REPO = Path(__file__).resolve().parents[1]


def _lit(value) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def _scrub(text: str | None, roots: list[tuple[str, str]]) -> str | None:
    if text is None:
        return None
    for old, new in roots:
        text = text.replace(old, new)
    return text


def _variants(path: str, new: str) -> list[tuple[str, str]]:
    p = path.rstrip("/\\")
    fwd, back = p.replace("\\", "/"), p.replace("/", "\\")
    out = []
    for form in {fwd, back, back.replace("\\", "\\\\"), fwd.lower(), back.lower(), back.lower().replace("\\", "\\\\")}:
        out += [(form + "/", new), (form + "\\\\", new), (form + "\\", new), (form, new.rstrip("/"))]
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scan_ids", nargs="+")
    ap.add_argument("-o", "--output", default="database/aegis_sast.sql")
    ap.add_argument("--db", default=None, help="SQLAlchemy URL; mặc định là cơ sở dữ liệu cục bộ của web")
    ap.add_argument("--strip", action="append", default=[], metavar="DIR=REPLACEMENT",
                    help="thay một thư mục tuyệt đối bằng đường dẫn tương đối")
    args = ap.parse_args()

    if args.db:
        url = args.db
    else:
        from aegis.web.server import _store
        url = f"sqlite:///{(_store() / 'aegis.db').resolve().as_posix()}"

    roots = _variants(str(REPO), "")
    for item in args.strip:
        old, _, new = item.partition("=")
        roots += _variants(old, new)
    roots.sort(key=lambda pair: -len(pair[0]))

    engine = create_engine(url, future=True)
    dialect = postgresql.dialect()
    lines = [
        "-- Cơ sở dữ liệu của Aegis-SAST (MultiAgent-SAST), dạng PostgreSQL 15.",
        "-- Ứng dụng tự tạo bảng khi khởi động; tệp này dùng để xem cấu trúc và nạp dữ liệu mẫu.",
        "-- Nạp: psql -U aegis -d aegis_sast -f database/aegis_sast.sql",
        "-- Không chứa người dùng, token, nhật ký thao tác hay quyết định rà soát.",
        "",
        "BEGIN;",
        "",
    ]
    for table in Base.metadata.sorted_tables:
        lines.append(str(CreateTable(table, if_not_exists=True).compile(dialect=dialect)).strip() + ";")
        for index in sorted(table.indexes, key=lambda i: i.name or ""):
            lines.append(str(CreateIndex(index, if_not_exists=True).compile(dialect=dialect)).strip() + ";")
        lines.append("")

    with Session(engine) as s:
        scans = [s.get(ScanRow, sid) for sid in args.scan_ids]
        missing = [sid for sid, row in zip(args.scan_ids, scans, strict=True) if row is None]
        if missing:
            raise SystemExit(f"không tìm thấy lượt quét: {', '.join(missing)}")
        project_ids = sorted({row.project_id for row in scans})
        projects = s.scalars(select(ProjectRow).where(ProjectRow.id.in_(project_ids))).all()

    lines.append("-- Dữ liệu mẫu: dự án và lượt quét dùng khi trình diễn")
    for p in projects:
        cols = {c.name: getattr(p, c.key) for c in ProjectRow.__table__.columns}
        cols["source_uri"] = _scrub(cols["source_uri"], roots)
        lines.append(_insert("projects", cols, "id"))
    for row in scans:
        cols = {c.name: getattr(row, c.key) for c in ScanRow.__table__.columns}
        for key in ("target", "source", "progress_json", "result_json", "error"):
            cols[key] = _scrub(cols[key], roots)
        if cols["result_json"]:
            json.loads(cols["result_json"])  # bảo đảm thay đường dẫn không làm hỏng JSON
        lines.append(_insert("scans", cols, "scan_id"))
    lines += ["", "COMMIT;", ""]

    out = REPO / args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"{out} ({out.stat().st_size // 1024} KB): {len(projects)} dự án, {len(scans)} lượt quét")


def _insert(table: str, cols: dict, key: str) -> str:
    names = ", ".join(cols)
    values = ", ".join(_lit(v) for v in cols.values())
    return f"INSERT INTO {table} ({names}) VALUES ({values}) ON CONFLICT ({key}) DO NOTHING;"


if __name__ == "__main__":
    main()
