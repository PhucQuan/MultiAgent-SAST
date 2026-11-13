"""Tạo bản sao có kiểm tra hash cho một lượt quét; không dùng liên kết cứng."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _digest(entries: dict[str, str], directories: list[str]) -> str:
    data = json.dumps({"files": entries, "directories": directories}, sort_keys=True,
                      ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def create_snapshot(target: Path, output: Path) -> tuple[Path, dict]:
    """Sao chép mã và xác định hash; từ chối symlink và tệp đặc biệt.

    Bỏ .git và thư mục kết quả nếu nó nằm trong dự án, ghi rõ trong manifest.
    Bản sao không đảm bảo atomic giữa nhiều tệp trong quá trình sao chép.
    """
    target, output = target.resolve(strict=True), output.resolve()
    if target == output or (target.is_dir() and output in target.parents):
        raise ValueError("Thư mục kết quả không được trùng hoặc chứa mục tiêu khi tạo snapshot")
    output.mkdir(parents=True, exist_ok=True)
    container = Path(tempfile.mkdtemp(prefix="snapshot-", dir=output))
    snapshot = container / target.name
    entries: dict[str, str] = {}
    directories: list[str] = []
    excluded = [".git"]
    if target.is_dir() and target in output.parents:
        excluded.append(output.relative_to(target).as_posix())

    def copy_file(source: Path, dest: Path, key: str) -> None:
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"Snapshot không hỗ trợ liên kết hoặc tệp đặc biệt: {source}")
        before = source.stat()
        dest.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        with source.open("rb") as src, dest.open("xb") as dst:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                digest.update(chunk)
                dst.write(chunk)
        after = source.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError(f"Tệp thay đổi trong lúc tạo snapshot: {source}")
        entries[key] = digest.hexdigest()

    def copy_dir(source: Path, dest: Path) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        if source != target:
            directories.append(source.relative_to(target).as_posix())
        for entry in sorted(os.scandir(source), key=lambda item: item.name):
            src = Path(entry.path)
            if entry.name == ".git" or src == output:
                continue
            if entry.is_symlink() or (hasattr(src, "is_junction") and src.is_junction()):
                raise ValueError(f"Snapshot không hỗ trợ liên kết: {src}")
            if entry.is_dir(follow_symlinks=False):
                copy_dir(src, dest / entry.name)
            elif entry.is_file(follow_symlinks=False):
                copy_file(src, dest / entry.name, src.relative_to(target).as_posix())
            else:
                raise ValueError(f"Snapshot không hỗ trợ tệp đặc biệt: {src}")

    if target.is_dir():
        copy_dir(target, snapshot)
    elif target.is_file():
        copy_file(target, snapshot, target.name)
    else:
        raise ValueError("Mục tiêu không phải tệp hoặc thư mục")
    directories.sort()
    manifest = {"status": "created", "root": str(snapshot), "files": entries,
                "directories": directories, "file_count": len(entries),
                "content_hash": _digest(entries, directories),
                "excluded": excluded, "atomic_capture": False,
                "integrity": "not_yet_verified"}
    return snapshot, manifest


def verify_snapshot(snapshot: Path, manifest: dict) -> bool:
    """Phát hiện thay đổi nội dung, thêm/xóa tệp hoặc liên kết trong bản sao."""
    expected = manifest["files"]
    if snapshot.is_symlink():
        return False
    if snapshot.is_file():
        actual = {snapshot.name: _sha256(snapshot)}
        directories = []
    elif snapshot.is_dir():
        actual = {}
        directories = []
        for root, dirs, files in os.walk(snapshot, followlinks=False):
            for name in dirs + files:
                path = Path(root) / name
                if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
                    return False
            directories.extend((Path(root) / name).relative_to(snapshot).as_posix() for name in dirs)
            for name in files:
                path = Path(root) / name
                if not path.is_file():
                    return False
                actual[path.relative_to(snapshot).as_posix()] = _sha256(path)
    else:
        return False
    return actual == expected and sorted(directories) == manifest["directories"]
