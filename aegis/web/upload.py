"""Nhận tệp zip mã nguồn do người dùng tải lên và giải nén an toàn trước khi quét.

Các rào chắn: không ghi ra ngoài thư mục đích (zip-slip), bỏ liên kết tượng trưng, giới hạn dung lượng nén, dung lượng sau
giải nén (đo cả khi tiêu đề tệp khai sai), số tệp. Không chạy bất kỳ mã nào trong tệp zip.
"""
from __future__ import annotations

import stat
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MAX_ZIP_BYTES = 100 * 1024 * 1024
MAX_UNPACKED_BYTES = 500 * 1024 * 1024
MAX_FILES = 20_000
_SKIP_DIRS = {".git", "__MACOSX", "node_modules", ".venv", "venv", "__pycache__"}


class UploadError(ValueError):
    """Tệp tải lên không hợp lệ hoặc vượt giới hạn; thông điệp hiển thị được cho người dùng."""


@dataclass
class Extracted:
    root: Path          # thư mục gốc của mã nguồn (đã bỏ lớp thư mục bọc ngoài nếu có)
    files: int
    bytes: int
    skipped: int


def _clean(name: str) -> PurePosixPath | None:
    p = PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute() or (p.parts and p.parts[0].endswith(":")) or ".." in p.parts:
        raise UploadError(f"Unsafe path inside the zip: {name}")
    return p if p.parts else None


def extract_zip(zip_path: Path, dest: Path) -> Extracted:
    """Giải nén zip_path vào dest (thư mục mới). Ném UploadError nếu tệp không hợp lệ, hỏng hoặc vượt giới hạn."""
    try:
        return _extract(zip_path, dest)
    except (OSError, EOFError, RuntimeError, NotImplementedError, zlib.error, zipfile.BadZipFile) as e:
        # zip hỏng, bị cắt cụt, có mật khẩu hoặc dùng kiểu nén lạ: báo lỗi rõ thay vì để máy chủ trả 500
        raise UploadError("The archive is corrupted, password-protected or uses an unsupported format.") from e


def _extract(zip_path: Path, dest: Path) -> Extracted:
    if zip_path.stat().st_size > MAX_ZIP_BYTES:
        raise UploadError(f"The zip is too large (limit {MAX_ZIP_BYTES // 2**20} MB).")
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as e:
        raise UploadError("The uploaded file is not a valid zip archive.") from e
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_FILES:
            raise UploadError(f"Too many files in the zip (limit {MAX_FILES}).")
        if sum(i.file_size for i in infos) > MAX_UNPACKED_BYTES:
            raise UploadError(f"The unpacked size exceeds {MAX_UNPACKED_BYTES // 2**20} MB.")
        entries: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
        skipped = 0
        for info in infos:
            if stat.S_ISLNK(info.external_attr >> 16):
                skipped += 1
                continue
            rel = _clean(info.filename)
            if rel is None:
                continue
            if set(rel.parts[:-1]) & _SKIP_DIRS:
                skipped += 1
                continue
            entries.append((info, rel))
        if not entries:
            raise UploadError("The zip contains no files.")
        # nếu mọi tệp nằm trong đúng một thư mục bọc ngoài thì coi thư mục đó là gốc
        tops = {rel.parts[0] for _, rel in entries if len(rel.parts) > 1}
        single = len(tops) == 1 and all(len(rel.parts) > 1 for _, rel in entries)
        dest.mkdir(parents=True, exist_ok=True)
        base = dest.resolve()
        written = 0
        for info, rel in entries:
            out = (base / Path(*rel.parts)).resolve()
            if base != out and base not in out.parents:
                raise UploadError(f"Unsafe path inside the zip: {info.filename}")
            out.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(out, "wb") as dst:
                while chunk := src.read(1 << 20):
                    written += len(chunk)
                    if written > MAX_UNPACKED_BYTES:     # tiêu đề tệp có thể khai sai kích thước
                        raise UploadError(f"The unpacked size exceeds {MAX_UNPACKED_BYTES // 2**20} MB.")
                    dst.write(chunk)
        root = base / next(iter(tops)) if single else base
        return Extracted(root=root, files=len(entries), bytes=written, skipped=skipped)
