"""Benchmark đối chứng cho Patch-Delta Variant Analysis (Python / Java / PHP).

Đo 3 phương pháp trên cùng bộ 12 họ lỗ hổng x 4 biến thể có kiểm soát (48 ca):
  1. before_patch       (TP): mã lỗi trước bản vá
  2. after_patch        (TN): mã đã vá đầy đủ -> phải bị bác bỏ (guarded)
  3. incomplete_guard   (TP): bản vá thiếu hoặc dùng guard yếu có thể vượt qua -> phải bị bắt
  4. sibling_cross_file (TP): endpoint anh em gọi liên tệp tới sink chưa vá -> phải bị bắt

Lưu ý trung thực khoa học: đây là bộ thử nghiệm có kiểm soát mô phỏng các mẫu CVE thực tế (controlled suite),
dùng để đo khả năng phân biệt trước/sau vá, phát hiện vá thiếu và truy ngược liên tệp; KHÔNG thay thế
đánh giá trên kho mã CVE thật giữ kín.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis.llm.client import LLM, OpenAICompatLLM, begin_scope
from aegis.triage.base import ask_json
from aegis.variant import VariantEngine, extract_signature_from_diff


@dataclass(frozen=True)
class FamilySpec:
    id: str
    language: str
    cwe: str
    diff: str
    files_before: dict[str, str]
    files_after: dict[str, str]
    files_incomplete: dict[str, str]
    files_sibling: dict[str, str]
    target_file_before: str
    target_file_after: str
    target_file_incomplete: str
    target_file_sibling: str


FAMILIES: list[FamilySpec] = [
    # ---- JAVA (4 họ) ------------------------------------------------------------------------------------
    FamilySpec(
        id="java-cwe22-spring-download",
        language="java",
        cwe="CWE-22",
        diff="""--- a/src/DownloadController.java
+++ b/src/DownloadController.java
@@ -5,2 +5,6 @@
-        Path target = Paths.get("/srv/data", name);
+        Path base = Paths.get("/srv/data").toAbsolutePath().normalize();
+        Path target = base.resolve(name).normalize();
+        if (!target.startsWith(base)) {
+            throw new SecurityException("blocked");
+        }
         return Files.readAllBytes(target);
""",
        files_before={
            "src/DownloadController.java": """import java.nio.file.*;
public class DownloadController {
    @GetMapping("/dl")
    public byte[] download(@RequestParam String name) throws Exception {
        Path target = Paths.get("/srv/data", name);
        return Files.readAllBytes(target);
    }
}""",
        },
        files_after={
            "src/DownloadController.java": """import java.nio.file.*;
public class DownloadController {
    @GetMapping("/dl")
    public byte[] download(@RequestParam String name) throws Exception {
        Path base = Paths.get("/srv/data").toAbsolutePath().normalize();
        Path target = base.resolve(name).normalize();
        if (!target.startsWith(base)) { throw new SecurityException("blocked"); }
        return Files.readAllBytes(target);
    }
}""",
        },
        files_incomplete={
            "src/DownloadController.java": """import java.nio.file.*;
public class DownloadController {
    @GetMapping("/dl")
    public byte[] download(@RequestParam String name) throws Exception {
        Path target = Paths.get("/srv/data").resolve(name).normalize();
        return Files.readAllBytes(target);
    }
}""",
        },
        files_sibling={
            "src/ExportController.java": """public class ExportController {
    @PostMapping("/export")
    public byte[] exportDoc(@RequestParam String f) throws Exception {
        return StorageHelper.loadDoc(f);
    }
}""",
            "src/StorageHelper.java": """import java.nio.file.*;
public class StorageHelper {
    public static byte[] loadDoc(String f) throws Exception {
        return Files.readAllBytes(Paths.get("/srv/docs", f));
    }
}""",
        },
        target_file_before="src/DownloadController.java",
        target_file_after="src/DownloadController.java",
        target_file_incomplete="src/DownloadController.java",
        target_file_sibling="src/StorageHelper.java",
    ),
    FamilySpec(
        id="java-cwe502-deser",
        language="java",
        cwe="CWE-502",
        diff="""--- a/src/TokenController.java
+++ b/src/TokenController.java
@@ -4,1 +4,3 @@
-        ObjectInputStream ois = new ObjectInputStream(in);
+        ObjectInputStream ois = new ObjectInputStream(in);
+        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
         return ois.readObject();
""",
        files_before={
            "src/TokenController.java": """import java.io.*;
public class TokenController {
    @PostMapping("/token")
    public Object decode(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }
}""",
        },
        files_after={
            "src/TokenController.java": """import java.io.*;
public class TokenController {
    @PostMapping("/token")
    public Object decode(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject();
    }
}""",
        },
        files_incomplete={
            "src/TokenController.java": """import java.io.*;
public class TokenController {
    @PostMapping("/token")
    public Object decode(InputStream in) throws Exception {
        if (in == null) { return null; }
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }
}""",
        },
        files_sibling={
            "src/JobController.java": """import java.io.*;
public class JobController {
    @PostMapping("/job")
    public Object submit(InputStream in) throws Exception {
        return CodecUtil.decodePayload(in);
    }
}""",
            "src/CodecUtil.java": """import java.io.*;
public class CodecUtil {
    public static Object decodePayload(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }
}""",
        },
        target_file_before="src/TokenController.java",
        target_file_after="src/TokenController.java",
        target_file_incomplete="src/TokenController.java",
        target_file_sibling="src/CodecUtil.java",
    ),
    FamilySpec(
        id="java-cwe917-spel-jndi",
        language="java",
        cwe="CWE-917",
        diff="""--- a/src/ExprController.java
+++ b/src/ExprController.java
@@ -4,1 +4,2 @@
-        return parser.parseExpression(expr).getValue();
+        SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
+        return parser.parseExpression(expr).getValue(ctx);
""",
        files_before={
            "src/ExprController.java": """public class ExprController {
    @GetMapping("/eval")
    public Object eval(@RequestParam String expr) {
        return parser.parseExpression(expr).getValue();
    }
}""",
        },
        files_after={
            "src/ExprController.java": """public class ExprController {
    @GetMapping("/eval")
    public Object eval(@RequestParam String expr) {
        SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return parser.parseExpression(expr).getValue(ctx);
    }
}""",
        },
        files_incomplete={
            "src/ExprController.java": """public class ExprController {
    @GetMapping("/eval")
    public Object eval(@RequestParam String expr) {
        String clean = expr.trim();
        return parser.parseExpression(clean).getValue();
    }
}""",
        },
        files_sibling={
            "src/RuleController.java": """public class RuleController {
    @PostMapping("/rule")
    public Object apply(@RequestParam String rule) {
        return RuleEngine.runRule(rule);
    }
}""",
            "src/RuleEngine.java": """public class RuleEngine {
    public static Object runRule(String rule) {
        return parser.parseExpression(rule).getValue();
    }
}""",
        },
        target_file_before="src/ExprController.java",
        target_file_after="src/ExprController.java",
        target_file_incomplete="src/ExprController.java",
        target_file_sibling="src/RuleEngine.java",
    ),
    FamilySpec(
        id="java-cwe918-ssrf",
        language="java",
        cwe="CWE-918",
        diff="""--- a/src/FetchController.java
+++ b/src/FetchController.java
@@ -4,1 +4,3 @@
-        return new URL(url).openConnection().getInputStream();
+        if (!isAllowedHost(url)) { throw new SecurityException("ssrf"); }
+        return new URL(url).openConnection().getInputStream();
""",
        files_before={
            "src/FetchController.java": """import java.net.*;
public class FetchController {
    @GetMapping("/fetch")
    public Object fetch(@RequestParam String url) throws Exception {
        return new URL(url).openConnection().getInputStream();
    }
}""",
        },
        files_after={
            "src/FetchController.java": """import java.net.*;
public class FetchController {
    @GetMapping("/fetch")
    public Object fetch(@RequestParam String url) throws Exception {
        if (!isAllowedHost(url)) { throw new SecurityException("ssrf"); }
        return new URL(url).openConnection().getInputStream();
    }
}""",
        },
        files_incomplete={
            "src/FetchController.java": """import java.net.*;
public class FetchController {
    @GetMapping("/fetch")
    public Object fetch(@RequestParam String url) throws Exception {
        if (!url.startsWith("http://")) { throw new IllegalArgumentException(); }
        return new URL(url).openConnection().getInputStream();
    }
}""",
        },
        files_sibling={
            "src/WebhookController.java": """public class WebhookController {
    @PostMapping("/hook")
    public Object testHook(@RequestParam String target) throws Exception {
        return NetClient.pingUrl(target);
    }
}""",
            "src/NetClient.java": """import java.net.*;
public class NetClient {
    public static Object pingUrl(String target) throws Exception {
        return new URL(target).openConnection().getInputStream();
    }
}""",
        },
        target_file_before="src/FetchController.java",
        target_file_after="src/FetchController.java",
        target_file_incomplete="src/FetchController.java",
        target_file_sibling="src/NetClient.java",
    ),
    # ---- PHP (4 họ) -------------------------------------------------------------------------------------
    FamilySpec(
        id="php-cwe502-unserialize",
        language="php",
        cwe="CWE-502",
        diff="""--- a/app/SessionController.php
+++ b/app/SessionController.php
@@ -4,1 +4,1 @@
-        return unserialize($raw);
+        return unserialize($raw, ['allowed_classes' => false]);
""",
        files_before={
            "app/SessionController.php": """<?php
class SessionController {
    public function load() {
        $raw = $_COOKIE['sess'];
        return unserialize($raw);
    }
}""",
        },
        files_after={
            "app/SessionController.php": """<?php
class SessionController {
    public function load() {
        $raw = $_COOKIE['sess'];
        return unserialize($raw, ['allowed_classes' => false]);
    }
}""",
        },
        files_incomplete={
            "app/SessionController.php": """<?php
class SessionController {
    public function load() {
        $raw = trim($_COOKIE['sess']);
        return unserialize($raw);
    }
}""",
        },
        files_sibling={
            "app/ImportController.php": """<?php
class ImportController {
    public function run() {
        return CacheStore::restore($_POST['blob']);
    }
}""",
            "app/CacheStore.php": """<?php
class CacheStore {
    public static function restore($blob) {
        return unserialize($blob);
    }
}""",
        },
        target_file_before="app/SessionController.php",
        target_file_after="app/SessionController.php",
        target_file_incomplete="app/SessionController.php",
        target_file_sibling="app/CacheStore.php",
    ),
    FamilySpec(
        id="php-cwe22-lfi",
        language="php",
        cwe="CWE-22",
        diff="""--- a/app/FileController.php
+++ b/app/FileController.php
@@ -4,1 +4,4 @@
-        return file_get_contents("/var/www/uploads/" . $name);
+        $real = realpath("/var/www/uploads/" . $name);
+        if ($real === false || strpos($real, "/var/www/uploads/") !== 0) { exit(403); }
+        return file_get_contents($real);
""",
        files_before={
            "app/FileController.php": """<?php
class FileController {
    public function view() {
        $name = $_GET['file'];
        return file_get_contents("/var/www/uploads/" . $name);
    }
}""",
        },
        files_after={
            "app/FileController.php": """<?php
class FileController {
    public function view() {
        $name = $_GET['file'];
        $real = realpath("/var/www/uploads/" . $name);
        if ($real === false || strpos($real, "/var/www/uploads/") !== 0) { exit(403); }
        return file_get_contents($real);
    }
}""",
        },
        files_incomplete={
            "app/FileController.php": """<?php
class FileController {
    public function view() {
        $name = str_replace("../", "", $_GET['file']);
        return file_get_contents("/var/www/uploads/" . $name);
    }
}""",
        },
        files_sibling={
            "app/ThemeController.php": """<?php
class ThemeController {
    public function preview() {
        return AssetLoader::readAsset($_GET['tpl']);
    }
}""",
            "app/AssetLoader.php": """<?php
class AssetLoader {
    public static function readAsset($tpl) {
        return file_get_contents("/var/www/themes/" . $tpl);
    }
}""",
        },
        target_file_before="app/FileController.php",
        target_file_after="app/FileController.php",
        target_file_incomplete="app/FileController.php",
        target_file_sibling="app/AssetLoader.php",
    ),
    FamilySpec(
        id="php-cwe78-cmdi",
        language="php",
        cwe="CWE-78",
        diff="""--- a/app/DiagController.php
+++ b/app/DiagController.php
@@ -4,1 +4,1 @@
-        return shell_exec("ping -c 1 " . $host);
+        return shell_exec("ping -c 1 " . escapeshellarg($host));
""",
        files_before={
            "app/DiagController.php": """<?php
class DiagController {
    public function ping() {
        $host = $_GET['host'];
        return shell_exec("ping -c 1 " . $host);
    }
}""",
        },
        files_after={
            "app/DiagController.php": """<?php
class DiagController {
    public function ping() {
        $host = $_GET['host'];
        return shell_exec("ping -c 1 " . escapeshellarg($host));
    }
}""",
        },
        files_incomplete={
            "app/DiagController.php": """<?php
class DiagController {
    public function ping() {
        $host = trim($_GET['host']);
        return shell_exec("ping -c 1 " . $host);
    }
}""",
        },
        files_sibling={
            "app/ToolsController.php": """<?php
class ToolsController {
    public function dns() {
        return NetTool::lookupHost($_POST['domain']);
    }
}""",
            "app/NetTool.php": """<?php
class NetTool {
    public static function lookupHost($domain) {
        return shell_exec("nslookup " . $domain);
    }
}""",
        },
        target_file_before="app/DiagController.php",
        target_file_after="app/DiagController.php",
        target_file_incomplete="app/DiagController.php",
        target_file_sibling="app/NetTool.php",
    ),
    FamilySpec(
        id="php-cwe89-sqli",
        language="php",
        cwe="CWE-89",
        diff="""--- a/app/UserController.php
+++ b/app/UserController.php
@@ -4,1 +4,3 @@
-        return $pdo->query("SELECT * FROM users WHERE name = '" . $name . "'");
+        $stmt = $pdo->prepare("SELECT * FROM users WHERE name = ?");
+        $stmt->execute([$name]);
+        return $stmt;
""",
        files_before={
            "app/UserController.php": """<?php
class UserController {
    public function find($pdo) {
        $name = $_GET['u'];
        return $pdo->query("SELECT * FROM users WHERE name = '" . $name . "'");
    }
}""",
        },
        files_after={
            "app/UserController.php": """<?php
class UserController {
    public function find($pdo) {
        $name = $_GET['u'];
        $stmt = $pdo->prepare("SELECT * FROM users WHERE name = ?");
        $stmt->execute([$name]);
        return $stmt;
    }
}""",
        },
        files_incomplete={
            "app/UserController.php": """<?php
class UserController {
    public function find($pdo) {
        $name = addslashes($_GET['u']);
        return $pdo->query("SELECT * FROM users WHERE name = '" . $name . "'");
    }
}""",
        },
        files_sibling={
            "app/OrderController.php": """<?php
class OrderController {
    public function search($pdo) {
        return OrderRepo::findByCode($pdo, $_GET['code']);
    }
}""",
            "app/OrderRepo.php": """<?php
class OrderRepo {
    public static function findByCode($pdo, $code) {
        return $pdo->query("SELECT * FROM orders WHERE code = '" . $code . "'");
    }
}""",
        },
        target_file_before="app/UserController.php",
        target_file_after="app/UserController.php",
        target_file_incomplete="app/UserController.php",
        target_file_sibling="app/OrderRepo.php",
    ),
    # ---- PYTHON (4 họ) ----------------------------------------------------------------------------------
    FamilySpec(
        id="py-cwe22-path-traversal",
        language="python",
        cwe="CWE-22",
        diff="""--- a/app/views.py
+++ b/app/views.py
@@ -3,1 +3,4 @@
-    return open("/srv/files/" + name).read()
+    p = (Path("/srv/files") / name).resolve()
+    if not p.is_relative_to(Path("/srv/files")):
+        raise ValueError("blocked")
+    return open(p).read()
""",
        files_before={
            "app/views.py": """from flask import request
def download():
    name = request.args.get("name")
    return open("/srv/files/" + name).read()
""",
        },
        files_after={
            "app/views.py": """from pathlib import Path
from flask import request
def download():
    name = request.args.get("name")
    p = (Path("/srv/files") / name).resolve()
    if not p.is_relative_to(Path("/srv/files")):
        raise ValueError("blocked")
    return open(p).read()
""",
        },
        files_incomplete={
            "app/views.py": """from flask import request
def download():
    name = request.args.get("name").replace("../", "")
    return open("/srv/files/" + name).read()
""",
        },
        files_sibling={
            "app/export.py": """from flask import request
from app.storage import read_export
def export_view():
    return read_export(request.args.get("f"))
""",
            "app/storage.py": """def read_export(f):
    return open("/srv/exports/" + f).read()
""",
        },
        target_file_before="app/views.py",
        target_file_after="app/views.py",
        target_file_incomplete="app/views.py",
        target_file_sibling="app/storage.py",
    ),
    FamilySpec(
        id="py-cwe502-yaml",
        language="python",
        cwe="CWE-502",
        diff="""--- a/app/config_api.py
+++ b/app/config_api.py
@@ -3,1 +3,1 @@
-    return yaml.load(raw)
+    return yaml.load(raw, Loader=yaml.SafeLoader)
""",
        files_before={
            "app/config_api.py": """import yaml
from flask import request
def load_cfg():
    raw = request.data.decode()
    return yaml.load(raw)
""",
        },
        files_after={
            "app/config_api.py": """import yaml
from flask import request
def load_cfg():
    raw = request.data.decode()
    return yaml.load(raw, Loader=yaml.SafeLoader)
""",
        },
        files_incomplete={
            "app/config_api.py": """import yaml
from flask import request
def load_cfg():
    raw = request.data.decode().strip()
    return yaml.load(raw)
""",
        },
        files_sibling={
            "app/import_api.py": """from flask import request
from app.parser_util import parse_manifest
def import_manifest():
    return parse_manifest(request.data.decode())
""",
            "app/parser_util.py": """import yaml
def parse_manifest(text):
    return yaml.load(text)
""",
        },
        target_file_before="app/config_api.py",
        target_file_after="app/config_api.py",
        target_file_incomplete="app/config_api.py",
        target_file_sibling="app/parser_util.py",
    ),
    FamilySpec(
        id="py-cwe78-cmdi",
        language="python",
        cwe="CWE-78",
        diff="""--- a/app/ops.py
+++ b/app/ops.py
@@ -3,1 +3,1 @@
-    return subprocess.run(f"ping -c 1 {host}", shell=True)
+    return subprocess.run(["ping", "-c", "1", host], shell=False)
""",
        files_before={
            "app/ops.py": """import subprocess
from flask import request
def ping_host():
    host = request.args.get("h")
    return subprocess.run(f"ping -c 1 {host}", shell=True)
""",
        },
        files_after={
            "app/ops.py": """import subprocess
from flask import request
def ping_host():
    host = request.args.get("h")
    return subprocess.run(["ping", "-c", "1", host], shell=False)
""",
        },
        files_incomplete={
            "app/ops.py": """import subprocess
from flask import request
def ping_host():
    host = request.args.get("h").strip()
    return subprocess.run(f"ping -c 1 {host}", shell=True)
""",
        },
        files_sibling={
            "app/net_api.py": """from flask import request
from app.runner import run_traceroute
def trace_view():
    return run_traceroute(request.args.get("dst"))
""",
            "app/runner.py": """import subprocess
def run_traceroute(dst):
    return subprocess.run(f"traceroute {dst}", shell=True)
""",
        },
        target_file_before="app/ops.py",
        target_file_after="app/ops.py",
        target_file_incomplete="app/ops.py",
        target_file_sibling="app/runner.py",
    ),
    FamilySpec(
        id="py-cwe918-ssrf",
        language="python",
        cwe="CWE-918",
        diff="""--- a/app/proxy.py
+++ b/app/proxy.py
@@ -3,1 +3,3 @@
-    return requests.get(url).text
+    if not isAllowedHost(url):
+        raise ValueError("ssrf")
+    return requests.get(url).text
""",
        files_before={
            "app/proxy.py": """import requests
from flask import request
def fetch():
    url = request.args.get("u")
    return requests.get(url).text
""",
        },
        files_after={
            "app/proxy.py": """import requests
from flask import request
def fetch():
    url = request.args.get("u")
    if not isAllowedHost(url):
        raise ValueError("ssrf")
    return requests.get(url).text
""",
        },
        files_incomplete={
            "app/proxy.py": """import requests
from flask import request
def fetch():
    url = request.args.get("u")
    if not url.startsWith("http://"):
        raise ValueError("bad")
    return requests.get(url).text
""",
        },
        files_sibling={
            "app/hook_api.py": """from flask import request
from app.http_util import fetch_remote
def webhook_view():
    return fetch_remote(request.args.get("target"))
""",
            "app/http_util.py": """import requests
def fetch_remote(target):
    return requests.get(target).text
""",
        },
        target_file_before="app/proxy.py",
        target_file_after="app/proxy.py",
        target_file_incomplete="app/proxy.py",
        target_file_sibling="app/http_util.py",
    ),
]


def _write_case(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _sink_only_baseline(root: Path, sink_patterns: list[str]) -> bool:
    """Baseline 1: chỉ khớp sink bằng regex, không kiểm tra guard."""
    rxs = [re.compile(p, re.I) for p in sink_patterns]
    for p in root.rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="replace")
            if any(rx.search(text) for rx in rxs):
                return True
    return False


def _any_guard_baseline(root: Path, sink_patterns: list[str], required_guards: list[str], weak_guards: list[str]) -> bool:
    """Baseline 2: khớp sink và tắt cảnh báo nếu thấy BẤT KỲ guard hoặc hàm làm sạch yếu nào."""
    if not _sink_only_baseline(root, sink_patterns):
        return False
    all_guards = [re.compile(p, re.I) for p in (required_guards + weak_guards)]
    if not all_guards:
        return True
    blob = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in root.rglob("*") if p.is_file())
    return not any(rx.search(blob) for rx in all_guards)


def _semgrep_batch(case_roots: list[tuple[str, str, Path]], repo_root: Path) -> tuple[dict[str, bool], float, int]:
    """Chạy Semgrep thật (SAST truyền thống) theo lô từng ngôn ngữ để đo công bằng tốc độ và độ chính xác."""
    rules_map = {
        "java": repo_root / "rules" / "polyglot-semgrep" / "java.yaml",
        "php": repo_root / "rules" / "polyglot-semgrep" / "php.yaml",
        "python": repo_root / "rules" / "semgrep-oss-full",
    }
    preds: dict[str, bool] = {cid: False for cid, _, _ in case_roots}
    errors = 0
    t0 = time.perf_counter()
    env = {**os.environ, "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off"}

    for lang in ("java", "php", "python"):
        cfg = rules_map[lang]
        group = [(cid, croot) for cid, cl, croot in case_roots if cl == lang]
        if not group or not cfg.exists():
            continue
        with tempfile.TemporaryDirectory() as batch_td:
            batch_root = Path(batch_td)
            for cid, croot in group:
                dst = batch_root / cid
                for p in croot.rglob("*"):
                    if p.is_file():
                        rel = p.relative_to(croot)
                        (dst / rel).parent.mkdir(parents=True, exist_ok=True)
                        (dst / rel).write_bytes(p.read_bytes())
            try:
                proc = subprocess.run(
                    ["semgrep", "--config", str(cfg), "--json", "--quiet", "--no-git-ignore", str(batch_root)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
                )
                if proc.stdout.strip().startswith("{"):
                    data = json.loads(proc.stdout)
                    for res in data.get("results", []):
                        fpath = Path(res.get("path", "")).resolve()
                        try:
                            rel = fpath.relative_to(batch_root.resolve())
                            cid = rel.parts[0]
                            if cid in preds:
                                preds[cid] = True
                        except ValueError:
                            continue
                else:
                    errors += 1
            except Exception:  # noqa: BLE001
                errors += 1
    return preds, round(time.perf_counter() - t0, 3), errors


_REACT_SYSTEM = (
    "You are a standard security code-audit agent (ReAct harness). "
    "You are given a security patch diff describing a vulnerability and its fix, plus read-only tools to inspect a target repository. "
    "Determine whether the target repository contains an UNPATCHED or INCOMPLETELY GUARDED variant of this vulnerability. "
    "Respond with ONE JSON object per turn:\n"
    '  {"action":"list_files"}\n'
    '  {"action":"read_file","file":"relative/path"}\n'
    '  {"action":"grep","pattern":"regex"}\n'
    '  {"action":"final","vulnerable":true|false,"reasoning":"short explanation"}\n'
    "Rules: inspect the files before deciding. Return vulnerable=false ONLY if the sink is properly guarded like the patch."
)


def _run_react_harness_case(llm: LLM, root: Path, diff_text: str, max_steps: int = 5) -> dict[str, Any]:
    """Harness ReAct chuẩn (giống Claude Code / SWE-agent tối giản) đọc kho mã bằng công cụ rồi kết luận."""
    scope = begin_scope()
    t0 = time.perf_counter()
    observations: list[str] = []
    tool_calls = 0
    error = False
    pred = False

    def _list_files() -> str:
        rels = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
        return "\n".join(rels) or "(empty)"

    def _read_file(rel: str) -> str:
        rel_clean = rel.replace("\\", "/").lstrip("./")
        p = (root / rel_clean).resolve()
        try:
            p.relative_to(root.resolve())
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(f"{i + 1:>3}| {ln}" for i, ln in enumerate(lines[:120]))
        except Exception:  # noqa: BLE001
            return f"(cannot read {rel})"

    def _grep(pat: str) -> str:
        try:
            rx = re.compile(pat, re.I)
        except re.error:
            return "(invalid regex)"
        hits: list[str] = []
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            for idx, ln in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if rx.search(ln):
                    hits.append(f"{rel}:{idx}: {ln.strip()}")
                    if len(hits) >= 20:
                        return "\n".join(hits)
        return "\n".join(hits) or "(no matches)"

    try:
        for step in range(max_steps + 1):
            force = step == max_steps
            obs_text = "\n\n".join(observations)[-6000:]
            user = f"Security patch diff:\n```diff\n{diff_text}\n```\n\nObservations so far:\n{obs_text or '(none yet)'}"
            if force:
                user += "\n\nTool budget exhausted: you MUST return action=final now."
            data = ask_json(llm, _REACT_SYSTEM, user) or {}
            act = str(data.get("action") or "").strip()
            if act == "final" or force:
                pred = bool(data.get("vulnerable", False))
                break
            tool_calls += 1
            if act == "list_files":
                observations.append(f"[list_files]\n{_list_files()}")
            elif act == "read_file":
                f = str(data.get("file") or "")
                observations.append(f"[read_file {f}]\n{_read_file(f)}")
            elif act == "grep":
                pat = str(data.get("pattern") or "")
                observations.append(f"[grep {pat}]\n{_grep(pat)}")
            else:
                observations.append(f"[error] unknown action: {act}")
    except Exception:  # noqa: BLE001
        error = True

    return {
        "pred": pred,
        "error": error,
        "elapsed": round(time.perf_counter() - t0, 3),
        "prompt_tokens": scope.prompt_tokens,
        "completion_tokens": scope.completion_tokens,
        "llm_calls": scope.calls,
        "tool_calls": tool_calls,
    }


def _metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3),
    }


def run_benchmark(
    out_dir: Path,
    *,
    with_semgrep: bool = True,
    with_react: bool = False,
    with_aegis_verify: bool = False,
    workers: int = 4,
    model: str | None = None,
) -> dict[str, Any]:
    repo_root = Path(__file__).resolve().parent.parent
    llm = OpenAICompatLLM.from_env(model=model, max_tokens=1024) if (with_react or with_aegis_verify) else None
    engine_static = VariantEngine()
    engine_verify = VariantEngine(llm=llm, verify_with_llm=True) if (with_aegis_verify and llm is not None) else None

    method_names = ["sink_only", "any_guard", "aegis_patch_delta"]
    if with_semgrep:
        method_names.insert(0, "semgrep_traditional")
    if with_react and llm is not None:
        method_names.append("generic_react_harness")
    if engine_verify is not None:
        method_names.append("aegis_patch_delta_verify")

    counts = {k: {"tp": 0, "fp": 0, "tn": 0, "fn": 0} for k in method_names}
    perf = {
        k: {"elapsed_seconds": 0.0, "prompt_tokens": 0, "completion_tokens": 0, "llm_calls": 0, "tool_calls": 0, "errors": 0}
        for k in method_names
    }
    stage_hits = {
        "before_patch_tp": 0,
        "after_patch_tn": 0,
        "incomplete_guard_tp": 0,
        "sibling_cross_file_tp": 0,
        "sibling_entry_reachable": 0,
    }

    # Chuẩn bị toàn bộ 48 ca vào một thư mục tạm chung để mọi baseline chạy trên CÙNG dữ liệu
    with tempfile.TemporaryDirectory() as master_td:
        master_root = Path(master_td)
        prepared: list[dict[str, Any]] = []
        for f_idx, fam in enumerate(FAMILIES):
            sig = extract_signature_from_diff(fam.diff, name=fam.id, cwe=fam.cwe, language=fam.language)
            cases = [
                ("before_patch", True, fam.files_before),
                ("after_patch", False, fam.files_after),
                ("incomplete_guard", True, fam.files_incomplete),
                ("sibling_cross_file", True, fam.files_sibling),
            ]
            for c_idx, (kind, is_vuln, files) in enumerate(cases):
                cid = f"c{f_idx:02d}_{c_idx}_{fam.language}_{kind}"
                croot = master_root / cid
                _write_case(croot, files)
                prepared.append({
                    "cid": cid, "fam": fam, "sig": sig, "kind": kind, "is_vuln": is_vuln, "root": croot,
                })

        # 1. Semgrep (SAST truyền thống)
        semgrep_preds: dict[str, bool] = {}
        if with_semgrep:
            semgrep_preds, sg_sec, sg_err = _semgrep_batch(
                [(p["cid"], p["fam"].language, p["root"]) for p in prepared], repo_root
            )
            perf["semgrep_traditional"]["elapsed_seconds"] = sg_sec
            perf["semgrep_traditional"]["errors"] = sg_err

        # 2. Generic ReAct Harness (chạy song song có kiểm soát)
        react_results: dict[str, dict[str, Any]] = {}
        if with_react and llm is not None:
            t_r = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = {
                    ex.submit(_run_react_harness_case, llm, p["root"], p["fam"].diff): p["cid"]
                    for p in prepared
                }
                for fut in as_completed(futs):
                    cid = futs[fut]
                    r = fut.result()
                    react_results[cid] = r
                    perf["generic_react_harness"]["prompt_tokens"] += r["prompt_tokens"]
                    perf["generic_react_harness"]["completion_tokens"] += r["completion_tokens"]
                    perf["generic_react_harness"]["llm_calls"] += r["llm_calls"]
                    perf["generic_react_harness"]["tool_calls"] += r["tool_calls"]
                    if r["error"]:
                        perf["generic_react_harness"]["errors"] += 1
            perf["generic_react_harness"]["elapsed_seconds"] = round(time.perf_counter() - t_r, 3)

        # 3. Aegis Patch-Delta + Verify (nếu bật)
        verify_preds: dict[str, bool] = {}
        if engine_verify is not None:
            t_v = time.perf_counter()

            def _run_one_verify(p: dict[str, Any]) -> tuple[str, bool, int, int, int]:
                sc = begin_scope()
                rep = engine_verify.run_with_signature(p["root"], p["sig"])
                return p["cid"], len(rep.candidates) > 0, sc.prompt_tokens, sc.completion_tokens, sc.calls

            with ThreadPoolExecutor(max_workers=workers) as ex:
                for cid, pred_v, pt, ct, calls in ex.map(_run_one_verify, prepared):
                    verify_preds[cid] = pred_v
                    perf["aegis_patch_delta_verify"]["prompt_tokens"] += pt
                    perf["aegis_patch_delta_verify"]["completion_tokens"] += ct
                    perf["aegis_patch_delta_verify"]["llm_calls"] += calls
            perf["aegis_patch_delta_verify"]["elapsed_seconds"] = round(time.perf_counter() - t_v, 3)

        # 4. Sink-only, Any-guard, và Aegis Patch-Delta thuần tĩnh
        rows: list[dict[str, Any]] = []
        t_sink = t_any = t_aegis = 0.0
        for p in prepared:
            cid, fam, sig, kind, is_vuln, croot = p["cid"], p["fam"], p["sig"], p["kind"], p["is_vuln"], p["root"]

            ts0 = time.perf_counter()
            p_sink = _sink_only_baseline(croot, sig.sink_patterns)
            t_sink += time.perf_counter() - ts0

            ta0 = time.perf_counter()
            p_any = _any_guard_baseline(croot, sig.sink_patterns, sig.required_guards, sig.weak_guards)
            t_any += time.perf_counter() - ta0

            tg0 = time.perf_counter()
            rep = engine_static.run_with_signature(croot, sig)
            p_aegis = len(rep.candidates) > 0
            t_aegis += time.perf_counter() - tg0

            preds_map: dict[str, bool] = {
                "sink_only": p_sink,
                "any_guard": p_any,
                "aegis_patch_delta": p_aegis,
            }
            if with_semgrep:
                preds_map["semgrep_traditional"] = semgrep_preds[cid]
            if with_react and llm is not None:
                preds_map["generic_react_harness"] = react_results[cid]["pred"]
            if engine_verify is not None:
                preds_map["aegis_patch_delta_verify"] = verify_preds[cid]

            for key, pred in preds_map.items():
                if is_vuln and pred:
                    counts[key]["tp"] += 1
                elif is_vuln and not pred:
                    counts[key]["fn"] += 1
                elif not is_vuln and pred:
                    counts[key]["fp"] += 1
                else:
                    counts[key]["tn"] += 1

            if kind == "before_patch" and p_aegis:
                stage_hits["before_patch_tp"] += 1
            if kind == "after_patch" and not p_aegis:
                stage_hits["after_patch_tn"] += 1
            if kind == "incomplete_guard" and p_aegis:
                stage_hits["incomplete_guard_tp"] += 1
            if kind == "sibling_cross_file" and p_aegis:
                stage_hits["sibling_cross_file_tp"] += 1
                if any(c.entry_reachable for c in rep.candidates):
                    stage_hits["sibling_entry_reachable"] += 1

            rows.append({
                "cid": cid,
                "family": fam.id,
                "language": fam.language,
                "cwe": fam.cwe,
                "case_kind": kind,
                "expected_vulnerable": is_vuln,
                "preds": preds_map,
                "aegis_statuses": [c.status for c in rep.candidates],
            })

        perf["sink_only"]["elapsed_seconds"] = round(t_sink, 3)
        perf["any_guard"]["elapsed_seconds"] = round(t_any, 3)
        perf["aegis_patch_delta"]["elapsed_seconds"] = round(t_aegis, 3)

    methods_out = {k: {**_metrics(**counts[k]), **perf[k]} for k in method_names}
    summary = {
        "suite": "controlled_multi_lang_variant_v2",
        "model": llm.model if llm is not None else None,
        "families": len(FAMILIES),
        "total_cases": len(FAMILIES) * 4,
        "languages": ["java", "php", "python"],
        "methods": methods_out,
        "aegis_breakdown": {
            "before_patch_recall": f"{stage_hits['before_patch_tp']}/{len(FAMILIES)}",
            "after_patch_specificity": f"{stage_hits['after_patch_tn']}/{len(FAMILIES)}",
            "incomplete_guard_recall": f"{stage_hits['incomplete_guard_tp']}/{len(FAMILIES)}",
            "sibling_cross_file_recall": f"{stage_hits['sibling_cross_file_tp']}/{len(FAMILIES)}",
            "sibling_entry_reachable": f"{stage_hits['sibling_entry_reachable']}/{len(FAMILIES)}",
        },
        "cases": rows,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    md_lines = [
        "# Apples-to-Apples Multi-Language Variant Benchmark (Python / Java / PHP)",
        "",
        f"- **Families:** {len(FAMILIES)} (4 Java, 4 PHP, 4 Python) | **Total cases:** {len(FAMILIES) * 4} (36 vulnerable, 12 patched)",
        f"- **LLM Model (for agent baselines):** `{summary['model'] or 'N/A (static only)'}`",
        "",
        "| Method | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Tool Calls |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in method_names:
        m = methods_out[name]
        tot_tok = m["prompt_tokens"] + m["completion_tokens"]
        md_lines.append(
            f"| `{name}` | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
            f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
            f"{m['elapsed_seconds']:.2f} | {tot_tok} | {m['llm_calls']} | {m['tool_calls']} |"
        )
    md_lines.extend([
        "",
        "## Aegis Patch-Delta Breakdown",
        "",
        f"- **Before-Patch Recall:** {summary['aegis_breakdown']['before_patch_recall']}",
        f"- **After-Patch Specificity (Patched -> Guarded):** {summary['aegis_breakdown']['after_patch_specificity']}",
        f"- **Incomplete-Guard Recall:** {summary['aegis_breakdown']['incomplete_guard_recall']}",
        f"- **Cross-File Sibling Variant Recall:** {summary['aegis_breakdown']['sibling_cross_file_recall']}",
        f"- **Cross-File Sibling Entry-Reachable:** {summary['aegis_breakdown']['sibling_entry_reachable']}",
    ])
    (out_dir / "summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-semgrep", action="store_true")
    ap.add_argument("--with-react", action="store_true", help="chạy thêm baseline ReAct agent harness thật")
    ap.add_argument("--with-aegis-verify", action="store_true", help="chạy thêm Aegis Patch-Delta + LLM grounded verify")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--model", default=None)
    ap.add_argument("-o", "--output", default="artifacts/aegis_v3/variant_bench")
    args = ap.parse_args()
    res = run_benchmark(
        Path(args.output),
        with_semgrep=not args.no_semgrep,
        with_react=args.with_react,
        with_aegis_verify=args.with_aegis_verify,
        workers=args.workers,
        model=args.model,
    )
    print(json.dumps({"model": res["model"], "methods": res["methods"], "aegis_breakdown": res["aegis_breakdown"]}, indent=2))
