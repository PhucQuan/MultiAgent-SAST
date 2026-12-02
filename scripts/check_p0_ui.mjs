// Browser contract test with isolated HTTP fixtures; not proof of engine execution.
// Run against an existing dashboard: node scripts/check_p0_ui.mjs
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { chromium } from "playwright";

const base = process.env.AEGIS_TEST_UI_URL || "http://localhost:3000";
const scanId = "123e4567-e89b-42d3-a456-426614174000";
const result = {
  scan_id: scanId, started_at: "2026-01-01T00:00:00Z",
  summary: {target: "C:/fixture/app.py", files_scanned: 1, total_vulnerabilities: 1,
    by_severity: {HIGH: 1}, errors: ["One file could not be parsed"]},
  findings: [{id: "finding-7", fingerprint: "stable-fp", rule_id: "p0-command-rule",
    file: "C:/fixture/app.py", line: 7, severity: "HIGH", type: "COMMAND_INJECTION",
    triage_status: "confirmed", confidence: 0.99, message: "Recorded fixture match",
    metadata: {cwe: ["CWE-78"]}}],
  triage_records: [], repo_profile: {}, workflow_metadata: {scan_completeness: "PARTIAL"},
  scanned_files: ["C:/fixture/app.py"], ai: {enabled: false},
};
const job = {scan_id: scanId, status: "partial", target_path: "C:/fixture/app.py",
  started_at: result.started_at, finished_at: result.started_at, progress: [], result};
const browser = await chromium.launch({channel: "chrome", headless: true});
try {
  const context = await browser.newContext({acceptDownloads: true, viewport: {width: 1600, height: 1000}});
  const page = await context.newPage();
  const requests = [];
  let rejectResults = false;
  let downloadCount = 0;
  page.on("download", () => downloadCount++);
  await page.route("**/api/reports**", route => route.fulfill({json: {reports: [], meta: {
    totalReports: 0, activeReports: 0, archiveReports: 0, includeArchive: false, recentLimit: 12,
  }}}));
  await page.route("**/api/v1/**", route => {
    const pathname = new URL(route.request().url()).pathname;
    requests.push(pathname);
    if (pathname === "/api/v1/scans") return route.fulfill({json: [job]});
    if (pathname.endsWith(`/scan/${scanId}/results`)) return route.fulfill(rejectResults
      ? {status: 404, json: {detail: "Scan removed"}} : {json: result});
    if (pathname.endsWith(`/scan/${scanId}/export/sarif`)) return route.fulfill({json: {
      version: "2.1.0", runs: [{results: [{ruleId: "p0-command-rule"}]}],
    }});
    return route.fulfill({status: 404, json: {detail: "Unexpected test endpoint"}});
  });
  await page.goto(`${base}/scans/${scanId}/findings`);
  await page.getByRole("alert").filter({hasText: "Scan incomplete"}).waitFor();
  await page.getByText("p0-command-rule", {exact: false}).first().waitFor();
  await page.getByText("More", {exact: true}).click();
  let downloadReady = page.waitForEvent("download");
  await page.getByRole("button", {name: "Export scan SARIF", exact: true}).click();
  const sarif = await downloadReady;
  assert.equal(await sarif.failure(), null);
  assert.equal(JSON.parse(await fs.readFile(await sarif.path(), "utf8")).version, "2.1.0");
  await page.getByText("More", {exact: true}).click();
  await page.getByRole("button", {name: "Reports", exact: true}).click();
  downloadReady = page.waitForEvent("download");
  await page.getByRole("button", {name: "JSON", exact: true}).click();
  const json = await downloadReady;
  assert.equal(JSON.parse(await fs.readFile(await json.path(), "utf8")).scan_id, scanId);
  const downloadsBeforeError = downloadCount;
  rejectResults = true;
  await page.getByRole("button", {name: "JSON", exact: true}).click();
  await page.getByText("Failed to download report JSON", {exact: true}).waitFor();
  assert.equal(downloadCount, downloadsBeforeError);
  rejectResults = false;
  await page.goto(`${base}/scans/${scanId}/findings/finding-7`);
  await page.getByRole("heading", {name: "CWE-78 - COMMAND_INJECTION"}).waitFor();
  await page.reload();
  await page.getByRole("heading", {name: "CWE-78 - COMMAND_INJECTION"}).waitFor();
  assert.ok(requests.every(value => !value.includes("api:")));
  console.log("PASS: partial warning, real browser JSON/SARIF downloads, 404 without download, finding deep-link reload, UUID URLs.");
} finally {
  await browser.close();
}
