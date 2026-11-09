// Run: node --test tests/p0-contracts.test.mjs (from findings-dashboard).
// Loads the production TS modules using the project's existing TypeScript compiler.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import ts from 'typescript';
import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
const root = path.resolve(import.meta.dirname, '../src');
const cache = new Map();
function load(file) {
  file = path.resolve(file);
  if (!path.extname(file)) file += fs.existsSync(file + '.ts') ? '.ts' : '.tsx';
  if (cache.has(file)) return cache.get(file).exports;
  const compiledModule = {exports: {}};
  cache.set(file, compiledModule);
  const localRequire = createRequire(file);
  const code = ts.transpileModule(fs.readFileSync(file, 'utf8'), {compilerOptions: {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
    jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true,
  }}).outputText;
  new Function('require', 'module', 'exports', code)(name => {
    if (name.startsWith('@/')) return load(path.join(root, name.slice(2)));
    if (name.startsWith('.')) return load(path.resolve(path.dirname(file), name));
    return localRequire(name);
  }, compiledModule, compiledModule.exports);
  return compiledModule.exports;
}
const adapter = load(path.join(root, 'lib/report-adapter.ts'));
const identity = load(path.join(root, 'lib/report-identity.ts'));
const api = load(path.join(root, 'lib/aegis-api.ts'));
const downloads = load(path.join(root, 'lib/report-download.ts'));
const {evidenceAssessment} = load(path.join(root, 'lib/evidence-assessment.ts'));
const uuid = '123e4567-e89b-42d3-a456-426614174000';
function result() {
  return {scan_id: uuid, started_at: '2026-01-01T00:00:00Z', summary: {
    target: '/repo/app.py', files_scanned: 1, total_vulnerabilities: 1, by_severity: {HIGH: 1}, errors: [],
  }, findings: [{id: 'finding-7', fingerprint: 'stable-fp', rule_id: 'command-rule', file: '/repo/app.py',
    line: 7, severity: 'HIGH', type: 'COMMAND_INJECTION', triage_status: 'confirmed', confidence: 0.99,
    message: 'Recorded match', metadata: {cwe: ['CWE-999']}}],
    triage_records: [], repo_profile: {}, workflow_metadata: {}, ai: {enabled: false}};
}

test('scan identity, timestamp, location, CWE and fingerprint survive normalization/reload', () => {
  const report = adapter.normalizeBackendScanResult(result());
  const summary = adapter.summarizeReport(report);
  assert.equal(report.id, `api:${uuid}`);
  assert.equal(identity.reportScanId(summary), uuid);
  assert.equal(report.timestamp, result().started_at);
  const finding = report.findings[0];
  assert.equal(finding.id, 'finding-7');
  assert.equal(finding.fingerprint, 'stable-fp');
  assert.equal(finding.line, 7);
  assert.equal(finding.cweId, 'CWE-999');
  // Deep links select by the existing key or finding ID after reloading results.
  const reloaded = adapter.normalizeBackendScanResult(JSON.parse(JSON.stringify(result())));
  assert.equal(reloaded.findings.find(f => f.key === finding.key).id, finding.id);
  assert.equal(identity.reportScanId({sourcePath: `api:${uuid}`}), uuid);
  assert.equal(identity.reportScanId({sourcePath: 'dashboard_runs/report.json'}), null);
  assert.throws(() => api.getExportSarifUrl(`api:${uuid}`), /UUID/);
  assert.match(api.getExportSarifUrl(uuid), new RegExp(`/scan/${uuid}/export/sarif$`));
});

test('API JSON and SARIF use scan endpoints, not filesystem report paths', async t => {
  const report = adapter.normalizeBackendScanResult(result());
  const seen = [];
  t.mock.method(global, 'fetch', async url => {
    seen.push(url);
    return new Response(JSON.stringify(url.endsWith('sarif') ? {version: '2.1.0', runs: []} : result()));
  });
  assert.equal((await downloads.reportJson(report)).scan_id, uuid);
  assert.equal((await downloads.reportSarif(report)).version, '2.1.0');
  assert.deepEqual(seen.map(url => new URL(url).pathname), [`/api/v1/scan/${uuid}/results`, `/api/v1/scan/${uuid}/export/sarif`]);
});

test('HTTP errors never produce JSON or SARIF download data', async t => {
  t.mock.method(global, 'fetch', async () => new Response('{"error":"Not found"}', {status: 404}));
  const report = adapter.normalizeBackendScanResult(result());
  await assert.rejects(downloads.reportJson(report), /404/);
  await assert.rejects(downloads.reportSarif(report), /404/);
  await assert.rejects(downloads.reportJson({...report, scanId: null, sourceKind: 'filesystem', sourcePath: 'old.json'}), /404/);
});

test('filesystem and imported reports keep their real sources', async t => {
  const report = adapter.normalizeReport({findings: result().findings}, 'dashboard_runs/report.json');
  t.mock.method(global, 'fetch', async url => {
    assert.equal(url, '/api/reports?path=dashboard_runs%2Freport.json');
    return new Response(JSON.stringify({report}));
  });
  assert.equal((await downloads.reportJson(report)).report.id, report.id);
  const imported = adapter.normalizeReport({findings: result().findings}, 'imported/local.json');
  assert.equal(imported.sourceKind, 'imported');
  assert.equal((await downloads.reportJson(imported, imported)).report, imported);
  await assert.rejects(downloads.reportJson(imported), /no longer loaded/);
  const sarif = await downloads.reportSarif(report);
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 7);
  assert.equal(sarif.runs[0].results[0].properties.cwe, 'CWE-999');
});

test('a high-confidence confirmed triage status alone is not exploit validation', () => {
  const finding = adapter.normalizeBackendScanResult(result()).findings[0];
  assert.match(evidenceAssessment(finding), /unavailable/);
  assert.match(evidenceAssessment({...finding, agentReviews: [{key: 'auditor_review'}]}), /Inferred hypothesis/);
  assert.match(evidenceAssessment({...finding, taintFlowSteps: [{file: 'app.py', line: 7, codeSnippet: 'sink(user)'}]}), /Observed static evidence/);
  const {VulnerabilityDeepDivePage} = load(path.join(root, 'components/pages/vulnerability-deepdive-page.tsx'));
  const html = renderToStaticMarkup(React.createElement(VulnerabilityDeepDivePage, {finding}));
  assert.ok(html.includes('insufficient evidence'));
  assert.ok(html.includes('Skeptic evidence unavailable'));
  assert.ok(!html.includes('Confirmed Vulnerability'));
  assert.ok(!html.includes('Exploit demonstrated against mock'));
  assert.ok(!html.includes('Reproducible across local executions'));
});
