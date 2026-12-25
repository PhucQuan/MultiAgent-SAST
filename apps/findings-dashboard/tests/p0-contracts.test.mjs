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
    if (name.endsWith('.css')) return {};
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
  assert.throws(() => api.getExportSarifUrl(`api:${uuid}`), /valid scan ID/);
  assert.match(api.getExportSarifUrl(uuid), new RegExp(`/scan/${uuid}/export/sarif$`));
});

test('backend-generated scan IDs are accepted for polling and exports, but report paths are rejected', async t => {
  const scanId = 'my_project_1796052000_a1b2c3';
  const seen = [];
  t.mock.method(global, 'fetch', async url => {
    seen.push(url);
    return new Response(JSON.stringify({scan_id: scanId, status: 'running', progress: []}));
  });
  await api.getBackendScanStatus(scanId);
  assert.match(new URL(seen[0]).pathname, new RegExp(`/scan/${scanId}/status$`));
  assert.match(api.getExportSarifUrl(scanId), new RegExp(`/scan/${scanId}/export/sarif$`));
  assert.throws(() => api.getExportSarifUrl('C:\\repo\\report.json'), /valid scan ID/);
});

test('reviewer decisions use the API spelling and remain separate from triage', async t => {
  t.mock.method(global, 'fetch', async (url, init) => {
    assert.equal(new URL(url).pathname, '/api/v1/findings/stable-fp/disposition');
    assert.equal(JSON.parse(init.body).disposition, 'false_positive');
    return new Response(JSON.stringify({ok: true}));
  });
  await api.saveReviewDecision(['stable-fp'], {disposition: 'false-positive', reason: 'sanitized'});
  const scan = result();
  scan.findings[0].reviewer_feedback = {disposition: 'false_positive'};
  const finding = adapter.normalizeBackendScanResult(scan).findings[0];
  assert.equal(finding.reviewerDisposition, 'false-positive');
  assert.equal(finding.status, 'likely');   // "confirmed" is reserved for findings proven by execution
});

test('the backend resolution decides whether a finding is open', () => {
  const view = (fields) => {
    const scan = result();
    Object.assign(scan.findings[0], fields);
    return adapter.normalizeBackendScanResult(scan).findings[0];
  };
  assert.equal(view({resolution: 'false_positive', reviewer_feedback: {disposition: 'false_positive'}}).status, 'suppressed');
  assert.equal(view({resolution: 'accepted_risk', reviewer_feedback: {disposition: 'accepted_risk'}}).reviewerDisposition, 'accepted-risk');
  assert.equal(view({triage_status: 'suppressed', decision_source: 'ai', triage_decision: {status: 'suppressed'}, resolution: 'open',
    reviewer_feedback: {disposition: 'needs_review'}}).status, 'needs-review');
  assert.equal(view({resolution: 'open', lifecycle: 'new', first_seen: '2026-12-01 10:00:00'}).lifecycle, 'new');
});

test('sanitizer metadata is preserved without implying it lies on the taint path', () => {
  const scan = result();
  scan.findings[0].evidence = {
    source: {file: '/repo/app.py', line: 2, snippet: 'raw = request.args["value"]'},
    intermediate_steps: [{file: '/repo/app.py', line: 4, snippet: 'value = raw'}],
    sink: {file: '/repo/app.py', line: 7, snippet: 'execute(value)'},
    sanitizers: [{
      type: 'Safe deserialization',
      function: 'safe_load',
      location: {file: '/repo/app.py', line: 10, snippet: 'safe_load(config)'},
      mitigates: ['INSECURE_DESERIALIZATION'],
    }],
  };
  const finding = adapter.normalizeBackendScanResult(scan).findings[0];
  assert.deepEqual(finding.sanitizerEvidence, [{
    type: 'Safe deserialization',
    function: 'safe_load',
    file: '/repo/app.py',
    line: 10,
    snippet: 'safe_load(config)',
    mitigates: ['INSECURE_DESERIALIZATION'],
  }]);
  assert.equal(finding.taintFlowSteps.some(step => step.role === 'sanitizer'), false);
});

test('persisted source context keeps absolute line numbers and follows reported flow steps', () => {
  const scan = result();
  scan.project_id = 'project_0123456789abcdef01234567';
  scan.findings[0].evidence = {
    source: {
      file: 'app.py', line: 2, snippet: 'raw = request.args["value"]',
      context: {
        file: 'app.py', focus_line: 2, start_line: 1, end_line: 3,
        lines: ['def handler():', '    raw = request.args["value"]', '    run(raw)'],
      },
    },
    intermediate_steps: [],
    sink: {file: 'app.py', line: 3, snippet: 'run(raw)'},
  };
  const report = adapter.normalizeBackendScanResult(scan);
  const sourceStep = report.findings[0].taintFlowSteps[0];
  assert.equal(report.projectId, scan.project_id);
  assert.equal(sourceStep.codeContext.startLine, 1);
  assert.equal(sourceStep.codeContext.focusLine, 2);
  assert.deepEqual(sourceStep.codeContext.lines, [
    'def handler():', '    raw = request.args["value"]', '    run(raw)',
  ]);
  const {CodeViewer} = load(path.join(root, 'components/code-viewer.tsx'));
  const html = renderToStaticMarkup(React.createElement(CodeViewer, {
    code: sourceStep.codeContext.lines.join('\n'),
    file: sourceStep.file,
    line: sourceStep.line,
    startLine: sourceStep.codeContext.startLine,
    language: 'python',
  }));
  assert.ok(html.includes(">1</span>"));
  assert.ok(html.includes(">2</span>"));
  assert.ok(html.includes("bg-[#29364a]"));
});

test('snippet-only code context does not duplicate its line number inside the source text', () => {
  const scan = result();
  scan.findings[0].evidence = {
    source: {file: 'app.py', line: 2, snippet: 'raw = request.args["value"]'},
    intermediate_steps: [],
    sink: {file: 'app.py', line: 7, snippet: 'execute(raw)'},
  };
  const finding = adapter.normalizeBackendScanResult(scan).findings[0];
  const sourceStep = finding.taintFlowSteps[0];
  assert.deepEqual(sourceStep.codeContext.lines, ['raw = request.args["value"]']);
  const {CodeViewer} = load(path.join(root, 'components/code-viewer.tsx'));
  const html = renderToStaticMarkup(React.createElement(CodeViewer, {
    code: sourceStep.codeContext.lines.join('\n'),
    file: sourceStep.file,
    line: sourceStep.line,
    startLine: sourceStep.codeContext.startLine,
    language: 'python',
  }));
  assert.ok(html.includes('>2</span>'));
  assert.ok(!html.includes('2: raw = request.args'));
});

test('vulnerability details shows a horizontal five-step flow with file tabs and selected code context', () => {
  const finding = adapter.normalizeBackendScanResult(result()).findings[0];
  finding.taintFlowSteps = [
    {stepNumber: 1, role: 'source', label: 'request.args.get("id")', subLabel: 'HTTP request', file: 'routes/user.py', line: 18, codeSnippet: 'user_id = request.args.get("id")', codeContext: {filePath: 'routes/user.py', focusLine: 18, startLine: 17, endLine: 19, lines: ['def find_user():', '    user_id = request.args.get("id")', '    return get_user(user_id)']}, description: 'Untrusted input'},
    {stepNumber: 2, role: 'propagation', label: 'get_user(user_id)', subLabel: 'Function call', file: 'services/user_service.py', line: 21, codeSnippet: 'return user_repo.find_user(user_id)', codeContext: {filePath: 'services/user_service.py', focusLine: 21, startLine: 20, endLine: 22, lines: ['def get_user(user_id):', '    return user_repo.find_user(user_id)', '']}, description: 'Argument passed to service'},
    {stepNumber: 3, role: 'sanitizer', label: 'validate_id(user_id)', subLabel: 'Validation', file: 'utils/validators.py', line: 12, codeSnippet: 'validate_id(user_id)', codeContext: null, description: 'Validation call reported'},
    {stepNumber: 4, role: 'propagation', label: 'query = f"SELECT ... {uid}"', subLabel: 'Query construction', file: 'services/user_service.py', line: 34, codeSnippet: 'query = f"SELECT * FROM users WHERE id = {uid}"', codeContext: {filePath: 'services/user_service.py', focusLine: 34, startLine: 33, endLine: 35, lines: ['cur = conn.cursor()', 'query = f"SELECT * FROM users WHERE id = {uid}"', 'return user_repo.run(cur, query)']}, description: 'Untrusted value reaches query'},
    {stepNumber: 5, role: 'sink', label: 'cursor.execute(query)', subLabel: 'SQL execution', file: 'repositories/user_repo.py', line: 57, codeSnippet: 'cursor.execute(query)', codeContext: null, description: 'Database sink'},
  ];
  const {VulnerabilityDetailsPage} = load(path.join(root, 'components/vulnerability-details-page.tsx'));
  const html = renderToStaticMarkup(React.createElement(VulnerabilityDetailsPage, {
    finding,
    scanId: 'scan-248',
    onBack: () => {},
  }));
  assert.match(html, /Taint Flow/);
  assert.match(html, /5 steps/);
  assert.match(html, /request\.args\.get/);
  assert.match(html, /validate_id/);
  assert.match(html, /cursor\.execute/);
  assert.match(html, /Step 1 of 5/);
  assert.match(html, /user\.py/);
  assert.match(html, /services\/user_service\.py/);
  assert.match(html, /Previous step/);
  assert.match(html, /Next step/);
  assert.match(html, /Toggle Light\/Dark Theme/);
  assert.ok(html.includes('bg-[#f5f6f8]'));
  assert.ok(html.includes('dark:bg-[#0b0f13]'));
});

test('missing taxonomy and benchmark values stay unreported', () => {
  const report = adapter.normalizeReport({
    findings: [{type: 'CUSTOM_RULE', severity: 'LOW', message: 'Finding without taxonomy'}],
  }, 'imported/no-metrics.json');
  assert.equal(report.findings[0].cweId, null);
  assert.equal(report.metrics.precision, null);
  assert.equal(report.metrics.owaspScore, null);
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
  const scan = result();
  scan.findings[0].triage_decision = {evidence_notes: ['review note only']};
  const finding = adapter.normalizeBackendScanResult(scan).findings[0];
  assert.match(evidenceAssessment(finding), /unavailable/);
  assert.match(evidenceAssessment({...finding, agentReviews: [{key: 'auditor_review'}]}), /Inferred hypothesis/);
  assert.match(evidenceAssessment({...finding, taintFlowSteps: [{file: 'app.py', line: 7, codeSnippet: 'sink(user)'}]}), /Observed static evidence/);
  const {VulnerabilityDetailsPage} = load(path.join(root, 'components/vulnerability-details-page.tsx'));
  const detailsHtml = renderToStaticMarkup(React.createElement(VulnerabilityDetailsPage, {
    finding: {...finding, reasoningNotes: ['review note only']},
    onBack: () => {},
  }));
  assert.ok(detailsHtml.includes('Not executed:'));
  assert.ok(!detailsHtml.includes('review note only'));

  const explicitExploit = result();
  explicitExploit.findings[0].exploitability_evidence = ['Observed exploitability detail'];
  assert.deepEqual(
    adapter.normalizeBackendScanResult(explicitExploit).findings[0].exploitabilityEvidence,
    ['Observed exploitability detail'],
  );
});

test('local folder scans request a directory on the scanner host', () => {
  const {NewScanPage} = load(path.join(root, 'components/pages/new-scan-page.tsx'));
  const html = renderToStaticMarkup(React.createElement(NewScanPage, {
    sourceMode: 'folder',
    onSourceModeChange: () => {},
    uploadPercent: null,
    language: 'auto',
    targetPath: '',
    onTargetPathChange: () => {},
    maxDepth: '5',
    onMaxDepthChange: () => {},
    enableAi: false,
    onEnableAiChange: () => {},
    status: null,
    events: [],
    error: null,
    scanPending: false,
    activeReport: null,
    onStart: () => {},
    onOpenResults: () => {},
  }));
  assert.match(html, /Local Directory Path/);
  assert.match(html, /Directory must be accessible on the scanner host/);
  assert.doesNotMatch(html, /Browse files|Browse folder/);
});
