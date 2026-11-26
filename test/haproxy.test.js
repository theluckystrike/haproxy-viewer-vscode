'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseHaproxy,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildTopologyMermaid,
  buildInventoryCsv,
  buildTopologySummaryMarkdown,
} = require('../src/haproxy');
const { HaproxyViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses sample haproxy.cfg with weak TLS, verify none, missing timeouts, unauthenticated stats and plaintext credentials', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'haproxy.cfg'));
  const parsed = parseHaproxy(buf, 'haproxy.cfg');
  assert.equal(parsed.stats.frontendCount, 1);
  assert.equal(parsed.stats.backendCount, 2);
  assert.equal(parsed.stats.listenCount, 1);
  assert.equal(parsed.stats.aclCount, 2);
  assert.equal(parsed.stats.serverCount, 4);
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('weak-tls-min-ver'));
  assert.ok(rules.has('tls-verify-none'));
  assert.ok(rules.has('missing-timeout-client'));
  assert.ok(rules.has('missing-timeout-server'));
  assert.ok(rules.has('unauthenticated-stats'));
  assert.ok(rules.has('plaintext-credentials'));
  assert.ok(rules.has('undefined-backend'));
  // Ensure plaintext password is masked in row output
  assert.ok(!parsed.rows.some((r) => r.raw.includes('example_demo_pass')));
});

test('parses hardened.haproxy.cfg with zero security findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'hardened.haproxy.cfg'));
  const parsed = parseHaproxy(buf, 'hardened.haproxy.cfg');
  assert.equal(parsed.stats.frontendCount, 1);
  assert.equal(parsed.stats.backendCount, 2);
  assert.equal(parsed.stats.tlsBindCount, 1);
  assert.equal(parsed.findings.length, 0);
});

test('HaproxyViewModel filters by section kind, ACL, server, TLS, findings and text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'haproxy.cfg'));
  const parsed = parseHaproxy(buf, 'haproxy.cfg');
  const vm = new HaproxyViewModel(parsed, 'haproxy.cfg', buf.length);
  assert.equal(vm.setFilter({ text: '', kind: 'server' }), 4);
  assert.equal(vm.setFilter({ text: '', kind: 'acl' }), 5);
  assert.ok(vm.setFilter({ text: 'verify none', kind: '' }) >= 1);
  const det = vm.detail(1);
  assert.ok(det && det.section === 'global');
});

test('Pro report builders produce security audit, config diff, Mermaid topology and CSV inventory', () => {
  const baseline = parseHaproxy(fs.readFileSync(path.join(__dirname, '..', 'samples', 'haproxy.cfg')), 'haproxy.cfg');
  const target = parseHaproxy(fs.readFileSync(path.join(__dirname, '..', 'samples', 'hardened.haproxy.cfg')), 'hardened.haproxy.cfg');
  const audit = buildAuditMarkdown([{ fileName: 'haproxy.cfg', parsed: baseline }]);
  assert.match(audit, /HAProxy Security, TLS & Timeout Audit/);
  assert.match(audit, /tls-verify-none/);
  const diff = buildDiffMarkdown('haproxy.cfg', baseline, 'hardened.haproxy.cfg', target);
  assert.match(diff, /Section Changes/);
  assert.match(diff, /Security Finding Changes/);
  const mermaid = buildTopologyMermaid(baseline);
  assert.match(mermaid, /flowchart LR/);
  assert.match(mermaid, /frontend_https_in/);
  const csv = buildInventoryCsv(baseline);
  assert.match(csv, /^kind,section,name,target,tls,verify,check,detail,line/);
  const md = buildTopologySummaryMarkdown(baseline, 'haproxy.cfg');
  assert.match(md, /```mermaid/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'haproxy.cfg', nonce: 'hap123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-hap123'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'hap123'), /unsafe-inline/);
});
