'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseApacheHtaccessConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/apachehtaccess');
const { ApacheHtaccessViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleHtaccess = fs.readFileSync(path.join(__dirname, '..', 'samples', '.htaccess'), 'utf8');
const sampleSsl = fs.readFileSync(path.join(__dirname, '..', 'samples', 'httpd-ssl.conf'), 'utf8');

describe('Apache & .htaccess Auditor parser and security checks', () => {
  it('parses sample .htaccess with blocks, directives and findings', () => {
    const parsed = parseApacheHtaccessConfig(sampleHtaccess, '.htaccess');
    assert.equal(parsed.meta.format, 'Apache .htaccess');
    assert.equal(parsed.stats.blockCount, 2);
    assert.ok(parsed.stats.directiveCount >= 7);
    assert.ok(parsed.stats.findingErrors >= 2);
    assert.ok(parsed.stats.findingWarnings >= 4);
  });

  it('flags Options +Indexes, ServerSignature On, wildcard CORS, open redirect, display_errors and hardcoded user path', () => {
    const parsed = parseApacheHtaccessConfig(sampleHtaccess, '.htaccess');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('apache-options-indexes'));
    assert.ok(rules.has('apache-server-signature-on'));
    assert.ok(rules.has('apache-cors-wildcard'));
    assert.ok(rules.has('apache-rewrite-open-redirect'));
    assert.ok(rules.has('apache-risky-php-flag'));
    assert.ok(rules.has('apache-hardcoded-user-path'));
  });

  it('parses sample httpd-ssl.conf and flags ServerTokens Full, TraceEnable On, ProxyRequests On, weak TLS/cipher, cleartext ProxyPass and AllowOverride All', () => {
    const parsed = parseApacheHtaccessConfig(sampleSsl, 'httpd-ssl.conf');
    assert.equal(parsed.meta.format, 'Apache SSL Config');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('apache-server-tokens-verbose'));
    assert.ok(rules.has('apache-trace-enable'));
    assert.ok(rules.has('apache-open-proxy'));
    assert.ok(rules.has('apache-weak-ssl-protocol'));
    assert.ok(rules.has('apache-weak-ssl-cipher'));
    assert.ok(rules.has('apache-cleartext-proxypass'));
    assert.ok(rules.has('apache-allowoverride-all'));
  });

  it('reports zero findings on hardened httpd-ssl.conf', () => {
    const clean = [
      'ServerTokens Prod',
      'ServerSignature Off',
      'TraceEnable Off',
      'ProxyRequests Off',
      '<VirtualHost *:443>',
      '  ServerName app.example.com',
      '  SSLEngine on',
      '  SSLProtocol -all +TLSv1.2 +TLSv1.3',
      '  SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384',
      '  Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"',
      '  <Directory /var/www/app>',
      '    Options -Indexes',
      '    AllowOverride None',
      '  </Directory>',
      '</VirtualHost>',
    ].join('\n');
    const parsed = parseApacheHtaccessConfig(clean, 'httpd-ssl.conf');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
    assert.equal(parsed.meta.posture, 'Clean');
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseApacheHtaccessConfig(sampleHtaccess, '.htaccess');
    const vm = new ApacheHtaccessViewModel(parsed, '.htaccess', sampleHtaccess.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount <= vm.totalCount());
    const tCount = vm.setFilter({ text: 'display_errors' });
    assert.equal(tCount, 1);
    const page = vm.rows(0, 5);
    assert.ok(page.length >= 1);
    const detail = vm.detail(page[0].index);
    assert.ok(detail && detail.name);
  });

  it('builds Markdown audit, diff, inventory and CSV reports', () => {
    const p1 = parseApacheHtaccessConfig(sampleHtaccess, '.htaccess');
    const p2 = parseApacheHtaccessConfig(sampleSsl, 'httpd-ssl.conf');
    const audit = buildAuditMarkdown([{ fileName: '.htaccess', parsed: p1 }]);
    assert.ok(audit.includes('Apache & .htaccess Security Audit'));
    const diff = buildDiffMarkdown('.htaccess', p1, 'httpd-ssl.conf', p2);
    assert.ok(diff.includes('Apache & .htaccess Config Diff'));
    const invMd = buildInventoryMarkdown(p1, '.htaccess');
    assert.ok(invMd.includes('Apache & .htaccess Inventory'));
    const invCsv = buildInventoryCsv(p1);
    assert.ok(invCsv.startsWith('name,scope,kind,value,security,risk,line\n'));
  });

  it('produces strict CSP in editorHtml', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: '.htaccess', nonce: 'abc123' });
    assert.ok(html.includes("default-src 'none'"));
    assert.ok(csp('vscode-webview://x', 'abc123').includes("script-src 'nonce-abc123'"));
  });
});
