'use strict';
// Offline static parser and security/hygiene auditor for .htaccess, httpd.conf, apache2.conf, httpd-vhosts.conf, httpd-ssl.conf and apache.conf.

const WEAK_SSL_PROTO_RE = /(?:^|\s)\+?(SSLv2|SSLv3|TLSv1(\.0|\.1)?)(?:\s|$)/i;
const WEAK_CIPHER_RE = /\b(RC4|MD5|DES|3DES|NULL|EXPORT|aNULL|eNULL)\b/i;
const ABS_USER_PATH_RE = /(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/;
const RISKY_PHP_FLAGS = new Set(['display_errors', 'display_startup_errors', 'allow_url_include', 'register_globals', 'expose_php']);

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower === '.htaccess') return 'Apache .htaccess';
  if (lower === 'httpd-ssl.conf') return 'Apache SSL Config';
  if (lower === 'httpd-vhosts.conf') return 'Apache VirtualHost Config';
  if (lower === 'apache2.conf' || lower === 'httpd.conf' || lower === 'apache.conf') return 'Apache Server Config';
  if (/<VirtualHost/i.test(text)) return 'Apache VirtualHost Config';
  return 'Apache Config';
}

function classifyDirective(name) {
  const d = name.toLowerCase();
  if (d.startsWith('ssl')) return 'tls';
  if (d.startsWith('header') || d === 'requestheader') return 'header';
  if (d.startsWith('rewrite') || d === 'redirect' || d === 'redirectmatch') return 'rewrite';
  if (d.startsWith('proxy') || d === 'balancermember') return 'proxy';
  if (d.startsWith('php_')) return 'php';
  return 'directive';
}

function parseApacheHtaccessConfig(input, fileName = '.htaccess') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const format = detectFormat(fileName, text);
  const lines = text.split(/\r?\n/);

  const findings = [];
  const hygieneItems = [];
  const rows = [];
  const blocks = [];
  const specialRules = [];
  const stack = [];
  let rowIdx = 0;

  function addFinding(severity, category, rule, target, message, line) {
    const f = { severity, category, rule, target, message, line: line || 1 };
    findings.push(f);
    hygieneItems.push({ target, check: rule, status: severity, detail: message, line: line || 1 });
    return f;
  }

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Closing block tag: </Directory>
    const closeMatch = trimmed.match(/^<\/([A-Za-z][A-Za-z0-9_-]*)\s*>$/);
    if (closeMatch) {
      if (stack.length) {
        const blk = stack.pop();
        blk.endLine = lineNo;
      }
      continue;
    }

    // Opening block tag: <VirtualHost *:443>
    const openMatch = trimmed.match(/^<([A-Za-z][A-Za-z0-9_-]*)(?:\s+([^>]*))?\s*>$/);
    if (openMatch) {
      const blk = {
        tag: openMatch[1],
        arg: (openMatch[2] || '').trim() || '*',
        startLine: lineNo,
        endLine: lineNo,
        directiveCount: 0,
      };
      blocks.push(blk);
      stack.push(blk);
      continue;
    }

    const dirMatch = trimmed.match(/^([A-Za-z][A-Za-z0-9_.-]*)(?:\s+(.*))?$/);
    if (!dirMatch) continue;

    const directive = dirMatch[1];
    const arg = (dirMatch[2] || '').trim();
    const dLower = directive.toLowerCase();
    const kind = classifyDirective(directive);
    const scope = stack.length ? stack.map((b) => `<${b.tag} ${b.arg}>`).join(' / ') : '(top-level)';
    if (stack.length) stack[stack.length - 1].directiveCount += 1;

    const itemFindings = [];

    // 1. Directory listing: Options +Indexes or Options Indexes
    if (dLower === 'options') {
      const toks = arg.split(/\s+/);
      if (toks.some((t) => /^\+?indexes$/i.test(t))) {
        itemFindings.push(addFinding(
          'error',
          'Exposure',
          'apache-options-indexes',
          `${scope} -> Options`,
          'Options Indexes enables directory listing and exposes files when no index page exists.',
          lineNo,
        ));
      }
    }

    // 2. AllowOverride All
    if (dLower === 'allowoverride' && /\ball\b/i.test(arg)) {
      itemFindings.push(addFinding(
        'warning',
        'Hardening',
        'apache-allowoverride-all',
        `${scope} -> AllowOverride`,
        'AllowOverride All lets any .htaccess override server security rules and adds per-request filesystem overhead.',
        lineNo,
      ));
    }

    // 3. ServerTokens Full / OS / Minor
    if (dLower === 'servertokens' && /^(full|os|minor|minimal|major)$/i.test(arg)) {
      itemFindings.push(addFinding(
        'warning',
        'Information Disclosure',
        'apache-server-tokens-verbose',
        `${scope} -> ServerTokens`,
        `ServerTokens ${arg} leaks Apache and OS version banners; set ServerTokens Prod.`,
        lineNo,
      ));
    }

    // 4. ServerSignature On / EMail
    if (dLower === 'serversignature' && /^(on|email)$/i.test(arg)) {
      itemFindings.push(addFinding(
        'warning',
        'Information Disclosure',
        'apache-server-signature-on',
        `${scope} -> ServerSignature`,
        `ServerSignature ${arg} prints server version footers on error pages; set ServerSignature Off.`,
        lineNo,
      ));
    }

    // 5. TraceEnable On (XST)
    if (dLower === 'traceenable' && /^(on|extended)$/i.test(arg)) {
      itemFindings.push(addFinding(
        'error',
        'HTTP Methods',
        'apache-trace-enable',
        `${scope} -> TraceEnable`,
        'TraceEnable On exposes HTTP TRACE and enables Cross-Site Tracing (XST) attacks.',
        lineNo,
      ));
    }

    // 6. ProxyRequests On (Open Forward Proxy / SSRF)
    if (dLower === 'proxyrequests' && /^on$/i.test(arg)) {
      itemFindings.push(addFinding(
        'error',
        'Proxy',
        'apache-open-proxy',
        `${scope} -> ProxyRequests`,
        'ProxyRequests On turns Apache into an open forward proxy; keep ProxyRequests Off for reverse proxies.',
        lineNo,
      ));
    }

    // 7. Weak SSLProtocol
    if (dLower === 'sslprotocol') {
      const hasAll = /(?:^|\s)\+?all(?:\s|$)/i.test(arg);
      const missingTls10Disable = hasAll && (!/-tlsv1(\s|$)/i.test(arg) || !/-tlsv1\.1/i.test(arg));
      if (WEAK_SSL_PROTO_RE.test(arg) || missingTls10Disable) {
        itemFindings.push(addFinding(
          'error',
          'TLS',
          'apache-weak-ssl-protocol',
          `${scope} -> SSLProtocol`,
          `Legacy TLS/SSL protocol allowed (${arg}); restrict to TLSv1.2 and TLSv1.3.`,
          lineNo,
        ));
      }
    }

    // 8. Weak SSLCipherSuite
    if (dLower === 'sslciphersuite' && WEAK_CIPHER_RE.test(arg)) {
      // ignore negated ciphers like !RC4 or !MD5
      const unnegated = arg.split(':').filter((part) => part && !part.startsWith('!') && !part.startsWith('-'));
      if (unnegated.some((part) => WEAK_CIPHER_RE.test(part))) {
        itemFindings.push(addFinding(
          'error',
          'TLS',
          'apache-weak-ssl-cipher',
          `${scope} -> SSLCipherSuite`,
          'Weak or deprecated cipher family enabled in SSLCipherSuite.',
          lineNo,
        ));
      }
    }

    // 9. Wildcard CORS Header
    if (dLower === 'header' && /Access-Control-Allow-Origin\s+["']?\*["']?/i.test(arg)) {
      itemFindings.push(addFinding(
        'warning',
        'Headers',
        'apache-cors-wildcard',
        `${scope} -> Header`,
        'Wildcard Access-Control-Allow-Origin "*" allows any origin to read responses.',
        lineNo,
      ));
    }

    // 10. Cleartext ProxyPass http:// to non-loopback host
    if ((dLower === 'proxypass' || dLower === 'proxypassmatch') && /http:\/\/(?!(127\.0\.0\.1|localhost|\[::1\]))/i.test(arg)) {
      itemFindings.push(addFinding(
        'warning',
        'Proxy',
        'apache-cleartext-proxypass',
        `${scope} -> ${directive}`,
        'ProxyPass forwards traffic over cleartext http:// to a remote upstream host.',
        lineNo,
      ));
    }

    // 11. Risky php_flag / php_value directives in .htaccess
    if (dLower === 'php_flag' || dLower === 'php_value' || dLower === 'php_admin_flag') {
      const m = arg.match(/^([A-Za-z0-9_.-]+)\s+(on|1|true)$/i);
      if (m && RISKY_PHP_FLAGS.has(m[1].toLowerCase())) {
        itemFindings.push(addFinding(
          'error',
          'PHP',
          'apache-risky-php-flag',
          `${scope} -> ${directive} ${m[1]}`,
          `Risky PHP setting "${m[1]} on" leaks stack traces or enables remote file inclusion.`,
          lineNo,
        ));
      }
    }

    // 12. Open Redirect in RewriteRule
    if (dLower === 'rewriterule' && /%\{QUERY_STRING\}/i.test(arg) && /\[[^\]]*\bR(=30[1278])?\b/i.test(arg)) {
      itemFindings.push(addFinding(
        'warning',
        'Rewrites',
        'apache-rewrite-open-redirect',
        `${scope} -> RewriteRule`,
        'RewriteRule redirects using raw QUERY_STRING input; validate target host to prevent open redirects.',
        lineNo,
      ));
    }

    // 13. Hardcoded local user path
    if (ABS_USER_PATH_RE.test(arg)) {
      itemFindings.push(addFinding(
        'warning',
        'Portability',
        'apache-hardcoded-user-path',
        `${scope} -> ${directive}`,
        'Hardcoded local user directory path breaks server deployment portability.',
        lineNo,
      ));
    }

    if (kind === 'header' || kind === 'rewrite' || kind === 'proxy' || kind === 'tls') {
      specialRules.push({ directive, scope, arg: arg || '-', kind, line: lineNo });
    }

    const errCount = itemFindings.filter((f) => f.severity === 'error').length;
    const warnCount = itemFindings.filter((f) => f.severity === 'warning').length;
    const shortArg = arg.length > 90 ? `${arg.slice(0, 87)}...` : (arg || '(none)');

    rows.push({
      index: rowIdx++,
      line: lineNo,
      name: directive,
      scope,
      kind,
      value: shortArg,
      security: errCount > 0 ? 'high-risk' : (warnCount > 0 ? 'review' : 'ok'),
      badge: kind,
      risk: errCount > 0 ? `${errCount} error(s)` : (warnCount > 0 ? `${warnCount} warning(s)` : 'ok'),
      errorCount: errCount,
      warningCount: warnCount,
      raw,
      findings: itemFindings,
      attrs: [
        { key: 'Directive', value: directive },
        { key: 'Scope', value: scope },
        { key: 'Category', value: kind },
        { key: 'Line', value: String(lineNo) },
        { key: 'Arguments', value: arg || '(none)' },
      ],
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format,
      posture: findingErrors > 0 ? 'Hardening Required' : (findingWarnings > 0 ? 'Review Needed' : 'Clean'),
    },
    totalLines: lines.length,
    rows,
    blocks,
    specialRules,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      blockCount: blocks.length,
      directiveCount: rows.length,
      specialCount: specialRules.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const out = ['# Apache & .htaccess Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const { parsed } of entries) {
    totalErrors += parsed.stats.findingErrors;
    totalWarnings += parsed.stats.findingWarnings;
  }
  out.push(`- **Files audited:** ${entries.length}`);
  out.push(`- **Errors:** ${totalErrors}`);
  out.push(`- **Warnings:** ${totalWarnings}`);
  out.push('');

  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName} (${parsed.meta.format})`);
    out.push('');
    out.push(`- Blocks: ${parsed.stats.blockCount}, Directives: ${parsed.stats.directiveCount}, Headers/Rewrites/TLS: ${parsed.stats.specialCount}`);
    out.push(`- Findings: ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`);
    out.push('');
    if (parsed.findings.length) {
      out.push('| Severity | Category | Rule | Target | Line | Finding |');
      out.push('| --- | --- | --- | --- | ---: | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | \`${f.target}\` | ${f.line} | ${f.message} |`);
      }
      out.push('');
    } else {
      out.push('No security or hygiene findings.');
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const out = [
    '# Apache & .htaccess Config Diff',
    '',
    `- **Baseline:** \`${leftName}\` (${leftParsed.meta.format})`,
    `- **Target:** \`${rightName}\` (${rightParsed.meta.format})`,
    '',
    '| Metric | Baseline | Target |',
    '| --- | ---: | ---: |',
    `| Blocks | ${leftParsed.stats.blockCount} | ${rightParsed.stats.blockCount} |`,
    `| Directives | ${leftParsed.stats.directiveCount} | ${rightParsed.stats.directiveCount} |`,
    `| Headers/Rewrites/TLS | ${leftParsed.stats.specialCount} | ${rightParsed.stats.specialCount} |`,
    `| Errors | ${leftParsed.stats.findingErrors} | ${rightParsed.stats.findingErrors} |`,
    `| Warnings | ${leftParsed.stats.findingWarnings} | ${rightParsed.stats.findingWarnings} |`,
    '',
  ];

  const leftMap = new Map(leftParsed.rows.map((r) => [`${r.scope} ${r.name}`, r.value]));
  const rightMap = new Map(rightParsed.rows.map((r) => [`${r.scope} ${r.name}`, r.value]));
  const keys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  const diffs = keys.filter((k) => leftMap.get(k) !== rightMap.get(k));

  out.push('## Changed Directives');
  out.push('');
  if (diffs.length) {
    out.push('| Directive | Baseline | Target |');
    out.push('| --- | --- | --- |');
    for (const k of diffs) {
      out.push(`| \`${k}\` | \`${leftMap.get(k) || '(absent)'}\` | \`${rightMap.get(k) || '(absent)'}\` |`);
    }
  } else {
    out.push('No directive differences detected.');
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Apache & .htaccess Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Blocks: ${parsed.stats.blockCount}`,
    `- Directives: ${parsed.stats.directiveCount}`,
    `- Findings: ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`,
    '',
    '| Directive | Scope | Category | Arguments | Posture | Status | Line |',
    '| --- | --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | \`${r.scope}\` | \`${r.kind}\` | \`${r.value}\` | \`${r.security}\` | ${r.risk} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseApacheHtaccessConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
