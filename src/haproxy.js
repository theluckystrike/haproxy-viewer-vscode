'use strict';
// Offline HAProxy config parser, topology analyzer, static security auditor and Pro report builders.
// Zero HAProxy binary, shell, network or cloud calls.

const SECTION_RE = /^(global|defaults|frontend|backend|listen|resolvers|peers|mailers|userlist|cache|ring|program|http-errors|fcgi-app)\b(?:\s+([^\s#]+))?(?:\s+([^\s#]+))?/i;

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) return line.slice(0, i);
  }
  return line;
}

function tokenize(str) {
  const out = [];
  let cur = '';
  let quote = '';
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (quote) {
      if (ch === quote) quote = '';
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) { out.push(cur); cur = ''; }
    } else {
      cur += ch;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function maskCreds(str) {
  return String(str || '').replace(/(\bstats\s+auth\s+[^:\s]+:)(\S+)/gi, '$1***')
    .replace(/(\binsecure-password\s+)(\S+)/gi, '$1***');
}

function parseHaproxy(input, fileName = 'haproxy.cfg') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);

  const sections = [];
  const rows = [];
  const routes = [];
  const binds = [];
  const servers = [];
  const findings = [];
  let cur = null;
  let rowIndex = 0;

  let globalSslMinVer = null;
  let hasDefaultsTimeoutClient = false;
  let hasDefaultsTimeoutServer = false;

  const addFinding = (severity, category, rule, line, section, message, rowRef = null) => {
    const f = { severity, category, rule, line, section, message };
    findings.push(f);
    if (rowRef) {
      rowRef.findings.push(f);
      if (severity === 'error') rowRef.errorCount += 1;
      else rowRef.warningCount += 1;
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const clean = stripComment(rawLine).trim();
    if (!clean) continue;

    const secMatch = clean.match(SECTION_RE);
    if (secMatch) {
      const kind = secMatch[1].toLowerCase();
      const name = secMatch[2] || kind;
      const extraAddr = secMatch[3] || '';
      cur = {
        kind,
        name,
        line: lineNo,
        mode: '',
        balance: '',
        binds: [],
        acls: [],
        routes: [],
        servers: [],
        timeouts: {},
        statsUri: null,
        statsAuth: false,
        statsLine: 0,
        directives: 0,
        defaultBackend: '',
      };
      sections.push(cur);
      if (extraAddr && kind === 'listen') {
        cur.binds.push({ address: extraAddr, tls: false, sslMinVer: '', crt: '', line: lineNo, section: `${kind} ${name}` });
      }
      continue;
    }

    if (!cur) {
      cur = {
        kind: 'global',
        name: 'global',
        line: lineNo,
        mode: '',
        balance: '',
        binds: [],
        acls: [],
        routes: [],
        servers: [],
        timeouts: {},
        statsUri: null,
        statsAuth: false,
        statsLine: 0,
        directives: 0,
        defaultBackend: '',
      };
      sections.push(cur);
    }

    const tokens = tokenize(clean);
    if (!tokens.length) continue;
    const directive = tokens[0].toLowerCase();
    const rest = tokens.slice(1).join(' ');
    const secLabel = cur.name && cur.name !== cur.kind ? `${cur.kind} ${cur.name}` : cur.kind;
    cur.directives += 1;

    rowIndex += 1;
    const row = {
      index: rowIndex,
      line: lineNo,
      sectionKind: cur.kind,
      sectionName: cur.name,
      section: secLabel,
      directive,
      value: maskCreds(rest),
      category: 'directive',
      badge: '',
      raw: maskCreds(rawLine.trim()),
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: [
        { key: 'Section', value: secLabel },
        { key: 'Directive', value: directive },
        { key: 'Value', value: maskCreds(rest) || '-' },
        { key: 'Line', value: String(lineNo) },
      ],
    };

    if (directive === 'mode' && tokens[1]) {
      cur.mode = tokens[1].toLowerCase();
      row.category = 'config';
    } else if (directive === 'balance' && tokens[1]) {
      cur.balance = tokens[1].toLowerCase();
      row.category = 'config';
    } else if (directive === 'timeout' && tokens[1] && tokens[2]) {
      const tKind = tokens[1].toLowerCase();
      const tVal = tokens[2];
      cur.timeouts[tKind] = tVal;
      row.category = 'timeout';
      if (cur.kind === 'defaults') {
        if (tKind === 'client') hasDefaultsTimeoutClient = true;
        if (tKind === 'server') hasDefaultsTimeoutServer = true;
      }
    } else if (directive === 'ssl-default-bind-options' || directive === 'ssl-default-server-options') {
      row.category = 'tls';
      const minIdx = tokens.findIndex((t) => t.toLowerCase() === 'ssl-min-ver');
      if (minIdx >= 0 && tokens[minIdx + 1]) {
        const ver = tokens[minIdx + 1];
        if (directive === 'ssl-default-bind-options') globalSslMinVer = ver;
        if (/^TLSv1\.[01]$/i.test(ver) || /^SSLv/i.test(ver)) {
          addFinding('error', 'TLS', 'weak-tls-min-ver', lineNo, secLabel, `${directive} allows weak protocol ${ver}; set ssl-min-ver TLSv1.2 or TLSv1.3.`, row);
        }
      }
    } else if (directive === 'bind') {
      row.category = 'tls';
      const addr = tokens[1] || '';
      const lowerTokens = tokens.map((t) => t.toLowerCase());
      const hasSsl = lowerTokens.includes('ssl') || lowerTokens.includes('crt');
      const crtIdx = lowerTokens.indexOf('crt');
      const crt = crtIdx >= 0 && tokens[crtIdx + 1] ? tokens[crtIdx + 1] : '';
      const minIdx = lowerTokens.indexOf('ssl-min-ver');
      const sslMinVer = minIdx >= 0 && tokens[minIdx + 1] ? tokens[minIdx + 1] : '';
      const hasVerifyNone = lowerTokens.includes('verify') && lowerTokens[lowerTokens.indexOf('verify') + 1] === 'none';
      const bindObj = {
        index: rowIndex,
        line: lineNo,
        section: secLabel,
        address: addr,
        tls: hasSsl,
        crt,
        sslMinVer: sslMinVer || (hasSsl && globalSslMinVer ? `${globalSslMinVer} (global)` : ''),
        options: tokens.slice(2).join(' '),
      };
      cur.binds.push(bindObj);
      binds.push(bindObj);
      row.badge = hasSsl ? 'TLS' : 'PLAIN';
      row.attrs.push({ key: 'Bind Address', value: addr }, { key: 'TLS', value: hasSsl ? 'yes' : 'no' });
      if (crt) row.attrs.push({ key: 'Certificate', value: crt });
      if (sslMinVer) row.attrs.push({ key: 'ssl-min-ver', value: sslMinVer });
      if (hasSsl) {
        if (sslMinVer && (/^TLSv1\.[01]$/i.test(sslMinVer) || /^SSLv/i.test(sslMinVer))) {
          addFinding('error', 'TLS', 'weak-tls-min-ver', lineNo, secLabel, `TLS bind ${addr} sets weak ssl-min-ver ${sslMinVer}; require TLSv1.2 or TLSv1.3.`, row);
        } else if (!sslMinVer && !globalSslMinVer) {
          addFinding('warning', 'TLS', 'missing-tls-min-ver', lineNo, secLabel, `TLS bind ${addr} has no ssl-min-ver and no global ssl-default-bind-options ssl-min-ver.`, row);
        }
      }
      if (hasVerifyNone && hasSsl && lowerTokens.includes('ca-file')) {
        addFinding('warning', 'TLS', 'tls-verify-none', lineNo, secLabel, `Bind ${addr} specifies ca-file with verify none.`, row);
      }
    } else if (directive === 'acl') {
      row.category = 'acl';
      const aclName = tokens[1] || '';
      const criterion = tokens.slice(2).join(' ');
      cur.acls.push({ name: aclName, criterion, line: lineNo });
      routes.push({
        index: rowIndex,
        line: lineNo,
        section: secLabel,
        type: 'acl',
        name: aclName,
        target: '-',
        condition: criterion,
      });
      row.badge = 'ACL';
      row.attrs.push({ key: 'ACL Name', value: aclName }, { key: 'Matcher', value: criterion });
    } else if (directive === 'use_backend' || directive === 'default_backend') {
      row.category = 'route';
      const backend = tokens[1] || '';
      const cond = directive === 'use_backend' ? tokens.slice(2).join(' ') : '(default)';
      if (directive === 'default_backend') cur.defaultBackend = backend;
      cur.routes.push({ type: directive, backend, condition: cond, line: lineNo });
      routes.push({
        index: rowIndex,
        line: lineNo,
        section: secLabel,
        type: directive,
        name: directive === 'use_backend' ? 'route' : 'default',
        target: backend,
        condition: cond,
      });
      row.badge = 'ROUTE';
      row.attrs.push({ key: 'Target Backend', value: backend }, { key: 'Condition', value: cond });
    } else if (directive === 'server' || directive === 'server-template') {
      row.category = 'server';
      const srvName = tokens[1] || '';
      const srvAddr = directive === 'server-template' ? (tokens[3] || tokens[2] || '') : (tokens[2] || '');
      const lowerTokens = tokens.map((t) => t.toLowerCase());
      const hasCheck = lowerTokens.includes('check');
      const hasSsl = lowerTokens.includes('ssl');
      const verifyIdx = lowerTokens.indexOf('verify');
      const verifyMode = verifyIdx >= 0 && tokens[verifyIdx + 1] ? tokens[verifyIdx + 1].toLowerCase() : '';
      const weightIdx = lowerTokens.indexOf('weight');
      const weight = weightIdx >= 0 && tokens[weightIdx + 1] ? tokens[weightIdx + 1] : '1';
      const isBackup = lowerTokens.includes('backup');
      const srvObj = {
        index: rowIndex,
        line: lineNo,
        section: secLabel,
        name: srvName,
        address: srvAddr,
        check: hasCheck,
        tls: hasSsl,
        verify: verifyMode || (hasSsl ? 'default' : '-'),
        weight,
        backup: isBackup,
        options: tokens.slice(3).join(' '),
      };
      cur.servers.push(srvObj);
      servers.push(srvObj);
      row.badge = hasSsl ? (verifyMode === 'none' ? 'VERIFY-NONE' : 'TLS-SRV') : (hasCheck ? 'CHECK' : 'SRV');
      row.attrs.push(
        { key: 'Server', value: srvName },
        { key: 'Address', value: srvAddr },
        { key: 'Health Check', value: hasCheck ? 'enabled' : 'disabled' },
        { key: 'TLS', value: hasSsl ? `yes (verify ${verifyMode || 'default'})` : 'no' },
        { key: 'Weight', value: weight },
      );
      if (hasSsl && verifyMode === 'none') {
        addFinding('error', 'TLS', 'tls-verify-none', lineNo, secLabel, `Server ${srvName} (${srvAddr}) uses ssl with verify none; backend certificate verification is disabled.`, row);
      }
      if (!hasCheck) {
        addFinding('warning', 'Reliability', 'missing-health-check', lineNo, secLabel, `Server ${srvName} (${srvAddr}) has no health check (check keyword).`, row);
      }
    } else if (directive === 'stats') {
      row.category = 'stats';
      const sub = (tokens[1] || '').toLowerCase();
      if (sub === 'uri') {
        cur.statsUri = tokens[2] || '/';
        cur.statsLine = lineNo;
        row.badge = 'STATS';
      } else if (sub === 'auth') {
        cur.statsAuth = true;
        row.badge = 'AUTH';
        addFinding('warning', 'Secrets', 'plaintext-credentials', lineNo, secLabel, 'Plaintext credentials found in stats auth directive; prefer environment variable or restricted admin socket.', row);
      }
    } else if (directive === 'user' && cur.kind === 'userlist') {
      row.category = 'auth';
      if (tokens.some((t) => t.toLowerCase() === 'insecure-password')) {
        row.badge = 'SECRET';
        addFinding('error', 'Secrets', 'plaintext-credentials', lineNo, secLabel, `Userlist entry "${tokens[1] || ''}" uses insecure-password (plaintext credential).`, row);
      }
    } else if (directive === 'http-request' && /auth/i.test(rest) && /password/i.test(rest)) {
      row.category = 'auth';
      addFinding('warning', 'Secrets', 'plaintext-credentials', lineNo, secLabel, 'Inline credential detected in http-request auth directive.', row);
    }

    rows.push(row);
  }

  // Post-parse section checks: missing timeouts, unauthenticated stats, unresolved backends
  const backendNames = new Set(sections.filter((s) => s.kind === 'backend' || s.kind === 'listen').map((s) => s.name));
  for (const s of sections) {
    const secLabel = s.name && s.name !== s.kind ? `${s.kind} ${s.name}` : s.kind;
    if (s.statsUri && !s.statsAuth) {
      addFinding('error', 'Exposure', 'unauthenticated-stats', s.statsLine || s.line, secLabel, `Exposed stats uri "${s.statsUri}" without stats auth protection.`);
    }
    if ((s.kind === 'frontend' || s.kind === 'listen') && !s.timeouts.client && !hasDefaultsTimeoutClient) {
      addFinding('warning', 'Reliability', 'missing-timeout-client', s.line, secLabel, `Section "${secLabel}" has no timeout client (and none set in defaults).`);
    }
    if ((s.kind === 'backend' || s.kind === 'listen') && !s.timeouts.server && !hasDefaultsTimeoutServer) {
      addFinding('warning', 'Reliability', 'missing-timeout-server', s.line, secLabel, `Section "${secLabel}" has no timeout server (and none set in defaults).`);
    }
    for (const r of s.routes) {
      if (r.backend && !r.backend.includes('%[') && !backendNames.has(r.backend)) {
        addFinding('warning', 'Routing', 'undefined-backend', r.line, secLabel, `Route targets backend "${r.backend}" which is not defined in this file.`);
      }
    }
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    title: fileName,
    totalLines: lines.length,
    sections,
    rows,
    routes,
    binds,
    servers,
    findings,
    stats: {
      sectionCount: sections.length,
      frontendCount: sections.filter((s) => s.kind === 'frontend').length,
      backendCount: sections.filter((s) => s.kind === 'backend').length,
      listenCount: sections.filter((s) => s.kind === 'listen').length,
      directiveCount: rows.length,
      aclCount: routes.filter((r) => r.type === 'acl').length,
      routeCount: routes.filter((r) => r.type !== 'acl').length,
      bindCount: binds.length,
      tlsBindCount: binds.filter((b) => b.tls).length,
      serverCount: servers.length,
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
  const lines = ['# HAProxy Security, TLS & Timeout Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files audited:** ${entries.length}`);
  lines.push(`- **Total errors:** ${totalErrors}`);
  lines.push(`- **Total warnings:** ${totalWarnings}`);
  lines.push('');
  for (const { fileName, parsed } of entries) {
    const st = parsed.stats;
    lines.push(`## ${fileName}`);
    lines.push(`- Sections: ${st.sectionCount} (${st.frontendCount} frontends, ${st.backendCount} backends, ${st.listenCount} listen)`);
    lines.push(`- Binds: ${st.bindCount} (${st.tlsBindCount} TLS) | Servers: ${st.serverCount} | ACLs: ${st.aclCount} | Routes: ${st.routeCount}`);
    lines.push('');
    if (!parsed.findings.length) {
      lines.push('No static security or timeout findings.');
      lines.push('');
    } else {
      lines.push('| Severity | Category | Rule | Line | Section | Finding |');
      lines.push('| --- | --- | --- | ---: | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.section}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [`# HAProxy Config Diff: ${leftName} vs ${rightName}`, ''];
  lines.push('## Summary');
  lines.push('| Metric | Baseline | Target | Delta |');
  lines.push('| --- | ---: | ---: | ---: |');
  const metrics = [
    ['Sections', left.stats.sectionCount, right.stats.sectionCount],
    ['Frontends', left.stats.frontendCount, right.stats.frontendCount],
    ['Backends', left.stats.backendCount, right.stats.backendCount],
    ['Binds', left.stats.bindCount, right.stats.bindCount],
    ['Servers', left.stats.serverCount, right.stats.serverCount],
    ['ACLs', left.stats.aclCount, right.stats.aclCount],
    ['Errors', left.stats.findingErrors, right.stats.findingErrors],
    ['Warnings', left.stats.findingWarnings, right.stats.findingWarnings],
  ];
  for (const [label, a, b] of metrics) {
    const d = b - a;
    lines.push(`| ${label} | ${a} | ${b} | ${d > 0 ? `+${d}` : d} |`);
  }
  lines.push('');

  const leftSecs = new Set(left.sections.map((s) => `${s.kind} ${s.name}`));
  const rightSecs = new Set(right.sections.map((s) => `${s.kind} ${s.name}`));
  const addedSecs = [...rightSecs].filter((x) => !leftSecs.has(x));
  const removedSecs = [...leftSecs].filter((x) => !rightSecs.has(x));

  lines.push('## Section Changes');
  if (!addedSecs.length && !removedSecs.length) {
    lines.push('No added or removed sections.');
  } else {
    for (const s of addedSecs) lines.push(`- **Added:** \`${s}\``);
    for (const s of removedSecs) lines.push(`- **Removed:** \`${s}\``);
  }
  lines.push('');

  const leftSrvs = new Set(left.servers.map((s) => `${s.section}:${s.name}=${s.address}`));
  const rightSrvs = new Set(right.servers.map((s) => `${s.section}:${s.name}=${s.address}`));
  const addedSrvs = [...rightSrvs].filter((x) => !leftSrvs.has(x));
  const removedSrvs = [...leftSrvs].filter((x) => !rightSrvs.has(x));

  lines.push('## Backend Server Changes');
  if (!addedSrvs.length && !removedSrvs.length) {
    lines.push('No backend server changes.');
  } else {
    for (const s of addedSrvs) lines.push(`- **Added:** \`${s}\``);
    for (const s of removedSrvs) lines.push(`- **Removed:** \`${s}\``);
  }
  lines.push('');

  const leftF = new Set(left.findings.map((f) => `${f.rule}|${f.section}|${f.message}`));
  const rightF = new Set(right.findings.map((f) => `${f.rule}|${f.section}|${f.message}`));
  const newF = [...rightF].filter((x) => !leftF.has(x));
  const fixedF = [...leftF].filter((x) => !rightF.has(x));

  lines.push('## Security Finding Changes');
  if (!newF.length && !fixedF.length) {
    lines.push('No security finding changes.');
  } else {
    for (const f of newF) lines.push(`- **New:** ${f.replace(/\|/g, ' — ')}`);
    for (const f of fixedF) lines.push(`- **Resolved:** ${f.replace(/\|/g, ' — ')}`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildTopologyMermaid(parsed) {
  const safeId = (s) => 'n_' + String(s || 'x').replace(/[^a-zA-Z0-9_]/g, '_');
  const lines = ['flowchart LR'];
  for (const s of parsed.sections) {
    if (s.kind === 'frontend' || s.kind === 'listen') {
      const fid = safeId(`${s.kind}_${s.name}`);
      const bStr = s.binds.map((b) => b.address).join(', ') || s.mode || s.kind;
      lines.push(`  ${fid}["${s.kind}: ${s.name} (${bStr})"]`);
      for (const r of s.routes) {
        const bid = safeId(`backend_${r.backend}`);
        const label = r.condition && r.condition !== '(default)' ? r.condition.replace(/"/g, "'") : 'default';
        lines.push(`  ${fid} -->|"${label}"| ${bid}`);
      }
    }
    if (s.kind === 'backend' || s.kind === 'listen') {
      const bid = safeId(`${s.kind === 'listen' ? 'listen' : 'backend'}_${s.name}`);
      if (s.kind === 'backend') {
        lines.push(`  ${bid}["backend: ${s.name} (${s.balance || 'default'})"]`);
      }
      for (const srv of s.servers) {
        const sid = safeId(`srv_${s.name}_${srv.name}`);
        lines.push(`  ${sid}["${srv.name}: ${srv.address}"]`);
        lines.push(`  ${bid} --> ${sid}`);
      }
    }
  }
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = 'kind,section,name,target,tls,verify,check,detail,line';
  const out = [header];
  for (const b of parsed.binds) {
    out.push(['bind', b.section, b.address, b.crt || '-', b.tls ? 'yes' : 'no', b.sslMinVer || '-', '-', b.options, b.line].map(csvCell).join(','));
  }
  for (const r of parsed.routes) {
    out.push([r.type, r.section, r.name, r.target, '-', '-', '-', r.condition, r.line].map(csvCell).join(','));
  }
  for (const s of parsed.servers) {
    out.push(['server', s.section, s.name, s.address, s.tls ? 'yes' : 'no', s.verify, s.check ? 'yes' : 'no', s.options, s.line].map(csvCell).join(','));
  }
  return out.join('\n') + '\n';
}

function buildTopologySummaryMarkdown(parsed, fileName) {
  const lines = [`# HAProxy Topology & Inventory: ${fileName}`, ''];
  lines.push('## Routing Diagram');
  lines.push('');
  lines.push('```mermaid');
  lines.push(buildTopologyMermaid(parsed));
  lines.push('```');
  lines.push('');
  lines.push('## Sections');
  lines.push('| Kind | Name | Mode | Binds | ACLs | Routes | Servers |');
  lines.push('| --- | --- | --- | ---: | ---: | ---: | ---: |');
  for (const s of parsed.sections) {
    lines.push(`| ${s.kind} | \`${s.name}\` | ${s.mode || '-'} | ${s.binds.length} | ${s.acls.length} | ${s.routes.length} | ${s.servers.length} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseHaproxy,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildTopologyMermaid,
  buildInventoryCsv,
  buildTopologySummaryMarkdown,
};
