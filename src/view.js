'use strict';
// View model for HAProxy Config Inspector: pagination, filtering by category/text, routes, servers and findings.

class HaproxyViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', kind: '' };
    this.filtered = parsed.rows.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      title: p.title,
      totalLines: p.totalLines,
      sectionCount: s.sectionCount,
      frontendCount: s.frontendCount,
      backendCount: s.backendCount,
      listenCount: s.listenCount,
      directiveCount: s.directiveCount,
      aclCount: s.aclCount,
      routeCount: s.routeCount,
      bindCount: s.bindCount,
      tlsBindCount: s.tlsBindCount,
      serverCount: s.serverCount,
      findingErrors: s.findingErrors,
      findingWarnings: s.findingWarnings,
      sections: p.sections,
      routes: p.routes,
      binds: p.binds,
      servers: p.servers,
      findings: p.findings,
    };
  }

  totalCount() {
    return this.parsed.rows.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const kind = f && typeof f.kind === 'string' ? f.kind.trim() : '';
    this.filter = { text, kind };
    this.filtered = this.parsed.rows.filter((r) => {
      if (kind === 'frontend' && r.sectionKind !== 'frontend') return false;
      if (kind === 'backend' && r.sectionKind !== 'backend') return false;
      if (kind === 'acl' && r.category !== 'acl' && r.category !== 'route') return false;
      if (kind === 'server' && r.category !== 'server') return false;
      if (kind === 'tls' && r.category !== 'tls' && !/ssl|tls|verify/i.test(r.raw)) return false;
      if (kind === 'findings' && !r.errorCount && !r.warningCount) return false;
      if (text) {
        const hay = `${r.section} ${r.directive} ${r.value} ${r.badge} ${r.raw}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((r) => ({
      index: r.index,
      line: r.line,
      sectionKind: r.sectionKind,
      sectionName: r.sectionName,
      section: r.section,
      directive: r.directive,
      value: r.value,
      category: r.category,
      badge: r.badge,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
    }));
  }

  detail(index) {
    const r = this.parsed.rows.find((x) => x.index === index) || this.parsed.rows[0] || null;
    if (!r) return null;
    return {
      index: r.index,
      line: r.line,
      section: r.section,
      directive: r.directive,
      value: r.value,
      badge: r.badge,
      raw: r.raw,
      findings: r.findings,
      attrs: r.attrs,
    };
  }
}

module.exports = { HaproxyViewModel };
