// Audit web code text — handlers, link builders, proxied apps — for the
// shapes behind Host-header injection: absolute URLs built from the Host
// header, reset/invite links from Host, X-Forwarded-Host trust, redirect
// targets from Host, wildcard ALLOWED_HOSTS, blanket trust proxy, Host
// echoed in responses, and self-declared examples.
//
// It reads text with line-scoped regexes — no server runs, no request is
// sent, no URL is fetched. A comment marker or an exempt tag suppresses
// the finding. The README says so plainly: a clean report means "no
// obvious Host-header shape", not "routing is safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/|\/\*|\*)/.test(line) || /hostheadercheck:ignore|intentional|exempt/i.test(line);
const HDR = /(?:headers\.host\b|headers\[\s*['"]host['"]\s*\]|get\(\s*['"]host['"]\s*\)|req\.hostname\b|request\.get_host\(\))/i;

const filtered = (text, lineTest) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (!commentLine(line) && lineTest(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

export const RULES = [
  {
    id: "H001",
    severity: "high",
    title: "Absolute URL built from the Host header",
    test(ctx) {
      const hits = filtered(ctx.text, (line) => HDR.test(line) && /https?:\/\/|\$\{/.test(line));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Build absolute URLs from a configured canonical origin, not the request Host header; Host is attacker-controlled and drives reset links and cache poisoning.",
  },
  {
    id: "H002",
    severity: "high",
    title: "Reset / invite / verify link built from the Host header",
    test(ctx) {
      const hits = filtered(ctx.text, (line) => HDR.test(line) && /reset|forgot|verify|invite|confirm/i.test(line));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use a fixed origin for reset and verification links; a Host-derived link sends the victim's token to an attacker's domain.",
  },
  {
    id: "H003",
    severity: "high",
    title: "X-Forwarded-Host trusted",
    test(ctx) {
      const hits = filtered(ctx.text, (line) => /x-forwarded-host/i.test(line));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Accept X-Forwarded-Host only from a proxy you control, or ignore it and use a configured origin; clients can send it directly.",
  },
  {
    id: "H004",
    severity: "medium",
    title: "Redirect target built from the Host header",
    test(ctx) {
      const hits = filtered(ctx.text, (line) => /redirect/i.test(line) && HDR.test(line));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Redirect to a relative path or a configured origin; a Host-derived target turns Host-header injection into an open redirect.",
  },
  {
    id: "H005",
    severity: "medium",
    title: "Wildcard ALLOWED_HOSTS",
    test(ctx) {
      const hits = filtered(ctx.text, (line) => /(ALLOWED_HOSTS|allowedHosts)[^\n]*["']\*["']/i.test(line));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "List the exact hostnames allowed; '*' accepts any Host header the client supplies.",
  },
  {
    id: "H006",
    severity: "medium",
    title: "Blanket trust proxy enabled",
    test(ctx) {
      const hits = filtered(ctx.text, (line) => /trust\s*proxy[^\n]*\b(true|1)\b/i.test(line));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Limit trust proxy to known proxy addresses; blanket trust lets clients set X-Forwarded-* values the app believes.",
  },
  {
    id: "H007",
    severity: "low",
    title: "Host header echoed in a response",
    test(ctx) {
      const hits = filtered(ctx.text, (line) => /\.(send|json|write|end)\s*\(/i.test(line) && HDR.test(line));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Do not echo the Host header back to clients; it can inject markup or cacheable content tied to attacker input.",
  },
  {
    id: "H008",
    severity: "low",
    title: "Example marker suggests fixture, not live routing",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (HOST|REQUEST)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "hostheadercheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `hostheadercheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
