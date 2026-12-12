// Audit Docker Compose text for the risky defaults that reach prod.
//
// Compose fails in boring, repeatable ways: images pinned at latest so
// redeploys drift, privileged containers, database ports published to the
// host (and the world), passwords sitting in environment in cleartext, no
// restart policy so a crash stays a crash, and volumes mounted read-write
// where read-only would do.
//
// It reads text with line-scoped regexes — no YAML parse, no compose config,
// no daemon. A comment on the line exempts it. The README says so plainly:
// a clean report means "no obvious risky default", not "the stack is safe".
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
const commentLine = (line) => /^\s*#/.test(line) || /composecheck:ignore|intentional|exempt/i.test(line);

export const RULES = [
  {
    id: "C001",
    severity: "high",
    title: "Privileged mode on",
    test(ctx) {
      const lines = linesWith(ctx.text, /privileged\s*:\s*true/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Drop privileged: true; add only the capabilities the process needs via cap_add.",
  },
  {
    id: "C002",
    severity: "high",
    title: "Database port published to host",
    test(ctx) {
      const lines = linesWith(ctx.text, /["']?\d+\s*:\s*(5432|3306|6379|27017|9200|5601)["']?/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && /ports\s*:/i.test(portBlock(textLine(ctx.text, n), ctx.text, n)));
      void real;
      const all = linesWith(ctx.text, /^\s*-\s*["']?(\d+\s*:\s*)?(5432|3306|6379|27017|9200|5601)["']?\s*$/);
      const inPorts = all.filter((n) => inPortsBlock(ctx.text, n) && !commentLine(textLine(ctx.text, n)));
      return inPorts.length ? `line(s) ${inPorts.slice(0, 6).join(", ")}` : null;
    },
    fix: "Do not publish database ports to the host; services on the same network reach each other without ports: at all.",
  },
  {
    id: "C003",
    severity: "high",
    title: "Plaintext password in environment",
    test(ctx) {
      const lines = linesWith(ctx.text, /-\s*(POSTGRES_PASSWORD|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|DB_PASSWORD|PASSWORD)\s*=\s*\S+/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !/\{\{|\$\{|:-|:\?|required/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use variable indirection (${VAR:?err}) or a secrets file; literals in compose files ship to git history.",
  },
  {
    id: "C004",
    severity: "medium",
    title: "Image uses latest or no tag",
    test(ctx) {
      const lines = linesWith(ctx.text, /image\s*:\s*\S+/i);
      const bad = lines.filter((n) => {
        const line = textLine(ctx.text, n);
        if (commentLine(line)) return false;
        const m = line.match(/image\s*:\s*["']?(\S+?)["']?\s*$/i);
        if (!m) return false;
        const img = m[1];
        return !img.includes(":") || /:(latest)?$/i.test(img);
      });
      return bad.length ? `line(s) ${bad.slice(0, 6).join(", ")}` : null;
    },
    fix: "Pin image:repo@sha256:... or an explicit version; latest redeploys whatever is newest, including a bad push.",
  },
  {
    id: "C005",
    severity: "medium",
    title: "No restart policy",
    test(ctx) {
      const services = serviceBlocks(ctx.text);
      if (!services.length) return null;
      const missing = services.filter((s) => !/restart\s*:/i.test(s.body));
      return missing.length ? `service(s) ${missing.slice(0, 6).map((s) => s.name).join(", ")} (no restart policy)` : null;
    },
    fix: "Set restart: unless-stopped (or always/on-failure); without it a crash stays down until a human notices.",
  },
  {
    id: "C006",
    severity: "medium",
    title: "Docker socket mounted",
    test(ctx) {
      const lines = linesWith(ctx.text, /\/var\/run\/docker\.sock/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Do not mount docker.sock into app containers; it is root-equivalent on the host. Use a scoped proxy if you must.",
  },
  {
    id: "C007",
    severity: "low",
    title: "Read-write mount where read-only would do",
    test(ctx) {
      const lines = linesWith(ctx.text, /-\s*\.\/[^:]+:\/usr\/share\/nginx\/html(?!:ro)/i);
      const config = linesWith(ctx.text, /-\s*[^:\n]+:\/etc\/[^:\n]+(\s|$)/i);
      const real = [...lines, ...config].filter((n) => !commentLine(textLine(ctx.text, n)) && !/:ro\b/.test(textLine(ctx.text, n)));
      return [...new Set(real)].length ? `line(s) ${[...new Set(real)].slice(0, 6).join(", ")}` : null;
    },
    fix: "Append :ro to content/config mounts; a compromised process should not be able to rewrite what it serves.",
  },
  {
    id: "C008",
    severity: "low",
    title: "Example marker suggests fixture, not live stack",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (COMPOSE|STACK)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into live stacks keep risky defaults that tests never exercise.",
  },
];

function portBlock(line, text, n) {
  const lines = String(text).split(/\r?\n/);
  for (let i = n - 1; i >= Math.max(0, n - 6); i--) {
    if (/^\s*ports\s*:/i.test(lines[i] || "")) return lines[i];
  }
  return "";
}

function inPortsBlock(text, n) {
  const lines = String(text).split(/\r?\n/);
  for (let i = n - 1; i >= Math.max(0, n - 8); i--) {
    const l = lines[i] || "";
    if (/^\s*ports\s*:/i.test(l)) return true;
    if (/^\s{0,3}\S[^:]*:\s*$/i.test(l) && !/^\s*-\s/.test(l)) return false;
  }
  return false;
}

function serviceBlocks(text) {
  const lines = String(text).split(/\r?\n/);
  const out = [];
  let current = null;
  for (const line of lines) {
    const m = line.match(/^ {2}(\S[^:]*):\s*$/);
    if (m && current) out.push(current);
    if (m) current = { name: m[1], body: "" };
    else if (current) current.body += line + "\n";
  }
  if (current) out.push(current);
  const inServices = [];
  let inSvc = false;
  for (const line of lines) {
    if (/^services\s*:\s*$/.test(line)) { inSvc = true; continue; }
    if (/^\S[^:]*:\s*$/.test(line)) inSvc = false;
  }
  void inSvc;
  void inServices;
  return out.filter((s) => /image\s*:/i.test(s.body) || /build\s*:/i.test(s.body));
}

export function auditText(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text };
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
    schema: "composecheck/report/v1",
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
    `composecheck ${report.schema} lines=${report.lines}`,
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
