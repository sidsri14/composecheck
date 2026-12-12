import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `services:
  web:
    image: "app:1.4.2"
    restart: unless-stopped
    ports:
      - "8080:8080"
    environment:
      - POSTGRES_PASSWORD=\${PG_PASS:?missing}
    volumes:
      - ./html:/usr/share/nginx/html:ro`;

test("a clean stack produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("C001 flags privileged", () => {
  assert.equal(hit(`  web:\n    privileged: true`, "C001"), 1);
  assert.equal(hit(clean(), "C001"), 0);
});

test("C002 flags published DB ports", () => {
  assert.equal(hit(`services:\n  db:\n    image: pg:15\n    ports:\n      - "5432:5432"`, "C002"), 1);
  assert.equal(hit(clean(), "C002"), 0);
});

test("C003 flags plaintext passwords", () => {
  assert.equal(hit(`      - POSTGRES_PASSWORD=hunter2secret`, "C003"), 1);
  assert.equal(hit(clean(), "C003"), 0);
});

test("C004 flags latest/missing tags", () => {
  assert.equal(hit(`    image: "app:latest"`, "C004"), 1);
  assert.equal(hit(clean(), "C004"), 0);
});

test("C005 flags missing restart policy", () => {
  assert.equal(hit(`services:\n  web:\n    image: "app:1.0"`, "C005"), 1);
  assert.equal(hit(clean(), "C005"), 0);
});

test("C006 flags docker.sock", () => {
  assert.equal(hit(`      - /var/run/docker.sock:/var/run/docker.sock`, "C006"), 1);
  assert.equal(hit(clean(), "C006"), 0);
});

test("C007 flags writable content mounts", () => {
  assert.equal(hit(`      - ./html:/usr/share/nginx/html`, "C007"), 1);
  assert.equal(hit(clean(), "C007"), 0);
});

test("C008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "C008"), 1);
  assert.equal(hit(clean(), "C008"), 0);
});

test("one file can raise several findings", () => {
  const bad = `services:\n  web:\n    image: "app:latest"\n    privileged: true\n# EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("C001"));
  assert.ok(rules.includes("C004"));
  assert.ok(rules.includes("C008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`privileged: true`));
  assert.match(text, /C001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["C001", "C002", "C003", "C004", "C005", "C006", "C007", "C008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
