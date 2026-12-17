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

const clean = () => `const ALLOWED = new Set(["app.example.com"]);
const host = req.headers.host;
if (!ALLOWED.has(host)) throw new Error("bad host");
const origin = "https://" + host;`;

test("an allowlisted host with a configured origin produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("H001 flags Host-built URLs", () => {
  assert.equal(hit(`const link = "https://" + req.headers.host + "/x";`, "H001"), 1);
  assert.equal(hit(clean(), "H001"), 0);
});

test("H002 flags reset links from Host", () => {
  assert.equal(hit(`const link = "https://" + req.headers.host + "/reset/1";`, "H002"), 1);
  assert.equal(hit(clean(), "H002"), 0);
});

test("H003 flags X-Forwarded-Host", () => {
  assert.equal(hit(`const h = req.headers["x-forwarded-host"];`, "H003"), 1);
  assert.equal(hit(clean(), "H003"), 0);
});

test("H004 flags host-derived redirects", () => {
  assert.equal(hit(`res.redirect("https://" + req.get("host") + next);`, "H004"), 1);
  assert.equal(hit(clean(), "H004"), 0);
});

test("H005 flags wildcard ALLOWED_HOSTS", () => {
  assert.equal(hit(`ALLOWED_HOSTS = ["*"]`, "H005"), 1);
  assert.equal(hit(clean(), "H005"), 0);
});

test("H006 flags blanket trust proxy", () => {
  assert.equal(hit(`app.set("trust proxy", true);`, "H006"), 1);
  assert.equal(hit(clean(), "H006"), 0);
});

test("H007 flags Host echoed in a response", () => {
  assert.equal(hit(`res.send("Host: " + req.headers.host);`, "H007"), 1);
  assert.equal(hit(clean(), "H007"), 0);
});

test("H008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "H008"), 1);
  assert.equal(hit(clean(), "H008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# const link = "https://" + req.headers.host;`, "H001"), 0);
  assert.equal(hit(`// res.send("Host: " + req.headers.host);`, "H007"), 0);
});

test("one file can raise several findings", () => {
  const bad = `const link = "https://" + req.headers.host + "/reset";
const h = req.headers["x-forwarded-host"];
// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("H001"));
  assert.ok(rules.includes("H003"));
  assert.ok(rules.includes("H008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`const link = "https://" + req.headers.host;`));
  assert.match(text, /H001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["H001", "H002", "H003", "H004", "H005", "H006", "H007", "H008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
