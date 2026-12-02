const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const C = require("../docs/js/cvss.js");

const fixture = (f) => fs.readFileSync(path.join(__dirname, "fixtures", f), "utf8").trim().split("\n");

test("v3.1 reference vectors from the FIRST specification and NVD", () => {
  const cases = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8], // network, no privileges, no interaction, full impact (the common Critical vector)
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0], // scope changed, capped at 10
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9], // scope changed raises PR:L weight to 0.68
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5], // FIRST v3.1 examples: Heartbleed CVE-2014-0160
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1], // FIRST v3.1 examples: phpMyAdmin XSS CVE-2013-1937
    ["CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8], // local file-parsing RCE
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0], // no impact
  ];
  for (const [v, s] of cases) assert.equal(C.score31(v).base, s, v);
  assert.equal(C.score31("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").base, 9.8);
});

test("v3.1 Roundup follows Appendix A, not naive ceil", () => {
  assert.equal(C.roundup(4.000000000000001), 4.0); // ceil(40.00000000000001)/10 would give 4.1
  assert.equal(C.roundup(4.02), 4.1);
  assert.equal(C.roundup(4.0), 4.0);
  assert.equal(C.roundup(9.81), 9.9);
});

test("v3.1 matches an independent implementation on all 2,592 base vectors", () => {
  const lines = fixture("v31_all_base.txt");
  assert.equal(lines.length, 2592);
  for (const l of lines) {
    const [v, s] = l.split(" ");
    assert.equal(C.score31(v).base, Number(s), v);
  }
});

test("v3.1 rejects malformed vectors", () => {
  assert.throws(() => C.score31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"));
  assert.throws(() => C.score31("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
  assert.throws(() => C.score31("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
});

test("v4.0 reference examples", () => {
  // Values shown by FIRST's v4.0 calculator: all high with no subsequent impact = 9.3; worst-case base = 10.
  assert.equal(C.score40("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").base, 9.3);
  assert.equal(C.score40("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H").base, 10);
  assert.equal(C.score40("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N").base, 0);
});

test("v4.0 reproduces CNA-published base scores (CVE records)", () => {
  const rows = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "v40_cna_published.json"), "utf8"));
  assert.ok(rows.length >= 40);
  for (const r of rows) assert.equal(C.score40(r.vector).base, r.published, `${r.cve} ${r.vector}`);
});

test("v4.0 agrees with an independent implementation to within 0.1 on 3,000 random vectors", () => {
  let exact = 0;
  const lines = fixture("v40_random_base.txt");
  for (const l of lines) {
    const [v, s] = l.split(" ");
    const d = Math.abs(C.score40(v).base - Number(s));
    assert.ok(d < 0.1 + 1e-9, `${v}: ${C.score40(v).base} vs ${s}`);
    if (d < 1e-9) exact++;
  }
  // The Python package rounds half-up in decimal; FIRST's JavaScript rounds a binary float.
  // They differ by exactly 0.1 on 16 of 3,000 vectors, all at .x5 boundaries.
  assert.equal(exact, 2984);
});

test("v4.0 keeps the base score separate from threat metrics", () => {
  const r = C.score40("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P");
  assert.equal(r.base, 5.3);
  assert.equal(r.nomenclature, "CVSS-BT");
  assert.equal(r.score, 2.1);
  assert.throws(() => C.score40("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H"));
});
