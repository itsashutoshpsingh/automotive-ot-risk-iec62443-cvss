const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const C = require("../docs/js/cvss.js");
const R = require("../docs/js/data.js");
const { buildSummary, scoreChecks } = require("../scripts/summary.js");

const root = path.join(__dirname, "..");
const lookups = JSON.parse(fs.readFileSync(path.join(root, "data", "lookups.json"), "utf8"));

test("the register has the report's ten technologies", () => {
  assert.equal(R.rows.length, 10);
  assert.deepEqual(R.rows.map((r) => r.id), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
});

test("R = L x I and each level follows the report's bands", () => {
  for (const r of R.rows) {
    assert.equal(r.R, r.L * r.I, r.asset);
    const band = R.bands.find((b) => r.R >= b.min && r.R <= b.max);
    assert.equal(r.level, band.level, r.asset);
  }
  const count = (l) => R.rows.filter((r) => r.level === l).length;
  assert.deepEqual([count("Critical"), count("High"), count("Medium"), count("Low")], [4, 0, 5, 1]);
});

test("every reported v3.1 score is reproduced from its published vector, except FANUC", () => {
  const checks = scoreChecks();
  const misses = checks.filter((c) => c.reported !== null && !c.match).map((c) => c.cve);
  assert.deepEqual(misses, ["CVE-2019-13585"]);
  assert.equal(checks.find((c) => c.cve === "CVE-2019-13585").computed, 9.8);
  assert.equal(checks.filter((c) => c.reported !== null && c.match).length, 11);
});

test("the report's partial vectors agree with the full vectors where the register does not flag them", () => {
  for (const r of R.rows) for (const c of r.cves) {
    if (c.flag || !/^AV:[NALP]/.test(c.reportVector)) continue;
    const m = C.parse31(c.vector);
    for (const part of c.reportVector.split("/").map((s) => s.trim())) {
      const [k, v] = part.split(":");
      assert.equal(m[k], v, `${c.id} ${part}`);
    }
  }
});

test("vectors match the CNA score in the CVE record snapshot, or NVD where the CNA gave none", () => {
  for (const r of R.rows) for (const c of r.cves) {
    const rec = JSON.parse(fs.readFileSync(path.join(root, "data", "snapshots", c.id + ".json"), "utf8"));
    const cna = (rec.containers.cna.metrics || []).find((m) => m.cvssV3_1);
    if (cna) {
      assert.equal(c.vector, cna.cvssV3_1.vectorString, c.id);
      assert.equal(C.score31(c.vector).base, cna.cvssV3_1.baseScore, c.id);
    } else {
      assert.equal(c.vector, lookups.nvd[c.id].vector, c.id);
    }
    const v4 = (rec.containers.cna.metrics || []).find((m) => m.cvssV4_0);
    if (v4) {
      assert.equal(c.v40Source, "published", c.id);
      assert.equal(c.v40, v4.cvssV4_0.vectorString, c.id);
      assert.equal(C.score40(c.v40).base, v4.cvssV4_0.baseScore, c.id);
    }
  }
});

test("derived v4.0 vectors carry the v3.1 metrics across and mark every assumption", () => {
  const map = { AV: "AV", AC: "AC", PR: "PR", C: "VC", I: "VI", A: "VA" };
  for (const r of R.rows) for (const c of r.cves) {
    if (c.v40Source !== "derived") continue;
    const m3 = C.parse31(c.vector);
    const m4 = C.parse40(c.v40);
    for (const [k3, k4] of Object.entries(map)) assert.equal(m4[k4], m3[k3], `${c.id} ${k4}`);
    for (const k of ["AT", "SC", "SI", "SA"]) assert.ok(c.v40Assumed[k], `${c.id} ${k} not marked`);
    if (m3.UI === "R") assert.ok(c.v40Assumed.UI, `${c.id} UI not marked`);
    else assert.equal(m4.UI, "N");
    assert.ok(["U", "P", "X"].includes(c.E) && c.eNote);
  }
});

test("threat data in the page matches the recorded lookups", () => {
  assert.equal(R.intel.kev.catalogVersion, lookups.kev.catalogVersion);
  assert.deepEqual(R.intel.kev.listed, lookups.kev.listed);
  for (const [cve, v] of Object.entries(lookups.epss.scores)) assert.deepEqual(R.intel.epss[cve], [v.epss, v.percentile]);
  const all = R.rows.flatMap((r) => r.cves.map((c) => c.id)).sort();
  assert.deepEqual(Object.keys(R.intel.epss).sort(), all);
});

test("results/summary.json is up to date", () => {
  const onDisk = JSON.parse(fs.readFileSync(path.join(root, "results", "summary.json"), "utf8"));
  assert.deepEqual(onDisk, buildSummary());
});
