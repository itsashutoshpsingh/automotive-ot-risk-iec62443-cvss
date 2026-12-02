// Builds results/summary.json from the register data and the CVSS module.
//   node scripts/summary.js
const fs = require("node:fs");
const path = require("node:path");
const C = require("../docs/js/cvss.js");
const R = require("../docs/js/data.js");

function scoreChecks() {
  return R.rows.flatMap((r) =>
    r.cves.map((c) => {
      const computed = C.score31(c.vector).base;
      return { row: r.id, cve: c.id, reported: c.reportScore, computed, match: c.reportScore === computed };
    }),
  );
}

function buildSummary() {
  const checks = scoreChecks();
  const count = (l) => R.rows.filter((r) => r.level === l).length;
  // A row counts as reproduced when every score the report states for it is reproduced.
  const rowsReproduced = R.rows.filter((r) =>
    checks.filter((c) => c.row === r.id && c.reported !== null).every((c) => c.match),
  ).length;
  const v4Derived = R.rows.flatMap((r) => r.cves).filter((c) => c.v40Source === "derived").length;
  const highEpss = Object.values(R.intel.epss).filter(([e]) => e >= 0.1).length;
  return {
    project: "automotive-ot-risk-iec62443-cvss",
    headline: `A cyber risk register for a UK vehicle manufacturer: ${R.rows.length} technologies assessed, ${count("Critical")} rated critical, with ${rowsReproduced} of ${R.rows.length} reported CVSS v3.1 scores reproduced exactly from published vectors.`,
    metrics: [
      { label: "Technologies assessed", value: String(R.rows.length) },
      { label: "Rated critical", value: String(count("Critical")) },
      { label: "Rated high (executive summary)", value: "2" },
      { label: "Rated high (risk register)", value: String(count("High")) },
      { label: "Frameworks evaluated", value: String(R.frameworks.columns.length - 1) },
      { label: "v3.1 scores reproduced", value: `${rowsReproduced} of ${R.rows.length}` },
      { label: "CVEs in CISA KEV", value: `${R.intel.kev.listed.length} of ${Object.keys(R.intel.epss).length}` },
      { label: "CVEs with EPSS of 10% or more", value: String(highEpss) },
      { label: "v4.0 vectors derived with assumptions", value: String(v4Derived) },
    ],
    charts: [],
  };
}

if (require.main === module) {
  const out = path.join(__dirname, "..", "results", "summary.json");
  fs.writeFileSync(out, JSON.stringify(buildSummary(), null, 2) + "\n");
  console.log("wrote", out);
}

module.exports = { buildSummary, scoreChecks };
