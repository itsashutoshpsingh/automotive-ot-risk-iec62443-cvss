# Automotive OT Risk Assessment: IEC 62443, ISO 27005 and CVSS

An interactive cyber risk register for a UK vehicle manufacturer: 10 technologies assessed, 4 rated critical, and 9 of 10 reported CVSS v3.1 scores reproduced exactly from their published vectors.

**Live page:** https://itsashutoshpsingh.github.io/portfolio/live/automotive-ot-risk-iec62443-cvss/

![Animated walkthrough of the live page](media/demo.webp)

## How it works

```mermaid
flowchart LR
  T["10 technologies<br/>robots, telematics,<br/>infotainment, CAD"] --> C["CVE and<br/>CVSS 3.1 vector"]
  C --> R["Contextual rating<br/>likelihood x impact"]
  R --> Z["IEC 62443<br/>zone and conduit"]
  Z --> M["Mitigation and<br/>residual risk"]
  M --> P["Roadmap R1 to R10"]
  C --> U["2026 check<br/>CVSS 4.0, KEV, EPSS"]
```

## Screenshots

<p><img src="media/desktop.png" alt="Desktop view" width="70%"> <img src="media/phone.png" alt="Phone view" width="24%"></p>


## What it is

This repository turns my risk management report into a working tool. The report was a first-time external cybersecurity audit of one of the UK's largest vehicle manufacturers, prepared for its board on 9 March 2026. The manufacturer is not named, here or in the report.

The site has seven parts:

- **Risk register.** The ten technologies, each with its asset, threat, CVE and full vector, CVSS v3.1 and v4.0 scores, the report's likelihood × impact rating and its mitigation. You can sort, search and filter by level or zone.
- **Live CVSS calculator.** Select a row and its published vector loads. Edit any metric and the v3.1 and v4.0 scores recompute at once. Every v4.0 metric that had to be assumed is marked.
- **Risk heatmap.** The report's 5 × 5 likelihood-impact matrix. Each cell shows its band letter, its R value and its row numbers, so it does not depend on colour alone. Select a cell to filter the register.
- **IEC 62443 zones and conduits.** The segmentation the report recommends, drawn as a plant schematic. Select a zone to list its assets and risks.
- **Framework comparison.** The four candidate frameworks (ISO/IEC 27005, NIST CSF 2.0, IEC 62443, NCSC CAF) and the reasons for the hybrid.
- **Prioritised roadmap.** Recommendations R1 to R10 on a 365-day timeline, grouped into the report's immediate, medium and long horizons.
- **2026 update.** Sourced changes since the report, and what each one changes in the ratings or recommendations.

The site has no build step, no CDN and no third-party UI libraries. Its only vendored code is FIRST's CVSS v4.0 scoring logic. A full load is about 216 KB.

## Method (from the report)

The report uses a hybrid of two standards. IEC 62443 handles OT risk through zones, conduits and Security Levels SL 1–4. ISO 27005 provides the governance process and the risk register.

- **Likelihood (1–5)** comes from the CVSS exploitability metrics (AV, AC, PR, UI), adjusted for the plant's flat network. A public exploit adds 1.
- **Impact (1–5)** combines the CVSS C, I and A metrics with STRIDE and FLR business impact. Safety-critical OT carries the most weight.
- **R = L × I**, with the bands Critical 20–25, High 15–19, Medium 8–14 and Low 1–7.
- All vulnerabilities are treated as unpatched, as the brief required.

The report quotes only the exploitability part of each vector (for example `AV:N / AC:L / PR:L / UI:N`). For the full vectors I used the CNA score in each CVE record, or NVD where the CNA gave none. Snapshots of the CVE records are in `data/snapshots/`.

## The ten technologies

| # | Asset | CVE | Report v3.1 | Computed v3.1 | L × I = R | Rating | Residual |
|---|---|---|---|---|---|---|---|
| 1 | ABB IRC5 / OmniCore | CVE-2024-1913 | 7.6 | 7.6 | 4 × 5 = 20 | Critical | Medium |
| 2 | COGNEX 3D-A1000 | CVE-2022-1368 | 9.8 | 9.8 | 4 × 3 = 12 | Medium | Low |
| 3 | Autodesk AutoCAD 2023–2025 | CVE-2024-8591 | 7.8 | 7.8 | 3 × 4 = 12 | Medium | Low |
| 4 | FANUC Virtual Robot Controller 8.23 | CVE-2019-13585 | ~7.5 (estimate) | **9.8** | 3 × 3 = 9 | Medium | Low |
| 5 | DCT Syrus4 IoT gateway | CVE-2023-6248 | 10.0 | 10.0 | 5 × 5 = 25 | Critical | High |
| 6 | KUKA KR C4 / C5 | CVE-2021-33016 | 9.8 | 9.8 | 5 × 5 = 25 | Critical | Medium |
| 7 | VW MIB3 infotainment | CVE-2023-28905 / 28906 / 29113 | not stated / 7.8 / 6.3 | 8.0 / 7.8 / 6.3 | 2 × 4 = 8 | Medium | Low |
| 8 | Siemens VersiCharge AC | CVE-2025-31930 | 8.8 | 8.8 | 3 × 3 = 9 | Medium | Low |
| 9 | AXIS Q6128-E PTZ | CVE-2023-21412 / 21408 | 7.2 / 8.4 | 7.2 / 8.4 | 2 × 3 = 6 | Low | Low |
| 10 | Teledyne FLIR AX8 | CVE-2022-37061 | 9.8 | 9.8 | 5 × 4 = 20 | Critical | Medium |

### Score check results

- **11 of 12** scores stated in the report match the official CVSS v3.1 formula on the published vector. That covers **9 of 10 rows**.
- **FANUC (row 4).** The report gives an estimate of about 7.5 with no full vector. NVD publishes `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8. The site shows both values and does not change the report's figure. Its contextual rating (L3 × I3 = Medium) does not depend on the score.
- **MIB3 (row 7).** The report's "7.8 / 6.3" matches CVE-2023-28906 and CVE-2023-29113. The entry point of the chain, CVE-2023-28905, is scored 8.0 by its CNA (ASRG); the report does not state that score.
- **AXIS (row 9).** The 8.4 for CVE-2023-21408 matches, but the CNA vector is `AV:L/PR:N`, not the row's `AV:N/PR:H`. Axis also describes that CVE as credentials exposed through file permissions, not command injection.
- **High count.** The executive summary says four technologies were rated critical and two high. Table 2 has four Critical, **no High**, five Medium and one Low. The register follows Table 2, and `results/summary.json` reports both counts.

### CVSS v4.0

Only Siemens publishes a v4.0 vector (CVE-2025-31930, 8.7), and the calculator reproduces it. For the other twelve CVEs I derived v4.0 base vectors from the v3.1 vectors:

| CVE | v4.0 base (CVSS-B) | E used | CVSS-BT |
|---|---|---|---|
| CVE-2024-1913 (ABB) | 7.2 | U | 5.1 |
| CVE-2022-1368 (COGNEX) | 9.3 | U | 8.1 |
| CVE-2024-8591 (AutoCAD) | 8.5 | U | 5.9 |
| CVE-2019-13585 (FANUC) | 9.3 | X (not defined) | 9.3 |
| CVE-2023-6248 (Syrus4) | 10.0 | U | 9.1 |
| CVE-2021-33016 (KUKA) | 9.3 | U | 8.1 |
| CVE-2023-28905 (MIB3) | 8.6 | P | 7.3 |
| CVE-2023-28906 (MIB3) | 8.5 | P | 7.1 |
| CVE-2023-29113 (MIB3) | 4.8 | U | 1.1 |
| CVE-2025-31930 (Siemens, published) | 8.7 | U | 6.3 |
| CVE-2023-21412 (AXIS) | 8.6 | U | 6.1 |
| CVE-2023-21408 (AXIS) | 8.6 | U | 6.1 |
| CVE-2022-37061 (FLIR) | 9.3 | P | 8.9 |

**Assumed v4.0 metrics**, each marked in the calculator:

- **AT (Attack Requirements)** is set to N in all twelve derived vectors. It is new in v4.0 and has no v3.1 equivalent.
- **SC/SI/SA** are N where the v3.1 vector is Scope Unchanged. They copy the v3.1 impacts where it is Scope Changed (Syrus4 H/H/H, CVE-2023-29113 L/L/L).
- **UI:R** becomes **UI:P** (passive) for AutoCAD and CVE-2023-28905, since the user only opens a file or accepts a pairing.
- **E (threat)** is U where CISA's SSVC "Exploitation" value is "none", and P where it is "poc" (MIB3). FLIR gets P because the report cites a public Metasploit module. FANUC is left as X because there is no sourced data.
- **Supplemental metrics** (Safety, Automatable and the others) are left unset, because they never change the score.

## 2026 update (to 1 December 2026)

Each item records what changed and what it changes in the report's ratings or recommendations.

1. **Jaguar Land Rover cyber attack.** JLR was hit on 31 August 2025 ([BBC](https://www.bbc.com/news/articles/cgl15ykerlro)). UK production stopped for about five weeks, and the Cyber Monitoring Centre modelled a UK loss of **£1.9bn** (range £1.6bn–£2.1bn) across more than 5,000 organisations ([CMC, 22 Oct 2025](https://cybermonitoringcentre.com/2025/10/22/cyber-monitoring-centre-statement-on-the-jaguar-land-rovercyber-incident-october-2025/)). A phased restart began on 8 October 2025, and JLR booked **£196m** of cyber-related exceptional costs for that quarter ([JLR, 14 Nov 2025](https://media.jlr.com/corporate/news/2025/11/jlr-performance-impacted-challenging-quarter)). The government underwrote a **£1.5bn** loan guarantee through UK Export Finance ([BBC, 28 Sep 2025](https://www.bbc.com/news/articles/cgl15ykerlro)). *What it changes:* it supports R2 (segmentation) and argues for moving R6 (OT incident response, Medium, 90–180 days) into the immediate horizon. R6 should also widen to business continuity and supplier liquidity.
2. **CDK Global ransomware, June 2024.** Anderson Economic Group estimated dealer losses of **$1.02bn** over three weeks ([AEG](https://www.andersoneconomicgroup.com/dealer-losses-due-to-cdk-cyberattack-reach-1-02-billion/)). The attack was attributed to BlackSuit and hit roughly 15,000 dealerships ([ExtraHop summary](https://www.extrahop.com/blog/CDK-Global-Ransomware-Attack-Sends-Shockwaves)). *What it changes:* R5 should cover dealer and IT service providers, not only OEM components.
3. **UNECE R155/R156.** In the EU these have been mandatory for all new vehicles since July 2024 ([INCIBE-CERT](https://www.incibe.es/sites/default/files/2024-06/INCIBE-CERT_VEHICLES_CYBERSECURITY_REGULATIONS_2024_GUIDE_v1.0_0.pdf)). In Great Britain the government response sets 1 June 2026 for new types and 1 June 2027 for complete and incomplete vehicles ([GOV.UK](https://www.gov.uk/government/consultations/gb-type-approval-scheme-cyber-security-and-software-update-requirements/outcome/gb-type-approval-scheme-cyber-security-and-software-update-requirements-government-response); read through a search excerpt). *What it changes:* the MIB3 and telematics risks belong in a certified CSMS and SUMS, which the report does not mention.
4. **UK Cyber Security and Resilience Bill.** Not yet law. On 24 November 2026 the Commons disagreed with the Lords amendments, and the Bill is at consideration of amendments ([UK Parliament, Bill 4035](https://bills.parliament.uk/bills/4035), read 1 Dec 2026; [tracker](https://cybersecurityandresiliencebill.com/timeline)). *What it changes:* suppliers such as managed service providers may come into scope even if the manufacturer stays outside NIS.
5. **EU Cyber Resilience Act.** Reporting duties have applied since 11 September 2026, and the main obligations apply from 11 December 2027 ([European Commission](https://commission.europa.eu/news-and-media/news/safer-and-more-secure-digital-products-2026-09-11_en)). Type-approved vehicles are excluded, but components are not ([Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/2024-11-20/eng)). *What it changes:* the PSIRT proposed in §3.3 becomes the receiving end of supplier reports.
6. **UK PSTI regime.** In force since 29 April 2024 ([GOV.UK](https://www.gov.uk/guidance/regulations-consumer-connectable-product-security)). A 2024 draft amendment would except type-approved motor vehicles ([legislation.gov.uk](https://legislation.gov.uk/ukdsi/2024/9780348260755/regulation/4)), and I could not confirm whether it was made. *What it changes:* the report's claim that PSTI covers the MIB3 units needs checking.
7. **NIS2.** The manufacture of motor vehicles is an Annex II sector, with transposition due by 17 October 2024 ([EUR-Lex summary](https://eur-lex.europa.eu/EN/legal-content/summary/cybersecurity-of-network-and-information-systems.html)). *What it changes:* any EU entity of the group is likely in scope.
8. **Methods.**
   - CVSS v4.0 was released on 1 November 2023 ([Red Hat](https://www.redhat.com/en/blog/first-announces-cvss-v40-release)).
   - EPSS v4 was released on 17 March 2025 ([Empirical Security](https://empiricalsecurity.com/research/introducing-epss-version-4)).
   - **None of the 13 CVEs is in CISA KEV** (catalogue 2026.11.30, 1,810 entries, [cisagov/kev-data](https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json)).
   - EPSS on 1 December 2026 ([api.first.org](https://api.first.org/data/v1/epss?cve=CVE-2022-37061)): FLIR CVE-2022-37061 is **99.63%** (99.9th percentile), FANUC CVE-2019-13585 is **14.75%** (96.8th), and every other CVE is below 1.5%.
   - SSVC decision points come from CISA's ADP container in each CVE record.

**Scenario (labelled as such on the site).** Treat KEV listing or an EPSS of 10% or more as "act now". FLIR is already critical, so the report stands. FANUC (Medium) would be escalated. It has no vendor patch, so its compensating controls (firewall TCP 8090, authentication) would move into the immediate horizon.

## Limits

- **Desk audit.** The ratings come from public CVEs and vendor advisories. Nothing was tested against real systems.
- **Unnamed manufacturer.** The organisation is not named, and the site does not guess it.
- **Assumed v4.0 metrics.** Twelve of the thirteen v4.0 vectors are derived, and their assumptions are listed above. Only Siemens publishes v4.0.
- **Unreachable hosts.** gov.uk, the European Commission site, api.first.org and nvd.nist.gov were blocked from the build environment.
  - EPSS and the NVD pages were read through a scraping service on 1 December 2026.
  - The GB R155/R156 dates, the PSTI amendment and the CRA dates rest on search-engine excerpts of the cited pages.
  - KEV came from CISA's own GitHub mirror.
- **My reading of the zones.** The report gives security levels only for controllers (SL 3–4) and enterprise IT (SL 1–2). The other zones show "not stated", and two placements are my reading of the report: FLIR in the monitoring zone, and the chargers in their own zone. Both are marked on the site.
- **Two v4.0 implementations disagree on rounding.** On 16 of 3,000 random vectors, the Python `cvss` package rounds differently from FIRST's JavaScript (by exactly 0.1, at .x5 boundaries). The site follows FIRST.

## How to run

```sh
# the site: any static server
python3 -m http.server -d docs 8000      # then open http://localhost:8000

# tests (Node 18 or later, no dependencies)
node --test

# regenerate results/summary.json
node scripts/summary.js

# regenerate the independent reference fixtures (needs: pip install cvss==3.4)
python3 scripts/make_reference.py
```

The tests check:

- v3.1 against reference vectors, including scope-changed cases.
- The Roundup function from Appendix A.
- All 2,592 v3.1 base vectors against an independent implementation.
- v4.0 against FIRST calculator values, 49 CNA-published scores from CVE records, and 3,000 random vectors.
- Every register vector against the CVE-record snapshots.
- Every reported score.
- That `results/summary.json` is current.

CI runs the same tests on each push (`.github/workflows/ci.yml`).

## Repository layout

```
docs/                  static site (GitHub Pages)
  js/cvss.js           CVSS v3.1 (from the FIRST spec) and v4.0 wrapper; browser and Node
  js/data.js           register, zones, frameworks, roadmap, threat data
  vendor/cvss-v4/      FIRST's CVSS v4.0 calculator logic, unmodified, BSD-2-Clause
  fonts/               Carlito and Gelasio, SIL Open Font Licence
data/                  CVE record snapshots and the KEV/EPSS/NVD lookups, with sources
results/summary.json   headline figures, generated by scripts/summary.js
tests/                 node --test suites and fixtures
```

## Licence

MIT, © Ashutosh Pal Singh; see `LICENSE`. The vendored CVSS v4.0 files are © FIRST.ORG, Inc., Red Hat and contributors (BSD-2-Clause), and the fonts are under the SIL Open Font Licence. Each keeps its own licence file.
