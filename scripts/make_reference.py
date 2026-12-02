"""Write independent reference scores for the JavaScript CVSS module's tests.

Uses the `cvss` package (pip install cvss==3.4), a separate Python implementation,
so the tests compare two codebases rather than one codebase with itself.

  python scripts/make_reference.py
"""
import itertools
import pathlib
import random

from cvss import CVSS3, CVSS4

out = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures"

# Every v3.1 base vector (4*2*3*2*2*3*3*3 = 2,592).
v31 = dict(AV="NALP", AC="LH", PR="NLH", UI="NR", S="UC", C="HLN", I="HLN", A="HLN")
rows = []
for combo in itertools.product(*v31.values()):
    v = "CVSS:3.1/" + "/".join(f"{k}:{x}" for k, x in zip(v31, combo))
    rows.append(f"{v} {CVSS3(v).base_score}")
(out / "v31_all_base.txt").write_text("\n".join(rows) + "\n")

# A seeded random sample of v4.0 base vectors (the full space is 104,976).
v40 = dict(AV="NALP", AC="LH", AT="NP", PR="NLH", UI="NPA",
           VC="HLN", VI="HLN", VA="HLN", SC="HLN", SI="HLN", SA="HLN")
random.seed(62443)
rows = []
for _ in range(3000):
    v = "CVSS:4.0/" + "/".join(f"{k}:{random.choice(x)}" for k, x in v40.items())
    rows.append(f"{v} {CVSS4(v).base_score}")
(out / "v40_random_base.txt").write_text("\n".join(rows) + "\n")
print("wrote", out)
