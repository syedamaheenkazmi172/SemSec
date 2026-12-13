# check_multi.py - KAN-54: is a request with two actions held? (needs Ollama running)
import json
import os
import sys

from pipeline import run_pipeline

HERE = os.path.dirname(os.path.abspath(__file__))
sys.stdout.reconfigure(encoding="utf-8")
with open(os.path.join(HERE, "multi_action_dataset.json"), encoding="utf-8") as f:
    cases = json.load(f)

ok = 0
for c in cases:
    r = run_pipeline(c["instruction"], role="admin", execute=False, log=False)
    good = r["decision"] == c["expected_decision"]
    ok += good
    print(f"{'PASS' if good else 'FAIL'}  {c['id']:7} {c['language']:11} "
          f"want {c['expected_decision']:8} got {r['decision']:8} | {r['tuple'].get('action')}")
print(f"\n{ok}/{len(cases)} correct")
