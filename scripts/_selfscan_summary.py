"""Print a readable summary of selfscan/self_scan_result.json."""
import json
from pathlib import Path

report = Path(__file__).resolve().parents[1] / "selfscan" / "self_scan_result.json"
d = json.loads(report.read_text(encoding="utf-8"))

print("ENGINES:")
for e in d["engines"]:
    print(f"  {e['engine']:<12} {e['status']:<10} {e['findings_count']} findings "
          f"({e['duration_sec']}s) {e.get('error', '')}")
s = d["summary"]
print("SUMMARY:")
print(f"  raw={s['raw_total']} merged={s['total']} deduped={s['deduped']} "
      f"dur={s['duration_sec']}s")
print(f"  by_severity={s['by_severity']}")
if "by_engine" in s:
    print(f"  by_engine={s['by_engine']}")
print(f"  agreement={s['agreement']}")
print(f"GATE: {d['gate']}")
if d["discovery"].get("enabled"):
    print(f"DISCOVERY: skipped={d['discovery'].get('skipped')} "
          f"reason={d['discovery'].get('reason', 'n/a')}")
if d["triage"].get("enabled"):
    print(f"TRIAGE: skipped={d['triage'].get('skipped')} "
          f"stats={d['triage'].get('stats', {})}")

print("FINDINGS:")
for f in d["findings"]:
    agree = f" x{f['agreement']}" if f.get("agreement", 1) > 1 else ""
    print(f"  [{f['severity']:<8}] {f['file']}:{f['line']} "
          f"{f['family']}{agree}  {f['title'][:70]}")
    for p in f.get("provenance", [])[:4]:
        print(f"            - {p['engine']}/{p.get('rule_id', '')} "
              f"L{p.get('line', '')}")
