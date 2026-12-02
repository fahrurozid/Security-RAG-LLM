import json
from pathlib import Path
from app.workers.alert_worker import process_alert

samples = json.loads(Path("bench-samples/auth-cache.json").read_text())
out = Path("data/reports/cache_test"); out.mkdir(parents=True, exist_ok=True)
for a in samples:
    r = process_alert(a)
    (out / f"{a['alert_id']}_{r.get('path')}.md").write_text(
        r.get("incident_report") or r.get("error", ""), encoding="utf-8")
    print(a["alert_id"], r["status"], r.get("path"))
