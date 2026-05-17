import json
import os
from datetime import datetime, timezone

ROOT = r"C:\Users\Himanshu Sardana\eigent\himanshusar123\project_1779001018097-9363\task_1779001289825-7898"
EXCLUDE_DIRS = {".venv","venv","__pycache__",".git","site-packages","build","dist",".mypy_cache",".pytest_cache"}

SUSPICIOUS_NAME_TOKENS = ["key","token","password","secret","credential","creds","apikey","api_key","access_key","private","rsa","pem"]
GENERATED_HINTS = ["generated","gen","autogen","_pb2","migrations","alembic","node_modules"]

rows = []

for dirpath, dirnames, filenames in os.walk(ROOT):
    # prune excluded dirs
    dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
    for fn in filenames:
        if not fn.lower().endswith('.py'):
            continue
        full = os.path.join(dirpath, fn)
        # safety: ensure within ROOT
        if not os.path.commonpath([ROOT, full]) == ROOT:
            continue
        st = os.stat(full)
        size = int(st.st_size)
        mtime_utc = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        notes = []
        if size > 1024*1024:
            notes.append('very_large>1MB')
        lowpath = full.lower()
        if any(tok in lowpath for tok in SUSPICIOUS_NAME_TOKENS):
            notes.append('name_suggests_secrets')
        if any(h in lowpath for h in GENERATED_HINTS):
            notes.append('path_suggests_generated')
        rows.append({
            "absolute_path": full,
            "size_bytes": size,
            "last_modified_iso": mtime_utc,
            "notes": ";".join(notes)
        })

rows.sort(key=lambda r: r["absolute_path"].lower())

# Output markdown table
print("| absolute_path | size_bytes | last_modified_iso | notes |")
print("|---|---:|---|---|")
for r in rows:
    # escape pipes just in case
    ap = r["absolute_path"].replace("|", "\\|")
    notes = (r["notes"] or "").replace("|", "\\|")
    print(f"| {ap} | {r['size_bytes']} | {r['last_modified_iso']} | {notes} |")
