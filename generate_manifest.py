import json, datetime, re

def parse_ps_date(s: str):
    m=re.match(r"^/Date\(([-0-9]+)\)/$", s.strip())
    if not m:
        return s
    ms=int(m.group(1))
    dt=datetime.datetime.fromtimestamp(ms/1000, tz=datetime.timezone.utc)
    return dt.isoformat().replace('+00:00','Z')

items = [
    {
        'absolute_path': r"C:\Users\Himanshu Sardana\eigent\himanshusar123\project_1778950046873-1794\task_1778950676621-1634\desktop_inventory_scan.py",
        'size_bytes': 6779,
        'last_modified_iso': parse_ps_date("/Date(1778951763573)/"),
        'notes': ""
    }
]

for it in items:
    notes=[]
    p=it['absolute_path'].lower()
    if any(seg in p for seg in ['.venv\\','\\venv\\','\\site-packages\\','\\__pycache__\\']):
        notes.append('in virtualenv/generated folder')
    if it['size_bytes']>1_000_000:
        notes.append('very large file')
    it['notes']='; '.join(notes)

headers=['absolute_path','size_bytes','last_modified_iso','notes']
lines=["| " + " | ".join(headers) + " |",
       "| " + " | ".join(['---']*len(headers)) + " |"]
for it in items:
    row=[str(it[h]).replace('\n',' ') for h in headers]
    lines.append("| " + " | ".join(row) + " |")
print("\n".join(lines))
