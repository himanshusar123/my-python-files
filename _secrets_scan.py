import re
from pathlib import Path

ROOT = Path(r"C:\Users\Himanshu Sardana\eigent\himanshusar123\project_1779001018097-9363\task_1779001289825-7898")
EXCL = {'.venv','venv','__pycache__','.git','site-packages','build','dist','.mypy_cache','.pytest_cache'}

PATTERNS = [
    ("private_key", re.compile(r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("generic_key_assign", re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|auth[_-]?token|access[_-]?token)\b\s*[:=]\s*['\"]([^'\"\s]{6,})['\"]")),
    ("bearer", re.compile(r"(?i)Authorization\s*[:=]\s*['\"]Bearer\s+([^'\"]+)['\"]")),
    ("github_pat", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("slack", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
]

def should_skip(p: Path) -> bool:
    return any(part in EXCL for part in p.parts)

def redact(s: str) -> str:
    s = s.strip()
    if len(s) <= 8:
        return s[:1] + "***"
    return s[:4] + "***" + s[-4:]

findings = []
for path in ROOT.rglob('*'):
    if path.is_dir() or should_skip(path) or path.suffix.lower() != '.py':
        continue
    try:
        lines = path.read_text(encoding='utf-8', errors='ignore').splitlines()
    except Exception:
        continue

    for i, line in enumerate(lines, 1):
        for name, pat in PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            snippet = line
            if name == "generic_key_assign":
                val = m.group(2)
                snippet = line.replace(val, redact(val))
            elif name == "bearer":
                val = m.group(1)
                snippet = line.replace(val, redact(val))
            elif name in {"aws_access_key", "github_pat", "slack"}:
                val = m.group(0)
                snippet = line.replace(val, redact(val))
            findings.append({
                "absolute_path": str(path),
                "line_number": i,
                "snippet": snippet.strip(),
                "type": name,
            })

# de-dup
uniq = []
seen = set()
for f in findings:
    key = (f['absolute_path'], f['line_number'], f['snippet'])
    if key in seen:
        continue
    seen.add(key)
    uniq.append(f)

print(len(uniq))
for f in uniq:
    print(f"{f['absolute_path']}|{f['line_number']}|{f['snippet']}")
