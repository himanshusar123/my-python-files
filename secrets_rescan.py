import re, json
from pathlib import Path
from collections import Counter

root=Path(r"C:\Users\Himanshu Sardana\eigent\himanshusar123\project_1779001018097-9363\task_1779001289825-7898")
EXCL={'.git','.venv','venv','__pycache__','site-packages','build','dist','.mypy_cache','.pytest_cache'}
INCLUDE_EXTS={'.py','.env','.ini','.cfg','.yaml','.yml','.json','.toml','.txt','.sh','.ps1'}
INCLUDE_NAMES={'Dockerfile'}

def should_skip(p:Path)->bool:
    return any(part in EXCL for part in p.parts)

def iter_files():
    for p in root.rglob('*'):
        if p.is_dir() or should_skip(p):
            continue
        if p.name in INCLUDE_NAMES:
            yield p
        elif p.suffix.lower() in INCLUDE_EXTS:
            yield p

# Required pattern groups (verbatim strings will be included in report)
pattern_groups=[
  ('Assignment-style keywords (case-insensitive) for: API_KEY, SECRET, TOKEN, PASSWORD, PASS, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, PRIVATE_KEY', r"(?i)\\b(API_KEY|SECRET|TOKEN|PASSWORD|PASS|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|PRIVATE_KEY)\\b\\s*[:=]"),
  ('Private key headers: "BEGIN (RSA|EC|OPENSSH)? PRIVATE KEY" (regex)', r"BEGIN (RSA|EC|OPENSSH)? PRIVATE KEY"),
  ('Bearer tokens in Authorization headers', r"(?i)Authorization\\s*[:=]\\s*['\"]?Bearer\\s+([^'\"\\s]+)"),
  ('Slack tokens: xox.', r"xox\."),
  ('GitHub tokens: ghp_ and github_pat_', r"(ghp_|github_pat_)"),
  ('Google API key prefix: AIza[0-9A-Za-z\\-_]{35}', r"AIza[0-9A-Za-z\\-_]{35}"),
  ('Stripe keys: sk_live_[0-9a-zA-Z]{10,} and sk_test_[0-9a-zA-Z]{10,}', r"(sk_live_[0-9a-zA-Z]{10,}|sk_test_[0-9a-zA-Z]{10,})"),
  ('JWT-like strings: [A-Za-z0-9\\-_]+\\.[A-Za-z0-9\\-_]+\\.[A-Za-z0-9\\-_]+', r"[A-Za-z0-9\\-_]+\\.[A-Za-z0-9\\-_]+\\.[A-Za-z0-9\\-_]+"),
  ('AWS access key id: AKIA[0-9A-Z]{16}', r"AKIA[0-9A-Z]{16}"),
  ('AWS secret access key (explicit): (?i)aws_secret_access_key\\s*[:=]\\s*[\'\"]?[A-Za-z0-9/+=]{30,}[\'\"]?', r"(?i)aws_secret_access_key\\s*[:=]\\s*['\"]?[A-Za-z0-9/+=]{30,}['\"]?"),
]

assign_capture=re.compile(r"(?i)\\b(API_KEY|SECRET|TOKEN|PASSWORD|PASS|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|PRIVATE_KEY)\\b\\s*[:=]\\s*(['\"]?)([^\n\r#;]+?)\\2\\s*$")
slack_re=re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")
ghp_re=re.compile(r"ghp_[A-Za-z0-9]{20,}")
ghpat_re=re.compile(r"github_pat_[A-Za-z0-9_]{20,}")
auth_kw=re.compile(r"(?i)\\b(api[_-]?key|secret|token|password|pass|pwd|auth|authorization|bearer|aws_access_key_id|aws_secret_access_key|private_key)\\b")
# High-entropy heuristic regex (see report for explanation)
entropy_re=re.compile(r"[A-Za-z0-9/+=\\-_]{20,}")


def classify(s:str)->int:
    classes=0
    if re.search(r"[a-z]",s): classes+=1
    if re.search(r"[A-Z]",s): classes+=1
    if re.search(r"[0-9]",s): classes+=1
    if re.search(r"[^A-Za-z0-9]",s): classes+=1
    return classes


def redact_val(v:str)->str:
    v=v.strip().strip('"\'')
    if len(v)<=5:
        return v[:1]+'***'
    return v[:3]+'***'+v[-2:]

files=list(iter_files())
ext_counter=Counter()
for p in files:
    ext = p.suffix.lower() if p.name not in INCLUDE_NAMES else p.name
    ext_counter[ext]+=1

findings=[]
for p in files:
    try:
        text=p.read_text(encoding='utf-8',errors='ignore')
    except Exception:
        continue
    lines=text.splitlines()

    for idx,line in enumerate(lines, start=1):
        m=assign_capture.search(line)
        if m:
            key=m.group(1)
            val=m.group(3).strip()
            snippet=line.replace(val, redact_val(val))
            sev='high' if key.upper() in {'AWS_SECRET_ACCESS_KEY','PRIVATE_KEY','PASSWORD'} else 'med'
            findings.append((str(p),idx,snippet.strip(),sev,f"Hardcoded {key} assignment"))

        if re.search(r"BEGIN (RSA|EC|OPENSSH)? PRIVATE KEY", line):
            findings.append((str(p),idx,line.strip(),'high','Private key material header'))

        mb=re.search(r"(?i)Authorization\s*[:=]\s*['\"]?Bearer\s+([^'\"\s]+)", line)
        if mb:
            val=mb.group(1)
            findings.append((str(p),idx,line.replace(val, redact_val(val)).strip(),'high','Bearer token in Authorization header'))

        for mm in slack_re.finditer(line):
            val=mm.group(0)
            findings.append((str(p),idx,line.replace(val,redact_val(val)).strip(),'high','Slack token pattern'))

        for mm in ghp_re.finditer(line):
            val=mm.group(0)
            findings.append((str(p),idx,line.replace(val,redact_val(val)).strip(),'high','GitHub personal access token pattern'))

        for mm in ghpat_re.finditer(line):
            val=mm.group(0)
            findings.append((str(p),idx,line.replace(val,redact_val(val)).strip(),'high','GitHub fine-grained token pattern'))

        mg=re.search(r"AIza[0-9A-Za-z\-_]{35}", line)
        if mg:
            val=mg.group(0)
            findings.append((str(p),idx,line.replace(val,redact_val(val)).strip(),'high','Google API key pattern'))

        ms=re.search(r"sk_(live|test)_[0-9a-zA-Z]{10,}", line)
        if ms:
            val=ms.group(0)
            findings.append((str(p),idx,line.replace(val,redact_val(val)).strip(),'high','Stripe secret key pattern'))

        mj=re.search(r"[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+", line)
        if mj:
            val=mj.group(0)
            parts=val.split('.')
            if all(len(x)>=10 for x in parts):
                findings.append((str(p),idx,line.replace(val,redact_val(val)).strip(),'med','JWT-like token string'))

        ma=re.search(r"AKIA[0-9A-Z]{16}", line)
        if ma:
            val=ma.group(0)
            findings.append((str(p),idx,line.replace(val,redact_val(val)).strip(),'high','AWS access key id pattern'))

        mas=re.search(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{30,}['\"]?", line)
        if mas:
            whole=mas.group(0)
            vv=re.split(r"[:=]", whole,1)[1]
            findings.append((str(p),idx,line.replace(vv, redact_val(vv)).strip(),'high','AWS secret access key assignment'))

    # High-entropy heuristic near auth keywords (window +/-2 lines)
    for i,line in enumerate(lines):
        if not auth_kw.search(line):
            continue
        start=max(0,i-2); end=min(len(lines), i+3)
        window='\n'.join(lines[start:end])
        for tok in set(entropy_re.findall(window)):
            if len(tok)<20 or classify(tok)<3:
                continue
            for j in range(start,end):
                if tok in lines[j]:
                    findings.append((str(p), j+1, lines[j].replace(tok, redact_val(tok)).strip(),'med','High-entropy token-like string near auth keyword (>=20 chars, >=3 char classes)'))
                    break

# de-dup
seen=set(); uniq=[]
for f in findings:
    key=f[:3]
    if key in seen:
        continue
    seen.add(key)
    uniq.append(f)

report={
  'root': str(root),
  'total_files_scanned': len(files),
  'counts_by_extension': dict(sorted(ext_counter.items(), key=lambda x: x[0])),
  'files_scanned': [str(p) for p in sorted(files, key=lambda x: str(x))],
  'patterns_used': [
      {'group': g, 'pattern': rx} for g,rx in pattern_groups
  ],
  'high_entropy_heuristic': {
    'scope': 'within ±2 lines of auth keywords',
    'auth_keywords_regex': auth_kw.pattern,
    'token_candidate_regex': entropy_re.pattern,
    'rule': 'Flag tokens length >= 20 that contain at least 3 of 4 character classes: lowercase, uppercase, digit, symbol.',
    'note': 'This is an entropy-like proxy; it may miss secrets that are shorter or lack mixed classes and may flag random IDs.'
  },
  'findings': [
    {
      'absolute_path': a,
      'line_number': ln,
      'matched_snippet': sn,
      'severity': sev,
      'justification': just,
      'remediation': 'If real secret: rotate/revoke immediately; remove from repo; store in env vars or a secret manager; add relevant files/patterns to .gitignore; consider git history rewrite if committed.'
    } for a,ln,sn,sev,just in uniq
  ]
}

print(json.dumps(report, indent=2))
