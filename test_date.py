import json, datetime, re

def parse_ps_date(s: str):
    m=re.match(r"^\\/Date\(([-0-9]+)\)\\/$", s.strip())
    if not m:
        return s
    ms=int(m.group(1))
    dt=datetime.datetime.fromtimestamp(ms/1000, tz=datetime.timezone.utc)
    return dt.isoformat().replace('+00:00','Z')

print(parse_ps_date('/Date(1778951763573)/'))
