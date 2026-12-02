import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

TARGETS=(("go","github.com/zricethezav/gitleaks/v8","8.30.0"),
         ("go","github.com/open-policy-agent/opa","1.23.0"),
         ("npm","promptfoo","0.126.0"),
         ("pip","mcp-contextforge-gateway","1.1.2"))
MAX_BYTES=8*1024*1024


def project(data):
    if type(data) is not list or len(data)>=100:
        raise ValueError("incomplete advisory page")
    rows=[]
    for item in data:
        identifier=item["ghsa_id"]
        severity=item["severity"]
        if (type(identifier) is not str or not re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}",identifier)
                or severity not in ("low","moderate","high","critical","unknown")):
            raise ValueError("invalid advisory record")
        if item.get("withdrawn_at") is None:
            rows.append({"id":identifier,"severity":severity})
    return sorted(rows,key=lambda row:row["id"])


def lookup(ecosystem,package,version):
    query=urlencode({"ecosystem":ecosystem,"affects":package+"@"+version,"type":"reviewed","per_page":100})
    request=Request("https://api.github.com/advisories?"+query,
                    headers={"Accept":"application/vnd.github+json","User-Agent":"aap-advisory-monitor/1"})
    with urlopen(request,timeout=20) as response:
        if response.status!=200 or response.headers.get("Link"):
            raise ValueError("incomplete advisory response")
        raw=response.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:
        raise ValueError("advisory response exceeds limit")
    return project(json.loads(raw))


def main():
    rows=[]
    for ecosystem,package,version in TARGETS:
        row={"ecosystem":ecosystem,"package":package,"version":version}
        try:
            row["advisories"]=lookup(ecosystem,package,version)
            row["status"]="review_required" if row["advisories"] else "no_reviewed_matches"
        except (OSError,ValueError,KeyError,TypeError):
            row["status"]="unavailable"
        rows.append(row)
    report={"schema_version":"aap-advisory-monitor/1","observed_at":datetime.now(timezone.utc).isoformat(),
            "source":"GitHub reviewed advisories","scope":"selected external tools and references",
            "complete_transitive_coverage":False,"production_certified":False,"targets":rows}
    print(json.dumps(report,sort_keys=True,indent=2))
    return 1 if any(r["status"]!="no_reviewed_matches" for r in rows) else 0


if __name__=="__main__":
    raise SystemExit(main())
