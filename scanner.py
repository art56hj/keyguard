"""Local defensive scanning; never return matched secret values or unredacted lines."""
from __future__ import annotations
import math,re,subprocess,os
from pathlib import Path
from collections import Counter
from dataclasses import asdict,dataclass
PATTERNS=[
 ("GitHub token",re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b"),"high","https://github.com/settings/tokens"),
 ("AWS access identifier",re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),"high","https://console.aws.amazon.com/iam/"),
 ("Private key",re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),"critical",""),
 ("API token",re.compile(r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[bpas]-[A-Za-z0-9-]{15,})\b"),"high","https://platform.openai.com/api-keys"),
 ("Bearer token",re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_./+=-]{16,}"),"high",""),
]
ASSIGN=re.compile(r"(?i)\b(?:api[_-]?key|secret|access[_-]?token|password|client[_-]?secret|auth[_-]?token)\b\s*[:=]\s*[\"']([^\"'\n]{12,256})[\"']")
STATIC=[
 ("Dynamic code execution",re.compile(r"\b(?:eval|exec)\s*\("),"medium","Avoid executing untrusted strings; use a parser or allowlisted operations."),
 ("Shell execution",re.compile(r"\bshell\s*=\s*True\b|\bchild_process\.exec\s*\("),"high","Use an argument array with shell disabled and validate inputs."),
 ("Disabled TLS checks",re.compile(r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false"),"high","Enable certificate verification; fix trust configuration."),
 ("HTML injection risk",re.compile(r"\.innerHTML\s*="),"medium","Prefer textContent or reviewed output sanitization."),
]
@dataclass
class Finding:
    category:str;severity:str;location:str;line:int;recommendation:str;revocation_url:str="";safe_fix:str=""
def entropy(s):return -sum((n/len(s))*math.log2(n/len(s)) for n in Counter(s).values()) if s else 0
def secret_spans(line):
    spans=[]
    for name,p,severity,url in PATTERNS:
        for m in p.finditer(line):spans.append((m.start(),m.end(),name,severity,url))
    for m in ASSIGN.finditer(line):
        candidate=m.group(1)
        if not candidate.lower().startswith(("your_", "example_", "placeholder","changeme","redacted")) and (entropy(candidate)>=3.2 or len(candidate)>=20):
            if not any(m.start(1)<b and m.end(1)>a for a,b,*_ in spans):spans.append((m.start(1),m.end(1),"High-entropy secret assignment","high",""))
    return sorted(spans)
def redact(text):
    # Multi-line PEM blocks must be removed entirely, then line-local tokens.
    text=re.sub(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\Z)","[REDACTED PRIVATE KEY]",text)
    lines=[]
    for line in text.splitlines():
        spans=secret_spans(line)
        for a,b,*_ in reversed(spans):line=line[:a]+"[REDACTED]"+line[b:]
        lines.append(line)
    return "\n".join(lines)
def scan_text(text,location="input",static=True):
    results=[]
    location=os.path.basename(location)[:100] if location=="input" else redact(location)[:200]
    for i,line in enumerate(text.splitlines(),1):
        for _,_,kind,severity,url in secret_spans(line):
            results.append(Finding(kind,severity,location,i,"Revoke or rotate the exposed credential; remove it from source and review usage.",url,"- [REDACTED SECRET]\n+ os.environ['CONFIGURED_SECRET']  # replace with appropriate secret-manager access"))
        if static:
            for name,p,severity,advice in STATIC:
                if p.search(line):results.append(Finding(name,severity,location,i,advice,"","Review and replace the unsafe pattern; no automatic edit is applied."))
    return results
def report(findings,truncated=False):
    weights={"critical":25,"high":12,"medium":5,"low":2}
    return {"risk_score":min(100,sum(weights[f.severity] for f in findings)),"findings":[asdict(f) for f in findings[:1000]],
            "exposed_secret_candidates":sum("secret" in f.category.lower() or bool(f.revocation_url) or f.category in ("Private key","Bearer token") for f in findings),
            "truncated":truncated or len(findings)>1000,"note":"Heuristic matches are candidates, not confirmed leaks. Never copy secret values into reports."}
def scan_repository(root,limit_files=2000,limit_bytes=8_000_000):
    root=Path(root).resolve()
    if not root.is_dir():raise ValueError("Repository root unavailable")
    findings=[];total=count=0;truncated=False
    for directory,dirs,files in os.walk(root,followlinks=False):
        dirs[:]=[d for d in dirs if d not in {".git","node_modules",".venv","venv","dist","build","__pycache__"} and not (Path(directory)/d).is_symlink()]
        for filename in files:
            p=Path(directory)/filename
            if p.is_symlink() or not (p.suffix in {".py",".js",".ts",".tsx",".jsx",".json",".yaml",".yml",".toml",".md",".txt",".ini"} or p.name.startswith(".env")):continue
            try:
                size=p.stat().st_size
                if count>=limit_files or total+size>limit_bytes:truncated=True;continue
                if size>500000:truncated=True;continue
                count+=1;total+=size
                findings.extend(scan_text(p.read_text(errors="replace"),str(p.relative_to(root))))
            except OSError:continue
    return report(findings,truncated)
def git_scan(root,history=False):
    root=Path(root).resolve()
    args=["git","-C",str(root),"log","--all","--max-count=100","-p","--no-ext-diff","--no-textconv"] if history else ["git","-C",str(root),"diff","--cached","--no-ext-diff","--no-textconv","--unified=0"]
    p=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    data=p.stdout.read(8_000_001)
    if len(data)>8_000_000:p.kill();truncated=True
    else:truncated=False
    try:code=p.wait(timeout=10)
    except subprocess.TimeoutExpired:p.kill();p.wait();raise ValueError("Git scan timed out")
    if code and not truncated:raise ValueError("Git command failed")
    findings=[];location="git history" if history else "staged diff"
    for line_no,line in enumerate(data[:8_000_000].decode(errors="replace").splitlines(),1):
        if line.startswith("diff --git "):location=redact(line[11:])[:200]
        elif line.startswith("+") and not line.startswith("+++"):
            for f in scan_text(line[1:],location,static=False):f.line=line_no;findings.append(f)
    return report(findings,truncated)
def canary():
    # Synthetic tokens generated from pieces; not credentials and never returned as findings.
    return 'API_KEY = "'+'kg_demo_'+'aZ7qM2nX8vR4sP1k'+'"\nresult = eval(user_input)\n'
