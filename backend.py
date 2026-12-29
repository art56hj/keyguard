from pathlib import Path
import os,json
import httpx
from fastapi import FastAPI,HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel,Field
from scanner import scan_text,report,scan_repository,git_scan,canary
from breach import range_lookup
app=FastAPI(title="KeyGuard",version="1.0")
CHECKLIST=["Rotate exposed credentials at their official provider.","Review credential access and recent activity.","Use a secret manager or environment variables; do not commit .env.","Enable MFA or passkeys and securely store recovery methods.","Remove leaked data from history only with a reviewed remediation plan."]
class Code(BaseModel):
    text:str=Field(max_length=500000)
class Consent(BaseModel):
    authorized:bool=False;history:bool=False
@app.get("/demo")
def demo():return {"code":canary(),"notice":"Synthetic canary only; not a working credential."}
@app.post("/api/scan")
def scan(req:Code):return report(scan_text(req.text))
@app.post("/api/repository")
def repository(req:Consent):
    root=os.getenv("KEYGUARD_REPO_ROOT")
    if not req.authorized or not root:raise HTTPException(400,detail="Set KEYGUARD_REPO_ROOT and explicitly confirm authorization.")
    try:return git_scan(root,True) if req.history else scan_repository(root)
    except ValueError as e:raise HTTPException(400,detail=str(e)) from e
@app.get("/api/hygiene")
def hygiene():return {"checklist":CHECKLIST}
@app.get("/api/breach/{prefix}",response_class=PlainTextResponse)
async def breach(prefix:str):
    try:return await range_lookup(prefix)
    except ValueError as e:raise HTTPException(400,detail=str(e)) from e
    except httpx.HTTPError as e:raise HTTPException(502,detail="Breach service unavailable.") from e
@app.post("/api/advice")
async def advice(req:Code):
    model=os.getenv("KEYGUARD_OLLAMA_MODEL")
    if not model:raise HTTPException(400,detail="Configure an optional local Ollama model first.")
    # Only aggregate category/severity/count metadata reaches the model; never raw code, paths or keys.
    findings=scan_text(req.text)
    counts={}
    for f in findings:counts[(f.category,f.severity)]=counts.get((f.category,f.severity),0)+1
    safe=[{"category":k[0],"severity":k[1],"count":v} for k,v in counts.items()]
    async with httpx.AsyncClient(trust_env=False,timeout=90) as c:
        try:
            r=await c.post("http://127.0.0.1:11434/api/chat",json={"model":model,"stream":False,"messages":[{"role":"system","content":"Give concise defensive hygiene guidance based only on counts. Do not invent findings."},{"role":"user","content":json.dumps(safe)}]});r.raise_for_status()
            return {"advice":r.json()["message"]["content"],"metadata_only":True}
        except (httpx.HTTPError,KeyError,ValueError) as e:raise HTTPException(502,detail="Local advisor unavailable") from e
