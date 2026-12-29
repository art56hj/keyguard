import hashlib
from scanner import scan_text,redact,report,canary,scan_repository
from breach import count_match
def test_canary_detected():
    code=canary();r=report(scan_text(code));assert r["exposed_secret_candidates"]==1
    assert "kg_demo_" not in str(r) and r["risk_score"]>0
def test_redaction():
    assert "kg_demo_" not in redact(canary())
def test_multiline():
    assert "SYNTHETICPRIVATE" not in redact("-----BEGIN PRIVATE KEY-----\nSYNTHETICPRIVATE\n-----END PRIVATE KEY-----")
def test_static():
    assert any(x.category=="Disabled TLS checks" for x in scan_text("requests.get(url, verify=False)"))
def test_clean():
    assert report(scan_text("count = 12"))["risk_score"]==0
def test_hibp_suffix():
    h=hashlib.sha1(b"fixture").hexdigest().upper()
    assert count_match(h,h[5:]+":3\n"+"A"*35+":0")==3
def test_repo(tmp_path):
    p=tmp_path/"demo.py";p.write_text(canary())
    assert scan_repository(tmp_path)["exposed_secret_candidates"]==1

def test_api_and_breach_mock():
    import asyncio,httpx
    from breach import range_lookup
    from fastapi.testclient import TestClient
    from backend import app
    c=TestClient(app)
    r=c.post("/api/scan",json={"text":canary()});assert r.status_code==200 and "kg_demo_" not in r.text
    async def run():
        def mock(req):
            assert req.url.path=="/range/ABCDE" and req.headers["Add-Padding"]=="true"
            return httpx.Response(200,text="F"*35+":0")
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock)) as client:
            assert (await range_lookup("ABCDE",client)).endswith(":0")
    asyncio.run(run())
