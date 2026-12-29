"""HIBP range lookup; only a SHA-1 prefix is sent. Full password is never sent to the API."""
import re
import httpx
async def range_lookup(prefix,client=None):
    if not re.fullmatch(r"[0-9A-Fa-f]{5}",prefix):raise ValueError("Expected exactly 5 hexadecimal characters")
    p=prefix.upper()
    async def fetch(c):
        r=await c.get("https://api.pwnedpasswords.com/range/"+p,headers={"Add-Padding":"true","User-Agent":"KeyGuard-local"},timeout=15)
        r.raise_for_status()
        return r.text
    if client is not None:return await fetch(client)
    async with httpx.AsyncClient() as c:return await fetch(c)
def count_match(full_hash,response):
    if not re.fullmatch(r"[0-9A-Fa-f]{40}",full_hash):raise ValueError("Invalid SHA-1")
    suffix=full_hash.upper()[5:]
    for l in response.splitlines():
        a,sep,b=l.partition(":")
        if sep and a.upper()==suffix and b.isdigit():return int(b)
    return 0
