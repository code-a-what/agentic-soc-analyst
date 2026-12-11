import os, json, asyncio, time
from typing import Optional
from xml.sax.saxutils import escape

from fastapi import FastAPI, Header, HTTPException, Form, Depends
from fastapi.responses import HTMLResponse, StreamingResponse, Response
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()
from . import store, pipeline, agents, features  # noqa: E402

store.init()
app = FastAPI(title="Agentic SOC Analyst")
API_KEY = os.environ.get("SOC_API_KEY", "")
_clients: list = []
_loop = None
HERE = os.path.dirname(__file__)


class MessageIn(BaseModel):
    channel: str = "email"
    subject: str = ""
    body: str = ""
    sender: str = ""
    reply_to: str = ""
    auth: str = ""
    raw: Optional[str] = None          # full RFC822 text (optional, overrides the fields above)
    ext_id: Optional[str] = None       # e.g. Gmail message id, used for de-duplication


class FeedbackIn(BaseModel):
    id: int
    verdict: str  # "phish" | "safe"


def check_key(k):
    if API_KEY and k != API_KEY:
        raise HTTPException(401, "bad api key")


def auth(x_api_key: str = Header(default=""), key: str = ""):
    check_key(x_api_key or key)


def broadcast(evt: dict):
    for q in list(_clients):
        _loop.call_soon_threadsafe(q.put_nowait, evt)


def run(msg: MessageIn) -> dict:
    d = msg.model_dump()
    if msg.raw:
        p = features.parse_raw_email(msg.raw)
        d.update(subject=p["subject"], body=p["body"], sender=p["from"], reply_to=p["reply_to"], auth=p["auth"])
    if msg.ext_id:
        hit = store.find_ext(msg.ext_id)
        if hit:
            return {"id": hit[0], "cached": True, **hit[1]}
    res = pipeline.analyze(d)
    mid = store.save(d, res, msg.ext_id)
    out = {"id": mid, "cached": False, **res}
    broadcast({"id": mid, "ts": time.time(), "channel": d["channel"], "sender": d["sender"], "subject": d["subject"],
               "score": res["triage"]["risk_score"], "level": res["triage"]["risk_level"],
               "action": res["response"]["recommended_action"], "explanation": res["response"]["explanation"]})
    return out


@app.on_event("startup")
async def _start():
    global _loop
    _loop = asyncio.get_running_loop()


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/analyze")
def analyze(msg: MessageIn, x_api_key: str = Header(default="")):
    check_key(x_api_key)
    return run(msg)


@app.post("/sms")
def sms(From: str = Form(""), Body: str = Form("")):
    """Twilio SMS webhook: point your Twilio number's 'A message comes in' URL here."""
    res = run(MessageIn(channel="sms", sender=From, body=Body))
    r, t = res["response"], res["triage"]
    icon = {"allow": "OK", "warn_user": "CAUTION", "quarantine": "DANGER"}[r["recommended_action"]]
    text = f"[SOC {icon}] {t['risk_score']:.0%} risk. {r['explanation']}"[:300]
    return Response(f"<?xml version='1.0'?><Response><Message>{escape(text)}</Message></Response>",
                    media_type="application/xml")


@app.post("/feedback")
def feedback(fb: FeedbackIn, x_api_key: str = Header(default="")):
    check_key(x_api_key)
    if fb.verdict not in ("phish", "safe"):
        raise HTTPException(400, "verdict must be phish|safe")
    store.set_feedback(fb.id, fb.verdict)
    out = {"ok": True, "trusted_domain": None}
    if fb.verdict == "safe":
        res = store.get_result(fb.id) or {}
        dom = res.get("features", {}).get("sender_domain")
        if dom and dom in store.trusted_domains():
            out["trusted_domain"] = dom
    return out


class StatsIn(BaseModel):
    hours: int = 24


@app.post("/stats")
def stats(body: StatsIn, x_api_key: str = Header(default="")):
    check_key(x_api_key)
    return store.summary(body.hours)


@app.post("/digest")
def digest(body: StatsIn, x_api_key: str = Header(default="")):
    """Plain-text + HTML summary that the Gmail add-on emails to you every morning."""
    check_key(x_api_key)
    s = store.summary(body.hours)
    p, fb = s["period"], s["feedback"]
    agree = f"{fb['agreement']:.0%}" if fb["agreement"] is not None else "n/a"
    lines = [f"SOC Analyst digest - last {p['hours']} hours", "",
             f"Scanned: {p['scanned']}   Flagged: {p['flagged']}   "
             f"Moved to SOC/Phishing: {p['moved']}   Caution: {p['caution']}", ""]
    if s["moved_items"]:
        lines.append("Moved out of your inbox (nothing is deleted). If one was a mistake, open the "
                     "SOC/Phishing label, open the mail and press 'Not phishing - restore':")
        lines += [f"  - {round(m['score'] * 100)}%  {m['sender'][:50]}  |  {m['subject'][:70]}" for m in s["moved_items"]]
    else:
        lines.append("Nothing was moved out of your inbox.")
    lines += ["", "Recurring flagged sender domains: " +
              (", ".join(f"{d['domain']} ({d['count']})" for d in s["top_domains"]) or "none yet"),
              f"Your feedback: {fb['n']} label(s); the agent agreed with you on {agree}.",
              f"Senders you trust: {', '.join(s['trusted']) or 'none yet'}",
              f"Retuning {'is available' if fb['n'] >= 6 else 'needs ' + str(6 - fb['n']) + ' more labels'}."]
    text = "\n".join(lines)
    html = "<pre style='font-family:Times New Roman,serif;font-size:14px;color:#000'>" + escape(text) + "</pre>"
    return {"subject": f"SOC digest: {p['scanned']} scanned, {p['flagged']} flagged, {p['moved']} moved",
            "text": text, "html": html}


@app.post("/retune")
def retune(x_api_key: str = Header(default="")):
    check_key(x_api_key)
    return agents.retune()


@app.get("/api/recent", dependencies=[Depends(auth)])
def recent():
    return {"items": store.recent(60), "stats": store.stats()}


@app.get("/api/message/{mid}", dependencies=[Depends(auth)])
def message(mid: int):
    for r in store.history(False, 5000):
        if r["id"] == mid:
            return json.loads(r["result"])
    raise HTTPException(404)


@app.get("/events", dependencies=[Depends(auth)])
async def events():
    q: asyncio.Queue = asyncio.Queue()
    _clients.append(q)

    async def gen():
        try:
            yield ": hello\n\n"
            while True:
                try:
                    e = await asyncio.wait_for(q.get(), 15)
                    yield f"data: {json.dumps(e)}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            _clients.remove(q)
    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/", response_class=HTMLResponse)
def console():
    return open(os.path.join(HERE, "static", "console.html"), encoding="utf-8").read()
