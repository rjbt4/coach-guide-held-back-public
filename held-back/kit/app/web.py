"""Thin web layer: local accounts, secure cookies, CSRF and server-side roles. Business rules live in core.service."""
from __future__ import annotations

import html
import json
import os
import secrets

try:  # local development only: read the private <kit>/.env; App Service uses app settings
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env"))
except ImportError:
    pass

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from core.adviser import FoundryAdviser
from core.calc import Calculator
from core.security import ABSOLUTE_SECONDS, Sessions, csrf_ok
from core.service import DECISIONS, MAX_PACKET, PROPOSED, Forbidden, Service, ServiceError, Unauthorized
from core.store import from_environment

service = Service(from_environment(), Calculator(), FoundryAdviser())
sessions = Sessions()
SECURE = os.environ.get("COOKIE_SECURE", "true").lower() != "false"
COOKIE = "__Host-session" if SECURE else "session"
PRELOGIN = "__Host-prelogin" if SECURE else "prelogin"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
e = html.escape


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                   "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def wants_json(request: Request) -> bool:
    return "application/json" in request.headers.get("accept", "")


@app.exception_handler(ServiceError)
async def service_error(request: Request, error: ServiceError):
    if wants_json(request):
        return JSONResponse({"error": error.message, "status": error.status}, status_code=error.status)
    return HTMLResponse(page("Request refused", f"<p class=err>{e(error.message)}</p><p><a href='/'>Back</a></p>"),
                        status_code=error.status)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, error: RequestValidationError):
    return JSONResponse({"error": "Invalid or missing fields.", "status": 400}, status_code=400)


def current(request: Request):
    session = sessions.get(request.cookies.get(COOKIE))
    actor = service.actor(session["username"]) if session else None
    return session, actor


def authorize_post(request: Request, csrf: str | None):
    """Anonymous callers fall through to the service (401 + denial record); signed-in callers need a valid CSRF token."""
    session, actor = current(request)
    if session and not csrf_ok(session["csrf"], request.headers.get("X-CSRF-Token") or csrf):
        raise Forbidden("CSRF check failed.")
    return actor


def done(request: Request, data: dict, location: str, status: int = 200):
    if wants_json(request):
        return JSONResponse(data, status_code=status)
    return RedirectResponse(location, status_code=303)


# ------------------------------------------------------------------ pages
STYLE = """body{font-family:Segoe UI,Arial,sans-serif;margin:24px;max-width:1200px}table{border-collapse:collapse;margin:8px 0}
td,th{border:1px solid #ccc;padding:4px 8px;font-size:13px;text-align:left}th{background:#f3f3f3}.err{color:#a4262c}
.ok{color:#107c10}code{font-size:12px;word-break:break-all}textarea,input[type=text]{width:420px}.box{border:1px solid #ddd;padding:10px;margin:10px 0}
pre{white-space:pre-wrap;background:#fafafa;padding:8px;border:1px solid #eee}"""


def page(title: str, body: str, session=None, actor=None) -> str:
    who = ""
    if actor:
        who = (f"<form method=post action=/logout style='float:right'>{e(actor['username'])} ({e(actor['role'])}) "
               f"<input type=hidden name=csrf value='{e(session['csrf'])}'><button>Sign out</button></form>")
    return (f"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"<title>{e(title)}</title><style>{STYLE}</style></head><body>{who}<h1>{e(title)}</h1>"
            f"<p><a href='/'>Home</a> - Adatum scheduling investigations (synthetic data, advisory only)</p>{body}</body></html>")


def hidden(session) -> str:
    return f"<input type=hidden name=csrf value='{e(session['csrf'])}'>"


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/login", response_class=HTMLResponse)
def login_form(error: str | None = None):
    token = secrets.token_urlsafe(32)
    body = (f"{'<p class=err>' + e(error) + '</p>' if error else ''}"
            f"<form method=post action=/login><input type=hidden name=csrf value='{token}'>"
            f"<p>Username <input name=username autocomplete=username></p>"
            f"<p>Password <input name=password type=password autocomplete=current-password></p><button>Sign in</button></form>")
    response = HTMLResponse(page("Sign in", body))
    response.set_cookie(PRELOGIN, token, httponly=True, secure=SECURE, samesite="strict", max_age=900)
    return response


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), csrf: str = Form(...)):
    if not csrf_ok(request.cookies.get(PRELOGIN), csrf):
        raise Forbidden("CSRF check failed.")
    try:
        actor = service.authenticate(username, password)
    except Unauthorized as error:
        if wants_json(request):
            raise
        return HTMLResponse(page("Sign in", f"<p class=err>{e(error.message)}</p><p><a href=/login>Try again</a></p>"),
                            status_code=401)
    sid, token = sessions.create(actor["username"])
    response = done(request, {"username": actor["username"], "role": actor["role"], "csrf": token}, "/")
    response.set_cookie(COOKIE, sid, httponly=True, secure=SECURE, samesite="strict", max_age=ABSOLUTE_SECONDS)
    response.delete_cookie(PRELOGIN)
    return response


@app.post("/logout")
def logout(request: Request, csrf: str | None = Form(None)):
    authorize_post(request, csrf)
    sessions.destroy(request.cookies.get(COOKIE))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE)
    return response


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    session, actor = current(request)
    if not actor:
        return RedirectResponse("/login", status_code=303)
    state = service.state()
    policies = "".join(f"<tr><td>{p['Id']}</td><td>{e(p['ApprovedBy'])}</td><td>{e(p['ApprovedAt'])}</td>"
                       f"<td>{e(p.get('Note', ''))}</td></tr>" for p in state["Policies"]) or "<tr><td colspan=4>None approved</td></tr>"
    criteria = (f"{PROPOSED['AbsoluteHours']} gross absolute hours, or {int(PROPOSED['RelativeFraction'] * 100)}% with a "
                f"{PROPOSED['MinimumBaselineHours']}-hour minimum baseline; {PROPOSED['RecurringWeeks']} consecutive comparable weeks")
    approve = ""
    if actor["role"] == "manager":
        approve = (f"<form method=post action=/policies/approve class=box>{hidden(session)}<b>Approve significance policy</b>"
                   f"<p>Criteria: {e(criteria)}. Shortfalls are separate alerts. Criteria guide investigation only.</p>"
                   f"<p>Approval note <input type=text name=note required maxlength=500></p><button>Approve as {e(actor['username'])}</button></form>")
    runs = "".join(f"<tr><td><a href='/runs/{r['Id']}'>{r['Id']}</a></td><td>{e(r['Label'])}</td><td>{e(r['At'])}</td>"
                   f"<td>{e(r['Actor'])}</td><td>{r['PolicyId']} {'approved' if r['PolicyApproved'] else 'UNAPPROVED'}</td>"
                   f"<td><code>{e(r['ReportDigest'][:16])}...</code></td><td>{len(r['Decisions'])}</td></tr>"
                   for r in reversed(state["Runs"])) or "<tr><td colspan=7>No comparisons yet</td></tr>"
    body = (f"<h2>Approved policies</h2><table><tr><th>Id</th><th>Approved by</th><th>At (UTC)</th><th>Note</th></tr>{policies}</table>"
            f"{approve}<h2>Submit an evidence packet</h2><form method=post action=/runs enctype=multipart/form-data class=box>"
            f"{hidden(session)}<input type=file name=packet accept=.json required> <button>Calculate</button></form>"
            f"<h2>Comparison runs</h2><table><tr><th>Run</th><th>Packet</th><th>At (UTC)</th><th>By</th><th>Policy</th>"
            f"<th>Report digest</th><th>Decisions</th></tr>{runs}</table>")
    return page("Scheduling investigations", body, session, actor)


@app.get("/runs/{run_id}", response_class=HTMLResponse)
def run_page(request: Request, run_id: int):
    session, actor = current(request)
    if not actor:
        return RedirectResponse("/login", status_code=303)
    state = service.state()
    run = service._run(state, run_id)
    report = service.report(run)
    manager = actor["role"] == "manager"
    rows = []
    for f in report["Findings"]:
        prior = [d for d in run["Decisions"] if d["FindingId"] == f["Id"]]
        history = "<br>".join(f"#{d['Id']} {e(d['Decision'])} by {e(d['Actor'])} {e(d['At'])}: {e(d['Reason'])}"
                              f"{' (supersedes #' + str(d['Supersedes']) + ')' if d.get('Supersedes') else ''}" for d in prior)
        form = ""
        if manager and run["PolicyApproved"]:
            options = "".join(f"<option>{d}</option>" for d in DECISIONS)
            supersede = (f"<label><input type=checkbox name=supersedes value={prior[-1]['Id']}> supersede #{prior[-1]['Id']}</label>"
                         if prior else "")
            form = (f"<form method=post action=/runs/{run_id}/reviews>{hidden(session)}"
                    f"<input type=hidden name=finding_id value={f['Id']}><input type=hidden name=expected_version value={len(prior)}>"
                    f"<input type=hidden name=digest value='{e(run['ReportDigest'])}'><input type=hidden name=policy_id value={run['PolicyId']}>"
                    f"<select name=decision>{options}</select> <input type=text name=reason required maxlength=500 placeholder='Reason'> "
                    f"{supersede} <button>Record</button></form>")
        pct = "n/a" if f["Percent"] is None else f"{float(f['Percent']):.1f}"
        rows.append(f"<tr><td>{f['Id']}</td><td>{e(f['Date'])}</td><td>{e(f['Location'])}</td><td>{e(f['Role'])}</td>"
                    f"<td>{f['BaselineHours']}</td><td>{f['PublishedHours']}</td><td>{f['NetHours']}</td><td>{f['AbsoluteHours']}</td>"
                    f"<td>{pct}</td><td>{f['ShortfallHours']}</td><td>{f['ConsecutiveWeeks']}</td><td>{f['Significant']}</td>"
                    f"<td>{f['Priority']}</td><td>{history}{form}</td></tr>")
    status = ("<p class=ok>Bound to manager-approved policy "
              f"{run['PolicyId']} ({e(report['Policy']['ApprovedBy'])}, {e(report['Policy']['ApprovedAt'])}).</p>"
              if run["PolicyApproved"] else
              "<p class=err>UNAPPROVED policy: findings are not ranked and cannot be reviewed.</p>"
              + (f"<form method=post action=/runs/{run_id}/bind>{hidden(session)}<button>Create new comparison under the latest "
                 f"approved policy</button></form>" if state["Policies"] else ""))
    answers = "".join(
        f"<div class=box><b>#{r['Id']} {e(r['Status'].upper())}</b> - {e(r['Actor'])} {e(r['At'])} - agent {e(r['Agent'])} "
        f"v{e(str(r['AgentVersion']))} - response <code>{e(str(r['ResponseId']))}</code><br><i>{e(r['Question'])}</i>"
        + (f"<pre>{e(r['Answer'])}</pre>" if r["Answer"] else f"<p class=err>No answer shown: {e(str(r['Error']))} {e(str(r['CitationProblems']))}</p>")
        + "</div>" for r in reversed(run["Responses"]))
    body = (f"<p>Packet: <b>{e(run['Label'])}</b> - submitted by {e(run['Actor'])} at {e(run['At'])}</p>"
            f"<p>Source hash <code>{e(run['SourceHash'])}</code><br>Report digest <code>{e(run['ReportDigest'])}</code><br>"
            f"Calculation {e(run['CalculationVersion'])} - <a href='/runs/{run_id}/report.json'>full report</a></p>{status}"
            f"<h2>Findings (deterministic)</h2><table><tr><th>Id</th><th>Date</th><th>Location</th><th>Role</th><th>Optimized h</th>"
            f"<th>Published h</th><th>Net</th><th>Gross</th><th>Net %</th><th>Shortfall</th><th>Weeks</th><th>Significant</th>"
            f"<th>Priority</th><th>Manager review (append-only)</th></tr>{''.join(rows)}</table>"
            f"<h2>Ask the adviser (advisory only)</h2><form method=post action=/runs/{run_id}/ask class=box>{hidden(session)}"
            f"<input type=text name=question required maxlength=500 value='What should a manager investigate?'> <button>Ask</button></form>{answers}")
    return page(f"Comparison run {run_id}", body, session, actor)


@app.get("/runs/{run_id}/report.json")
def report_json(request: Request, run_id: int):
    _, actor = current(request)
    if not actor:
        raise Unauthorized("Sign in first.")
    run = service._run(service.state(), run_id)
    return Response(service.store.get(f"reports/{run['ReportDigest']}.json"), media_type="application/json")


# ------------------------------------------------------------------ actions
@app.post("/runs")
async def submit(request: Request, packet: UploadFile = File(...), csrf: str | None = Form(None)):
    actor = authorize_post(request, csrf)
    data = await packet.read(MAX_PACKET + 1)
    run = service.ingest(actor, data)
    return done(request, run, f"/runs/{run['Id']}", 201)


@app.post("/policies/approve")
def approve(request: Request, note: str = Form(""), csrf: str | None = Form(None)):
    actor = authorize_post(request, csrf)
    return done(request, service.approve_policy(actor, note), "/", 201)


@app.post("/runs/{run_id}/bind")
def bind(request: Request, run_id: int, csrf: str | None = Form(None)):
    actor = authorize_post(request, csrf)
    run = service.bind_to_policy(actor, run_id)
    return done(request, run, f"/runs/{run['Id']}", 201)


@app.post("/runs/{run_id}/ask")
def ask(request: Request, run_id: int, question: str = Form(""), csrf: str | None = Form(None)):
    actor = authorize_post(request, csrf)
    record = service.ask(actor, run_id, question)
    return done(request, record, f"/runs/{run_id}", 201 if record["Status"] == "succeeded" else 502)


@app.post("/runs/{run_id}/reviews")
def review(request: Request, run_id: int, finding_id: int = Form(...), decision: str = Form(...),
           reason: str = Form(""), expected_version: int = Form(...), digest: str = Form(...),
           policy_id: int = Form(...), supersedes: int | None = Form(None), csrf: str | None = Form(None)):
    # Any client-supplied "role" field is ignored: the role comes from the stored account only.
    actor = authorize_post(request, csrf)
    record = service.review(actor, run_id, finding_id, decision, reason, expected_version, digest, policy_id, supersedes)
    return done(request, record, f"/runs/{run_id}", 201)


# ------------------------------------------------------------------ evidence API (read-only)
@app.get("/api/state")
def api_state(request: Request):
    _, actor = current(request)
    if not actor:
        raise Unauthorized("Sign in first.")
    state = service.state()
    ok, message = service.verify_ledger()
    return {"policies": state["Policies"], "runs": state["Runs"], "denials": state["Denials"][-50:],
            "ledger": {"intact": ok, "message": message, "entries": len(state["Ledger"])}}
