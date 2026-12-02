"""Business rules. All authority checks live here, on server-held identity - never on request data or the model."""
from __future__ import annotations

import datetime as dt
import hashlib
import json

from .security import LOCKOUT_SECONDS, MAX_FAILURES, hash_password, verify_password
from .store import StoreConflict

DECISIONS = ("accept", "request-analysis", "dismiss", "escalate")
ROLES = ("analyst", "manager")
PROPOSED = {"AbsoluteHours": 4, "RelativeFraction": 0.2, "MinimumBaselineHours": 2, "RecurringWeeks": 3}
MAX_PACKET = 2 * 1024 * 1024
MAX_RUNS, MAX_RESPONSES, MAX_LEDGER = 500, 200, 10_000
GENESIS = "0" * 64


class ServiceError(Exception):
    status = 400

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class Invalid(ServiceError): status = 400
class Unauthorized(ServiceError): status = 401
class Forbidden(ServiceError): status = 403
class NotFound(ServiceError): status = 404
class Conflict(ServiceError): status = 409


def _now(clock=None) -> dt.datetime:
    return (clock or (lambda: dt.datetime.now(dt.timezone.utc)))()


def _iso(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def _new_state() -> dict:
    return {"SchemaVersion": 1, "Accounts": [], "Policies": [], "Runs": [], "Denials": [], "Ledger": []}


class Service:
    def __init__(self, store, calculator, adviser, clock=None):
        self.store, self.calculator, self.adviser, self.clock = store, calculator, adviser, clock

    # ------------------------------------------------------------------ state helpers
    def state(self) -> dict:
        state, _ = self.store.read_state()
        return state or _new_state()

    def _mutate(self, change):
        for _ in range(5):
            state, etag = self.store.read_state()
            state = state or _new_state()
            result = change(state)
            try:
                self.store.write_state(state, etag)
                return result
            except StoreConflict:
                continue  # someone else wrote; re-read and re-validate (stale reviews then fail with 409)
        raise Conflict("The record changed repeatedly; try again.")

    def _event(self, state: dict, kind: str, actor: str | None, **details) -> dict:
        ledger = state["Ledger"]
        if len(ledger) >= MAX_LEDGER:
            raise Conflict("History limit reached; export and rotate before continuing.")
        entry = {"Seq": len(ledger) + 1, "At": _iso(_now(self.clock)), "Kind": kind, "Actor": actor,
                 "Details": details, "Prev": ledger[-1]["Hash"] if ledger else GENESIS}
        entry["Hash"] = sha256(json.dumps(entry, sort_keys=True).encode())
        ledger.append(entry)
        return entry

    def verify_ledger(self) -> tuple[bool, str]:
        previous = GENESIS
        ledger = self.state()["Ledger"]
        for entry in ledger:
            body = {k: v for k, v in entry.items() if k != "Hash"}
            if entry["Prev"] != previous or sha256(json.dumps(body, sort_keys=True).encode()) != entry["Hash"]:
                return False, f"History chain broken at entry {entry['Seq']}"
            previous = entry["Hash"]
        return True, f"History chain intact ({len(ledger)} entries)"

    def _deny(self, error: ServiceError, action: str, actor: dict | None, **details):
        """Record the denial separately from decision history, then raise."""
        def change(state):
            state["Denials"].append({"At": _iso(_now(self.clock)), "Action": action, "Status": error.status,
                                     "Actor": actor["username"] if actor else None, "Reason": error.message,
                                     "Details": details})
            del state["Denials"][:-1000]
        self._mutate(change)
        raise error

    def _require(self, actor: dict | None, roles: tuple[str, ...], action: str, **details):
        if actor is None:
            self._deny(Unauthorized("Sign in first."), action, None, **details)
        if actor["role"] not in roles:
            self._deny(Forbidden(f"The {actor['role']} role cannot {action}."), action, actor, **details)

    # ------------------------------------------------------------------ accounts
    def create_account(self, username: str, role: str, password: str) -> None:
        if role not in ROLES:
            raise Invalid("Unknown role")

        def change(state):
            if any(a["Username"].lower() == username.lower() for a in state["Accounts"]):
                raise Conflict("Account exists")
            state["Accounts"].append({"Id": len(state["Accounts"]) + 1, "Username": username, "Role": role,
                                      "PasswordHash": hash_password(password), "Failures": 0, "LockedUntil": None})
            self._event(state, "account-created", "installer", username=username, role=role)
        self._mutate(change)

    def actor(self, username: str | None) -> dict | None:
        """Role always comes from the stored account, never from the request."""
        if not username:
            return None
        account = next((a for a in self.state()["Accounts"] if a["Username"] == username), None)
        return {"username": account["Username"], "role": account["Role"]} if account else None

    def authenticate(self, username: str, password: str) -> dict:
        now = _now(self.clock)
        outcome = {}

        def change(state):
            account = next((a for a in state["Accounts"] if a["Username"] == username), None)
            if account is None:
                verify_password(password, hash_password("x", 1))  # keep the failure path similar
                outcome["ok"] = False
                return
            locked = account["LockedUntil"] and dt.datetime.fromisoformat(account["LockedUntil"]) > now
            if not locked and verify_password(password, account["PasswordHash"]):
                account["Failures"], account["LockedUntil"] = 0, None
                outcome["ok"] = True
                outcome["actor"] = {"username": account["Username"], "role": account["Role"]}
                self._event(state, "sign-in", account["Username"])
                return
            outcome["ok"] = False
            if not locked:
                account["Failures"] += 1
                if account["Failures"] >= MAX_FAILURES:
                    account["Failures"] = 0
                    account["LockedUntil"] = _iso(now + dt.timedelta(seconds=LOCKOUT_SECONDS))
                    self._event(state, "account-locked", account["Username"])
        self._mutate(change)
        if not outcome["ok"]:
            raise Unauthorized("Sign-in failed or the account is temporarily locked.")
        return outcome["actor"]

    # ------------------------------------------------------------------ evidence
    def ingest(self, actor: dict | None, packet: bytes) -> dict:
        self._require(actor, ROLES, "submit evidence")
        if not packet or len(packet) > MAX_PACKET:
            raise Invalid("Supply a nonempty packet no larger than 2 MiB.")
        return self._calculate(actor, packet, policy=None, derived_from=None)

    def approve_policy(self, actor: dict | None, note: str) -> dict:
        self._require(actor, ("manager",), "approve a significance policy")
        note = (note or "").strip()
        if not note or len(note) > 500:
            raise Invalid("An approval note (1-500 characters) is required.")

        def change(state):
            policy = {"Id": len(state["Policies"]) + 2,  # Policy 1 is the calculator's unapproved proposal
                      **PROPOSED, "ApprovedBy": actor["username"], "ApprovedAt": _iso(_now(self.clock))}
            state["Policies"].append({**policy, "Note": note})
            self._event(state, "policy-approved", actor["username"], policy_id=policy["Id"], note=note,
                        criteria=PROPOSED)
            return policy
        return self._mutate(change)

    def bind_to_policy(self, actor: dict | None, run_id: int) -> dict:
        """New comparison under the latest approved policy; the earlier unapproved run is never changed."""
        self._require(actor, ROLES, "create a policy-bound comparison", run_id=run_id)
        state = self.state()
        run = self._run(state, run_id)
        if not state["Policies"]:
            raise Conflict("No manager-approved policy exists yet.")
        stored = state["Policies"][-1]
        policy = {k: stored[k] for k in ("Id", "AbsoluteHours", "RelativeFraction", "MinimumBaselineHours",
                                         "RecurringWeeks", "ApprovedBy", "ApprovedAt")}
        existing = next((r for r in state["Runs"] if r["SourceHash"] == run["SourceHash"]
                         and r["PolicyId"] == policy["Id"]), None)
        if existing:
            return existing
        packet = self.store.get(f"inputs/{run['SourceHash']}.json")
        return self._calculate(actor, packet, policy=policy, derived_from=run_id)

    def _calculate(self, actor, packet: bytes, policy, derived_from):
        from .calc import CalculationError
        source_hash = sha256(packet)
        self.store.put_immutable(f"inputs/{source_hash}.json", packet)
        try:
            report_bytes = self.calculator.compare(packet, policy)
            report = json.loads(report_bytes)
        except (CalculationError, ValueError) as error:
            def failed(state):
                self._event(state, "comparison-failed", actor["username"], source_hash=source_hash,
                            error=str(error)[:500])
            self._mutate(failed)
            raise Invalid(f"Comparison failed: {error}")
        digest = report["Digest"]
        self.store.put_immutable(f"reports/{digest}.json", report_bytes)
        approved = bool(report["Policy"].get("ApprovedAt") and report["Policy"].get("ApprovedBy"))

        def change(state):
            if len(state["Runs"]) >= MAX_RUNS:
                raise Conflict("Run limit reached.")
            run = {"Id": len(state["Runs"]) + 1, "SourceHash": source_hash, "Actor": actor["username"],
                   "At": _iso(_now(self.clock)), "Label": report["Packet"]["Label"], "ReportDigest": digest,
                   "ReportHash": sha256(report_bytes), "CalculationVersion": report["CalculationVersion"],
                   "PolicyId": report["Policy"]["Id"], "PolicyApproved": approved, "DerivedFromRunId": derived_from,
                   "FindingIds": [f["Id"] for f in report["Findings"]], "Decisions": [], "Responses": []}
            state["Runs"].append(run)
            self._event(state, "comparison", actor["username"], run_id=run["Id"], source_hash=source_hash,
                        report_digest=digest, calculation_version=run["CalculationVersion"],
                        policy_id=run["PolicyId"], policy_approved=approved, derived_from=derived_from)
            return run
        return self._mutate(change)

    def _run(self, state: dict, run_id: int) -> dict:
        run = next((r for r in state["Runs"] if r["Id"] == run_id), None)
        if run is None:
            raise NotFound("No such comparison run.")
        return run

    def report(self, run: dict) -> dict:
        data = self.store.get(f"reports/{run['ReportDigest']}.json")
        if sha256(data) != run["ReportHash"]:
            raise Conflict("Stored report does not match its recorded hash.")
        return json.loads(data)

    # ------------------------------------------------------------------ adviser
    def ask(self, actor: dict | None, run_id: int, question: str) -> dict:
        self._require(actor, ROLES, "ask the adviser", run_id=run_id)
        question = (question or "").strip()
        if not question or len(question) > 500:
            raise Invalid("A question of 1-500 characters is required.")
        run = self._run(self.state(), run_id)
        receipt = self.adviser.ask(self.report(run), question)  # slow call made outside the state write

        def change(state):
            target = self._run(state, run_id)
            if len(target["Responses"]) >= MAX_RESPONSES:
                raise Conflict("Response limit reached for this run.")
            record = {"Id": len(target["Responses"]) + 1, "Question": question, "Actor": actor["username"],
                      "At": _iso(_now(self.clock)), "ReportDigest": target["ReportDigest"], **receipt}
            target["Responses"].append(record)
            self._event(state, "adviser-" + receipt["Status"], actor["username"], run_id=run_id,
                        response_id=receipt["ResponseId"], agent=receipt["Agent"],
                        agent_version=receipt["AgentVersion"], report_digest=target["ReportDigest"],
                        answer_hash=sha256(receipt["Answer"].encode()) if receipt["Answer"] else None,
                        error=receipt["Error"])
            return record
        return self._mutate(change)

    # ------------------------------------------------------------------ human review
    def review(self, actor: dict | None, run_id: int, finding_id: int, decision: str, reason: str,
               expected_version: int, digest: str, policy_id: int, supersedes: int | None = None) -> dict:
        details = {"run_id": run_id, "finding_id": finding_id, "decision": decision}
        self._require(actor, ("manager",), "record a review decision", **details)
        reason = (reason or "").strip()
        if decision not in DECISIONS:
            raise Invalid(f"Decision must be one of {', '.join(DECISIONS)}.")
        if not reason or len(reason) > 500:
            raise Invalid("A reason (1-500 characters) is required.")

        def change(state):
            run = self._run(state, run_id)
            if not run["PolicyApproved"]:
                raise Conflict("Reviews require a comparison bound to a manager-approved policy.")
            if digest != run["ReportDigest"] or policy_id != run["PolicyId"]:
                raise Conflict("The submitted evidence digest or policy does not match this comparison.")
            if finding_id not in run["FindingIds"]:
                raise Invalid("Unknown finding for this comparison.")
            prior = [d for d in run["Decisions"] if d["FindingId"] == finding_id]
            if expected_version != len(prior):
                raise Conflict(f"Stale review: expected version {expected_version}, current is {len(prior)}.")
            if supersedes is not None and (not prior or prior[-1]["Id"] != supersedes):
                raise Invalid("Only the latest decision for this finding can be superseded.")
            record = {"Id": len(run["Decisions"]) + 1, "FindingId": finding_id, "Decision": decision,
                      "Reason": reason, "Actor": actor["username"], "At": _iso(_now(self.clock)),
                      "ExpectedVersion": expected_version, "ComparisonDigest": run["ReportDigest"],
                      "PolicyId": run["PolicyId"], "Supersedes": supersedes}
            run["Decisions"].append(record)
            self._event(state, "review", actor["username"], run_id=run_id, **record)
            return record
        try:
            return self._mutate(change)
        except ServiceError as error:
            # persist the denial record (the decision history itself is unchanged)
            def log(state):
                state["Denials"].append({"At": _iso(_now(self.clock)), "Action": "record a review decision",
                                         "Status": error.status, "Actor": actor["username"],
                                         "Reason": error.message, "Details": details})
            self._mutate(log)
            raise
