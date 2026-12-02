"""Offline tests of the authority, evidence and review rules (no Azure, no .NET needed).

  python -m unittest discover -s tests -v
"""
import datetime as dt, hashlib, json, pathlib, sys, tempfile, unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "app"))
from core import security                                   # noqa: E402
from core.calc import CalculationError                      # noqa: E402
from core.service import Conflict, Forbidden, Invalid, Service, Unauthorized  # noqa: E402
from core.store import ImmutableViolation, LocalStore       # noqa: E402

security.ITERATIONS = 1000  # fast tests


class FakeCalculator:
    """Stands in for the .NET helper: same report shape, digest binds packet + policy."""
    PROPOSED = {"Id": 1, "AbsoluteHours": 4, "RelativeFraction": 0.2, "MinimumBaselineHours": 2,
                "RecurringWeeks": 3, "ApprovedBy": None, "ApprovedAt": None}

    def compare(self, packet: bytes, policy=None) -> bytes:
        data = json.loads(packet)
        if data.get("bad"):
            raise CalculationError("Times must be minute-aligned ISO timestamps with a valid New York offset.")
        policy = policy or self.PROPOSED
        approved = bool(policy.get("ApprovedAt"))
        digest = hashlib.sha256(json.dumps([data, policy], sort_keys=True).encode()).hexdigest().upper()
        finding = {"Id": 1, "Date": "2026-10-26", "Location": "Studio-East", "Role": "Food-Service",
                   "BaselineHours": 30, "PublishedHours": 42, "NetHours": 12, "AbsoluteHours": 12, "Percent": 40,
                   "ShortfallHours": 0, "ConsecutiveWeeks": 1, "Significant": True, "Priority": 1 if approved else 0,
                   "IntervalIds": [1]}
        return json.dumps({"Id": data["Id"], "Digest": digest, "CalculationVersion": "interval-utc-v1",
                           "Packet": data, "Policy": policy, "Changes": [], "Intervals": [],
                           "Findings": [finding]}, indent=2).encode()


class FakeAdviser:
    def __init__(self):
        self.fail = False

    def ask(self, report, question):
        if self.fail:
            return {"Agent": "staffing-adviser", "AgentVersion": "3", "ResponseId": None, "Answer": None,
                    "Error": "TimeoutError: 90s", "Status": "failed", "CitationProblems": []}
        return {"Agent": "staffing-adviser", "AgentVersion": "3", "ResponseId": "resp_123",
                "Answer": f"[digest:{report['Digest']} finding:1] +12 net hours. Cause UNKNOWN.",
                "Error": None, "Status": "succeeded", "CitationProblems": []}


PACKET = json.dumps({"Id": 1, "Label": "Adatum Corporation - initial detection"}).encode()


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.now = dt.datetime(2026, 11, 28, 15, 0, tzinfo=dt.timezone.utc)
        self.adviser = FakeAdviser()
        self.svc = self.make()
        self.svc.create_account("analyst1", "analyst", "analyst-pass")
        self.svc.create_account("manager1", "manager", "manager-pass")
        self.analyst = self.svc.authenticate("analyst1", "analyst-pass")
        self.manager = self.svc.authenticate("manager1", "manager-pass")

    def make(self):
        return Service(LocalStore(self.dir), FakeCalculator(), self.adviser, clock=lambda: self.now)

    def approved_run(self):
        run = self.svc.ingest(self.analyst, PACKET)
        self.svc.approve_policy(self.manager, "Synthetic criteria approved for the dry run")
        return run, self.svc.bind_to_policy(self.analyst, run["Id"])

    # ---- accounts
    def test_role_comes_from_server_account(self):
        self.assertEqual(self.svc.actor("analyst1")["role"], "analyst")
        self.assertIsNone(self.svc.actor("nobody"))

    def test_wrong_password_and_lockout(self):
        for _ in range(5):
            with self.assertRaises(Unauthorized):
                self.svc.authenticate("analyst1", "wrong")
        with self.assertRaises(Unauthorized):  # locked even with the right password
            self.svc.authenticate("analyst1", "analyst-pass")
        self.now += dt.timedelta(minutes=16)
        self.assertEqual(self.svc.authenticate("analyst1", "analyst-pass")["role"], "analyst")

    def test_passwords_are_salted_hashes(self):
        stored = json.dumps(self.svc.state()["Accounts"])
        self.assertNotIn("analyst-pass", stored)
        a, b = (security.hash_password("same") for _ in range(2))
        self.assertNotEqual(a, b)
        self.assertTrue(security.verify_password("same", a))

    def test_sessions_are_bounded(self):
        clock = [0.0]
        sessions = security.Sessions(clock=lambda: clock[0])
        sid, _ = sessions.create("analyst1")
        clock[0] += security.IDLE_SECONDS + 1
        self.assertIsNone(sessions.get(sid))

    # ---- evidence and policy
    def test_unapproved_report_is_unranked_and_immutable(self):
        run = self.svc.ingest(self.analyst, PACKET)
        report = self.svc.report(run)
        self.assertFalse(run["PolicyApproved"])
        self.assertEqual({f["Priority"] for f in report["Findings"]}, {0})
        with self.assertRaises(ImmutableViolation):
            self.svc.store.put_immutable(f"reports/{run['ReportDigest']}.json", b"{}")

    def test_only_manager_approves_policy(self):
        with self.assertRaises(Forbidden):
            self.svc.approve_policy(self.analyst, "I approve")
        with self.assertRaises(Unauthorized):
            self.svc.approve_policy(None, "I approve")
        with self.assertRaises(Invalid):
            self.svc.approve_policy(self.manager, " ")
        policy = self.svc.approve_policy(self.manager, "ok")
        self.assertEqual((policy["Id"], policy["ApprovedBy"]), (2, "manager1"))

    def test_bind_creates_new_run_and_keeps_original(self):
        original, bound = self.approved_run()
        state = self.svc.state()
        first = next(r for r in state["Runs"] if r["Id"] == original["Id"])
        self.assertEqual(first, original)                 # unchanged, still unapproved
        self.assertNotEqual(bound["ReportDigest"], original["ReportDigest"])
        self.assertTrue(bound["PolicyApproved"])
        self.assertEqual(bound["DerivedFromRunId"], original["Id"])
        self.assertEqual(self.svc.bind_to_policy(self.analyst, original["Id"])["Id"], bound["Id"])  # no silent rerank

    def test_bind_without_approval_conflicts(self):
        run = self.svc.ingest(self.analyst, PACKET)
        with self.assertRaises(Conflict):
            self.svc.bind_to_policy(self.analyst, run["Id"])

    def test_invalid_input_fails_explicitly_and_is_recorded(self):
        with self.assertRaises(Invalid):
            self.svc.ingest(self.analyst, json.dumps({"Id": 2, "Label": "x", "bad": True}).encode())
        self.assertEqual(self.svc.state()["Ledger"][-1]["Kind"], "comparison-failed")

    # ---- adviser
    def test_adviser_receipt_and_failure(self):
        _, run = self.approved_run()
        ok = self.svc.ask(self.analyst, run["Id"], "What should a manager investigate?")
        self.assertEqual((ok["Status"], ok["ResponseId"]), ("succeeded", "resp_123"))
        self.adviser.fail = True
        before = self.svc.store.get(f"reports/{run['ReportDigest']}.json")
        failed = self.svc.ask(self.analyst, run["Id"], "Again?")
        self.assertEqual((failed["Status"], failed["Answer"]), ("failed", None))
        self.assertEqual(self.svc.store.get(f"reports/{run['ReportDigest']}.json"), before)
        self.assertEqual(len(self.svc.state()["Runs"][-1]["Responses"]), 2)

    # ---- human review
    def review(self, actor, run, **overrides):
        args = dict(run_id=run["Id"], finding_id=1, decision="request-analysis", reason="Need event calendar",
                    expected_version=0, digest=run["ReportDigest"], policy_id=run["PolicyId"])
        args.update(overrides)
        return self.svc.review(actor, **args)

    def test_manager_review_is_bound_and_appended(self):
        _, run = self.approved_run()
        record = self.review(self.manager, run)
        for key, value in {"Actor": "manager1", "FindingId": 1, "ComparisonDigest": run["ReportDigest"],
                           "PolicyId": 2, "ExpectedVersion": 0, "Reason": "Need event calendar"}.items():
            self.assertEqual(record[key], value)

    def test_analyst_and_anonymous_reviews_fail_without_changing_history(self):
        _, run = self.approved_run()
        before = json.dumps(self.svc.state()["Runs"])
        with self.assertRaises(Forbidden):
            self.review(self.analyst, run)
        with self.assertRaises(Unauthorized):
            self.review(None, run)
        state = self.svc.state()
        self.assertEqual(json.dumps(state["Runs"]), before)
        self.assertEqual([d["Status"] for d in state["Denials"]], [403, 401])

    def test_stale_and_mismatched_reviews_conflict(self):
        _, run = self.approved_run()
        self.review(self.manager, run)
        with self.assertRaises(Conflict):
            self.review(self.manager, run, expected_version=0)           # stale
        with self.assertRaises(Conflict):
            self.review(self.manager, run, expected_version=1, digest="0" * 64)
        with self.assertRaises(Invalid):
            self.review(self.manager, run, expected_version=1, decision="approve-schedule")
        with self.assertRaises(Invalid):
            self.review(self.manager, run, expected_version=1, reason="")
        self.assertEqual(len(self.svc.state()["Runs"][-1]["Decisions"]), 1)

    def test_unapproved_run_cannot_be_reviewed(self):
        run = self.svc.ingest(self.analyst, PACKET)
        with self.assertRaises(Conflict):
            self.review(self.manager, run)

    def test_supersede_keeps_original_and_reload_preserves(self):
        _, run = self.approved_run()
        first = self.review(self.manager, run)
        second = self.review(self.manager, run, expected_version=1, decision="escalate",
                             reason="Recurring change", supersedes=first["Id"])
        reloaded = self.make()                                            # simulated restart
        decisions = reloaded.state()["Runs"][-1]["Decisions"]
        self.assertEqual([d["Id"] for d in decisions], [first["Id"], second["Id"]])
        self.assertEqual(decisions[0]["Reason"], "Need event calendar")
        self.assertTrue(reloaded.verify_ledger()[0])

    def test_tampering_is_detected(self):
        self.approved_run()
        path = pathlib.Path(self.dir) / "state.json"
        state = json.loads(path.read_text())
        state["Ledger"][1]["Actor"] = "someone-else"
        path.write_text(json.dumps(state))
        ok, message = self.svc.verify_ledger()
        self.assertFalse(ok)
        self.assertIn("entry 2", message)


if __name__ == "__main__":
    unittest.main()
