"""Challenges 0-1 - run the supplied deterministic calculator and preserve provenance.

  python scripts/calculator.py status
  python scripts/calculator.py compare ../data/detect.json [--expect 30,42,12]

The model never calculates. This script never edits Policy or Digest and never approves anything.
"""
import argparse, json, pathlib, subprocess, sys
from common import append, env, sha256, write_once


def run(*args: str) -> subprocess.CompletedProcess:
    dll = pathlib.Path(env("CALCULATOR_DLL")).resolve()
    return subprocess.run(["dotnet", str(dll), *args], capture_output=True, timeout=120)


def status() -> int:
    p = run("--status")
    err = p.stderr.decode().strip()
    ok = p.returncode == 3 and err.startswith("NOT_CONFIGURED")
    append({"kind": "calculator-status", "exit_code": p.returncode, "stderr": err[:300], "as_expected": ok})
    print(f"exit={p.returncode}  {err}\n{'PASS' if ok else 'FAIL'}: expected exit 3 with NOT_CONFIGURED")
    return 0 if ok else 1


def compare(packet_path: str, expect: str | None) -> int:
    source = pathlib.Path(packet_path).read_bytes()          # exact original bytes
    source_hash = sha256(source)
    write_once(f"inputs/{source_hash}.json", source)
    p = run(str(pathlib.Path(packet_path).resolve()))
    if p.returncode != 0:
        append({"kind": "comparison", "status": "failed", "source_hash": source_hash,
                "exit_code": p.returncode, "error": p.stderr.decode().strip()[:500]})
        print(f"FAILED: {p.stderr.decode().strip()}", file=sys.stderr)
        return 1
    report_bytes = p.stdout
    report = json.loads(report_bytes)
    digest, version, policy = report["Digest"], report["CalculationVersion"], report["Policy"]
    write_once(f"reports/{digest}.json", report_bytes)          # immutable report keyed by its digest
    findings = report["Findings"]
    approved = policy.get("ApprovedAt") is not None
    ranked = [f["Id"] for f in findings if f["Priority"] != 0]
    entry = append({"kind": "comparison", "status": "succeeded", "label": report["Packet"]["Label"],
                    "source_hash": source_hash, "report_digest": digest, "report_bytes_hash": sha256(report_bytes),
                    "calculation_version": version, "policy_id": policy["Id"], "policy_approved": approved,
                    "finding_ids": [f["Id"] for f in findings]})

    print(f"Packet     : {report['Packet']['Label']}")
    print(f"Source hash: {source_hash}   (exact input bytes)")
    print(f"Digest     : {digest}   (parsed packet + policy)")
    print(f"Calc ver   : {version}   Policy {policy['Id']} approved={approved}   ledger seq={entry['seq']}\n")
    print(f"{'ID':>3} {'Date':10} {'Location':14} {'Role':14} {'Optim':>6} {'Publ':>6} {'Net':>6} "
          f"{'Gross':>6} {'%':>7} {'Short':>6} {'Wks':>3} {'Sig':>4} {'Prio':>4}")
    for f in findings:
        pct = "n/a" if f["Percent"] is None else f"{float(f['Percent']):.1f}"
        print(f"{f['Id']:>3} {f['Date']:10} {f['Location'][:14]:14} {f['Role'][:14]:14} "
              f"{float(f['BaselineHours']):>6g} {float(f['PublishedHours']):>6g} {float(f['NetHours']):>+6g} "
              f"{float(f['AbsoluteHours']):>6g} {pct:>7} {float(f['ShortfallHours']):>6g} "
              f"{f['ConsecutiveWeeks']:>3} {str(f['Significant'])[0]:>4} {f['Priority']:>4}")
    totals = {k: sum(float(f[k]) for f in findings) for k in ("BaselineHours", "PublishedHours", "NetHours",
                                                              "AbsoluteHours", "ShortfallHours")}
    print(f"\nTOTAL optimized={totals['BaselineHours']:g}  published={totals['PublishedHours']:g}  "
          f"net={totals['NetHours']:+g}  gross={totals['AbsoluteHours']:g}  shortfall={totals['ShortfallHours']:g}")

    ok = True
    if not approved and ranked:
        print(f"FAIL: findings {ranked} are ranked without an approved policy"); ok = False
    else:
        print("PASS: no finding ranked before approval" if not approved else "Policy-bound ranking present")
    if expect:
        o, pb, net = (float(x) for x in expect.split(","))
        got = (totals["BaselineHours"], totals["PublishedHours"], totals["NetHours"])
        match = got == (o, pb, net)
        print(f"{'PASS' if match else 'FAIL'}: expected optimized={o:g} published={pb:g} net={net:+g}")
        ok &= match
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    c = sub.add_parser("compare"); c.add_argument("packet"); c.add_argument("--expect")
    a = ap.parse_args()
    sys.exit(status() if a.cmd == "status" else compare(a.packet, a.expect))
