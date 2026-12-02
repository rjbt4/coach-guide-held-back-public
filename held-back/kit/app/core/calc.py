"""Runs the server-only .NET policy helper, which compiles the SUPPLIED calculator sources unchanged.

compare           -> calculator's unapproved Proposed policy (same as the supplied CLI)
compare-approved  -> ScheduleAnalysis.Compare with an approved policy the SERVER passes on stdin
The helper is never exposed over HTTP; only Service decides which policy is approved.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile


class CalculationError(Exception):
    pass


class Calculator:
    def __init__(self, helper: str | None = None):
        default = pathlib.Path(__file__).resolve().parent.parent / "tools" / (
            "PolicyHelper.exe" if os.name == "nt" else "PolicyHelper")
        self.helper = str(helper or os.environ.get("POLICY_HELPER", default))

    def compare(self, packet: bytes, policy: dict | None = None) -> bytes:
        command = (["dotnet", self.helper] if self.helper.endswith(".dll") else [self.helper])
        stdin = None
        if policy is None:
            command.append("compare")
        else:
            command.append("compare-approved")
            stdin = json.dumps(policy).encode()
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
            handle.write(packet)
            path = handle.name
        try:
            result = subprocess.run([*command, path], input=stdin, capture_output=True, timeout=120)
        finally:
            os.unlink(path)
        if result.returncode != 0:
            raise CalculationError(result.stderr.decode(errors="replace").strip()[:500] or "calculation failed")
        return result.stdout
