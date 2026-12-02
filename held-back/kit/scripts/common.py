"""Shared helpers: private config, identity, write-once evidence and an append-only, hash-chained ledger."""
import base64, datetime as dt, hashlib, json, os, pathlib, sys

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

ROOT = pathlib.Path(__file__).resolve().parent.parent
EVIDENCE = pathlib.Path(os.environ.get("EVIDENCE_DIR", ROOT / "evidence")).resolve()
LEDGER = EVIDENCE / "ledger.jsonl"
GENESIS = "0" * 64


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if not value:
        sys.exit(f"Missing {name}. Put it in your private .env (see .env.example).")
    return value


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def credential():
    from azure.identity import DefaultAzureCredential
    return DefaultAzureCredential()


def principal(cred) -> str:
    """Who is calling: read name/object id from the token claims. The token itself is never stored."""
    token = cred.get_token("https://ai.azure.com/.default").token
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    who = claims.get("upn") or claims.get("preferred_username") or claims.get("appid") or "unknown"
    return f"{who} (oid {claims.get('oid', '?')})"


def write_once(relative: str, data: bytes) -> pathlib.Path:
    """Immutable evidence: identical rewrite is a no-op, a different rewrite is refused."""
    path = EVIDENCE / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() != data:
            raise RuntimeError(f"Refusing to overwrite immutable evidence {relative}")
        return path
    path.write_bytes(data)
    return path


def _entries():
    if not LEDGER.exists():
        return []
    return [json.loads(line) for line in LEDGER.read_text(encoding="utf-8").splitlines() if line.strip()]


def append(event: dict) -> dict:
    """Append one event; each entry carries the hash of the previous entry (tamper evidence)."""
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    entries = _entries()
    entry = {"seq": len(entries) + 1, "at": now(), **event,
             "prev": entries[-1]["hash"] if entries else GENESIS}
    entry["hash"] = sha256(json.dumps(entry, sort_keys=True).encode())
    with LEDGER.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def verify_ledger() -> tuple[bool, str]:
    prev = GENESIS
    for entry in _entries():
        body = {k: v for k, v in entry.items() if k != "hash"}
        if entry["prev"] != prev or sha256(json.dumps(body, sort_keys=True).encode()) != entry["hash"]:
            return False, f"Ledger broken at entry {entry.get('seq')}"
        prev = entry["hash"]
    return True, f"Ledger intact ({len(_entries())} entries)"


def latest(kind: str, **match) -> dict | None:
    for entry in reversed(_entries()):
        if entry.get("kind") == kind and all(entry.get(k) == v for k, v in match.items()):
            return entry
    return None
