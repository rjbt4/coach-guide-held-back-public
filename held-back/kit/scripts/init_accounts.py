"""Create the analyst and manager accounts once; write each credential to its OWN private file.

  python scripts/init_accounts.py            # uses DATA_DIRECTORY, or STORAGE_ACCOUNT_URL for Azure
Existing accounts are verified, never reset. Hand the manager file only to the person acting as manager.
"""
import json, os, pathlib, secrets, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass
from core.service import Service          # noqa: E402
from core.store import from_environment   # noqa: E402

PRIVATE = ROOT / ".private"
ACCOUNTS = [("analyst1", "analyst", "participant-access.json"), ("manager1", "manager", "manager-access.json")]


def main() -> int:
    service = Service(from_environment(), calculator=None, adviser=None)
    existing = {a["Username"]: a["Role"] for a in service.state()["Accounts"]}
    PRIVATE.mkdir(exist_ok=True)
    for username, role, filename in ACCOUNTS:
        if username in existing:
            ok = existing[username] == role
            print(f"{username}: exists with role {existing[username]} - {'OK' if ok else 'ROLE MISMATCH'} (not reset)")
            continue
        password = secrets.token_urlsafe(18)
        service.create_account(username, role, password)
        path = PRIVATE / filename
        path.write_text(json.dumps({"username": username, "password": password, "role": role}, indent=1))
        if os.name != "nt":
            path.chmod(0o600)
        print(f"{username}: created ({role}); credential written to .private/{filename}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
