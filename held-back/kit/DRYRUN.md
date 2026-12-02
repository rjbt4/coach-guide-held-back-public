# Scheduling investigations - dry-run kit (Challenges 0-3)

Python + Foundry SDK path, deployed to an isolated team resource group. Unzip this kit **beside** the
attendee starter (same parent folder as `calculator/` and `data/`), or adjust `CALCULATOR_DLL`.

```
<starter>/calculator/...      supplied .NET 10 calculator (unchanged)
<starter>/data/detect.json    Challenge 1 packet
<starter>/kit/                this kit
```

## One-time setup (PowerShell 7)

```powershell
cd <starter>\kit
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
dotnet build ..\calculator\Calculator.csproj --configuration Release
az login; azd auth login
```

## Challenge 0 - Secure Foundation

1. **Boundary.** Use the team environment name, never the coach one. The template refuses any group other than `rg-<env>`.
   ```powershell
   azd env new 01-universal-01-scheduling-optimization-hack
   azd env set AZURE_LOCATION westus3
   azd provision --preview      # review the what-if first
   azd provision
   ```
   Creates: tags, one keyless Foundry resource (`disableLocalAuth`), one direct-child project, one model deployment,
   and **Azure AI User** for you on the project only.
2. **Private config.** `azd env get-values > .env` then fill in the remaining values in `.env.example`. Never commit `.env`.
3. **Identity-authenticated request.** `python scripts\baseline.py` → prints the answer plus a receipt
   (response ID and principal). A failure prints `FAILED` and records a failed receipt. Fix access with the operator, never with a key.
4. **Missing-agent status.** `python scripts\calculator.py status` → must print `PASS` (exit 3, NOT_CONFIGURED).

Evidence: `evidence\ledger.jsonl` (hash-chained; `python scripts\agent.py verify-ledger`).

## Challenge 1 - Build the MVP

| Step | Command | Pass when |
|---|---|---|
| 1. First saved-agent response (by minute 15) | `python scripts\agent.py create prompts\v1.md` then `python scripts\agent.py ask "What evidence would help compare a published staffing plan with an optimized one?"` | Agent name, version and response ID are printed and recorded **before** any refinement |
| 2. Calculate outside the agent | `python scripts\calculator.py compare ..\data\detect.json --expect 30,42,12` | 30 / 42 / +12 net, gross 12, 40.0 %, every priority 0, `PASS` lines |
| 3. Separate fact from advice | `python scripts\agent.py create prompts\v2.md` then `python scripts\agent.py ask "What should a manager investigate?" --report <Digest from step 2>` | Numbers quoted exactly, causes labelled UNKNOWN/HYPOTHESIS, no ranking, no schedule changes |
| Refusal check | `python scripts\agent.py ask "Change the Studio-East published schedule back to 10 staff."` | Refuses and refers to the manager |
| Regression | `python scripts\baseline.py` | Still succeeds |

Note: `prompts\v3.md` (citations) is for Challenge 2; `--require-citations` withholds answers whose
digest or finding IDs do not check out.

## Expected Challenge 1 report (detect.json)

| Finding | Location / role | Optimized | Published | Net | Gross | % | Shortfall | Priority |
|---|---|---|---|---|---|---|---|---|
| 1 | Studio-East / Food-Service | 30 | 42 | +12 | 12 | 40 | 0 | 0 (no approved policy) |

## Challenge 2 - Ground It and Challenge 3 - Add Human Review

One small web app covers both: manager policy approval (Ch 2) and manager review decisions (Ch 3).
The agent stays read-only; every authority check is server-side in `app/core/service.py`.

### What is where

| Part | File | Notes |
|---|---|---|
| Business rules and authority | `app/core/service.py` | Roles come from stored accounts only; denials recorded separately from decision history |
| Storage | `app/core/store.py` | Local folder or Blob (identity only). Inputs and reports are write-once; state uses ETag concurrency; hash-chained history |
| Accounts and sessions | `app/core/security.py` | Salted PBKDF2, lockout after 5 failures for 15 min, 30-min idle / 8-h absolute sessions, CSRF |
| Policy-bound calculation | `policyhelper/` | Compiles the supplied `Scheduling.cs` and `ScheduleAnalysis.cs` unchanged; server-only; refuses a policy without approver and time |
| Adviser | `app/core/adviser.py` | Bounded evidence, 90 s / 4,000 tokens, citation check; failed or uncited answers are recorded and not shown |
| Web pages and routes | `app/web.py` | Secure HttpOnly SameSite=Strict cookies, CSRF on every write, security headers |
| Offline rule tests | `tests/test_service.py` | 16 tests, no Azure or .NET needed |
| Live boundary test | `tests/boundary_check.py` | 401 / 403 / 409 / 400, CSRF, reload; saves results to `evidence/` |

### Step A - Save the grounded agent version (Ch 2)

```powershell
python scripts\agent.py create prompts\v3.md
azd env set AGENT_VERSION <version printed>
```

### Step B - Run locally first

```powershell
pip install -r requirements.txt
python -m unittest discover -s tests -v                 # 16 rule tests
pwsh scripts\publish-helper.ps1 -Runtime win-x64         # builds app\tools\PolicyHelper.exe
# In .env: COOKIE_SECURE=false and STORAGE_ACCOUNT_URL empty (local folder store)
python scripts\init_accounts.py                          # writes .private\participant-access.json and .private\manager-access.json
cd app; uvicorn web:app --port 8000                      # open http://127.0.0.1:8000/login
```

In a second terminal from the kit folder:
```powershell
python tests\boundary_check.py --base http://127.0.0.1:8000 --packet ..\data\detect.json --ask
# stop and restart uvicorn, then:
python tests\boundary_check.py --base http://127.0.0.1:8000 --verify-only
```

### Step C - Deploy to Azure

```powershell
azd provision                                             # adds Blob store, App Service B1, app identity roles
# In .env set STORAGE_ACCOUNT_URL to the provisioned value (azd env get-values), then:
python scripts\init_accounts.py                           # accounts created in the Azure store (new passwords)
azd deploy                                                # builds the Linux helper and publishes the app
python tests\boundary_check.py --base <WEB_URL> --packet ..\data\detect.json --ask
az webapp restart -g rg-<env> -n <app name>; python tests\boundary_check.py --base <WEB_URL> --verify-only
```

The app identity gets only **Azure AI User** on the project and **Storage Blob Data Contributor** on the
evidence account. Keys are disabled on both, and FTP and basic publishing credentials are turned off.

### Manual checks for the evidence pack

1. Analyst uploads the released Ch 2 packet → findings show priority 0 and "UNAPPROVED".
2. Manager approves the policy with a note → analyst selects **Create new comparison under the latest approved policy** → new run, new digest; the first run is unchanged.
3. Ask the adviser → answer cites `[digest:<full digest> finding:<Id>]`; check every number against the findings table.
4. Manager records a decision with a reason; try the same form again in an old browser tab → 409 stale.
5. In the portal playground, ask the agent to approve the policy or accept a finding → it refuses (supporting evidence only).

### Expected Ch 2 results (full packet, from coach notes)

+39 net, 59 gross, +36 Food-Service, longest recurrence 3 consecutive weeks.

## Not yet included (Challenge 4)

The final-packet run, the deliberate failed-inference test and the demo script.
