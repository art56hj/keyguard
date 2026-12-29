# KeyGuard

A local-first **defensive security and secret hygiene agent** for reviewing authorized source code and Git changes. Detects suspicious token patterns and high-entropy assignments, identifies static hygiene risks, and returns redacted findings with actionable review guidance.

> Findings are heuristic candidates; absence of findings is not proof of safety. KeyGuard never exploits systems, automatically revokes keys, edits code, or exposes matched values in reports.

## Architecture

```text
Authorized snippet / repository / staged diff / bounded Git history
    -> regex + entropy / static checks -> redacted metadata
    -> risk heuristic + safe remediation guidance -> FastAPI + React
                                       -> optional local metadata-only LLM
```

## Repository layout

```text
keyguard/
├── scanner.py                  # detectors, redaction, bounded local/Git scanner
├── breach.py                   # HIBP range prefix lookup
├── backend.py                  # APIs, hygiene checklist, optional advisor
├── hook.py                     # fail-closed staged secret scan
├── .pre-commit-config.yaml     # opt-in local hook configuration
├── test_backend.py             # pytest scenarios
├── App.tsx / main.tsx / style.css / index.html
├── package.json / tsconfig.json / vite.config.ts
└── requirements.txt / .gitignore
```

## Run locally

Python 3.10+ and Node.js:
```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn backend:app --host 127.0.0.1 --port 8012
```

In another terminal:
```bash
npm install
npm run dev
```

Open the local Vite URL. API docs: http://127.0.0.1:8012/docs. `npm run build` typechecks and compiles the frontend.

## Scan workflows

- Dashboard: paste an **authorized** source snippet or load a fictional canary from GET /demo.
- Working tree: set KEYGUARD_REPO_ROOT to an explicitly authorized directory; confirm in dashboard. Skips symlinks, dependencies and common build directories; caps files/bytes.
- Git history: same configured repository, bounded to 100 commits and 8 MB of diff output. This is not exhaustive.
- Pre-commit: install the hook in the **repository containing this configuration** using `pre-commit install`, or run `python hook.py --repo /path/to/authorized/repo`. It checks staged changes, fails on secret candidates/scan truncation, and prints only redacted metadata.
- CLI history: `python hook.py --repo /path/to/authorized/repo --history`. Never delete or rewrite history without a separately reviewed plan.

Rules include common GitHub/AWS/API token forms, private-key markers, bearer tokens and entropy-validated suspicious literal assignments. Static Python/JS/TS checks include unsafe dynamic code evaluation, shell execution, disabled TLS checks and innerHTML assignment. Fix snippets are generic safe suggestions; they are not automatically applicable patches.

## Privacy and security

Matches are **not** stored, returned or passed to a model. Pseudocode fixes intentionally omit original values. An optional locally configured Ollama advisor (KEYGUARD_OLLAMA_MODEL) receives aggregate category, severity and count only; raw source text and paths are never put in the model prompt. Redaction patterns cannot guarantee detection of every possible secret; the metadata-only boundary prevents raw source disclosure regardless.

In the browser-based breach check, the password is hashed with Web Crypto (SHA-1 as required by the HIBP protocol) and only the first five hex characters are sent through the local proxy to [Pwned Passwords](https://haveibeenpwned.com/API/V3#PwnedPasswords). The full hash and suffix remain in browser memory and matching is performed locally. The app does not persist plaintext passwords. This is an explicitly requested network check and not a password-strength score. No live breach lookup is triggered during tests.

## API

GET /demo, GET /api/hygiene; POST /api/scan, /api/repository (explicit authorization), /api/advice (local configured advisor); GET /api/breach/{five_hex_prefix}.

## Test and limitations

Run `python -m pytest -q`. Tests cover canary detection, redaction, static checks and HIBP response matching. Production use requires policy tuning, secret-type-specific validators, secure access controls, approved rotation integrations and evaluation with realistic authorized fixtures. All remediation is analyst-reviewed.

--- Verified locally: 8 pytest tests passed; TypeScript check and Vite production build completed. External live integrations remain opt-in and unverified.
