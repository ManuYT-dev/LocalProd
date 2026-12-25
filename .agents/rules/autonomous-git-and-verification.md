---
trigger: always_on
description: "Strict sequential 01→25 checkpoint execution, mandatory verification gates, staged secret scanning, zero-pause auto-commits, and 2-strike Carbon escalation."
---

# Autonomous Git & Verification Gates

## 1. Strictly Sequential One-Commit Checkpoints (`01 → 25`)
- Read `docs/ROADMAP.md` and inspect `git -c safe.directory=* log --oneline` to determine the next unfinished commit `NN`.
- Implement **strictly one roadmap commit per checkpoint** in exact order `01 → 25`. Never combine, split, skip, or reorder commits.
- Use the **exact** commit message string listed in `docs/ROADMAP.md` (e.g., `chore: init repo layout, python env, and offline UI vendor assets`).

## 2. Mandatory Pre-Commit Verification Gates
Every checkpoint must pass **all active gates** before staging:
1. **Lint:** `.venv\Scripts\python.exe -m ruff check localprod tests` (once `ruff` & `localprod/` exist at Commit `01+`).
2. **Unit:** `.venv\Scripts\python.exe -m pytest -m unit` (must finish `< 5s`).
3. **UI (`07+`):** `.venv\Scripts\python.exe -m pytest -m ui` (`1024x768`, zero non-`127.0.0.1` requests, `scrollWidth <= 1024`).
4. **Compose Schema (`11+`):** `& "C:\Program Files\Docker\cli-plugins\docker-compose.exe" -f <path> config` against every preset.
5. **Docker Integration (`12+`, `BypassSandbox: true`):** `.venv\Scripts\python.exe -m pytest -m docker` on ephemeral `-p localprod_test_<id>` (`18080`/`18443`) with teardown verified.
6. **Roadmap `*Verify:*` Gate:** Execute the exact verification check written for commit `NN` in `docs/ROADMAP.md`.

## 3. Staged Diff & Secret Scan
Before committing, run:
- `git -c safe.directory=* status -sb`
- `git -c safe.directory=* diff --cached --stat` and `git -c safe.directory=* diff --cached`

Abort and unstage immediately if any of the following appear in the staged diff:
- `.env.secrets`, auth token files, `history/`, `recordings/files/`, `.venv/`, `__pycache__/`, `.pytest_cache/`, or temporary runtime files (`runtime/docker-compose.yml`, `runtime/Caddyfile`).
- Hardcoded credentials, bearer tokens, private keys, or unintended edits outside commit `NN`'s scope.

## 4. Zero-Pause Auto-Commit Protocol
- Once all gates and the staged secret scan pass, stage only intentional files and commit **immediately without pausing for user approval**:
  ```powershell
  git -c safe.directory=* -c user.name="ManuYT-dev" -c user.email="66548313+ManuYT-dev@users.noreply.github.com" commit -m "<exact roadmap message>"
  ```
- Log a 1-line summary: `[NN/25] <short-sha> <exact roadmap message> — PASS (<gates>)` and proceed immediately to commit `NN + 1`.
- **Never** run `git push`, `git commit --amend` on already-completed checkpoints, `git reset --hard` on committed work, or `--no-verify`.

## 5. Two-Strike Carbon Escalation (No Silent Bypasses)
- If a checkpoint's verification fails, perform a targeted root-cause fix and re-verify (max **2** total failures on the same checkpoint).
- If it fails verification a **second time**—or if Docker Desktop is offline when entering Commit `12+`—**STOP immediately and escalate to `Orchestrator (Carbon)`** with the exact command, exit code, and relevant error output.
- Never delete tests, weaken assertions, mock away required live Docker checks, or force-commit a failing checkpoint.
