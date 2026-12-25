---
trigger: always_on
description: "Windows PowerShell 5.1 & SMB N: drive rules, UTF-8 LF container outputs, cross-platform Docker PTY sockets, spawn-safe multiprocessing, and Python typing."
---

# Windows Cross-Platform & Python 3.12 Discipline

## 1. PowerShell 5.1 & Mapped SMB Share (`N:\`)
- **Shell Syntax:** Never use `&&` or `||` (use `;` and check `$LASTEXITCODE`) and never assume POSIX utilities (`rm -rf`, `grep`, `head`, `tail`). Use PowerShell cmdlets and literal paths.
- **Harmless Drive Banner:** Ignore PowerShell's German `InitializeDefaultDrives` stderr line on `N:\`; rely on `$LASTEXITCODE` and actual command output.
- **Virtualenv on SMB:** Create the project venv with `python -m venv --copies .venv` (prevents symlink errors on mapped NAS shares) and invoke `.venv\Scripts\python.exe -m ...` directly.
- **Sandbox Boundaries:** Run `git -c safe.directory=*` inside the sandbox. Use `BypassSandbox: true` **only** for single commands that genuinely need network (`pip install`, Tailwind binary fetch, vendor download, Playwright Chromium install) or live Docker named-pipe access (`\\.\pipe\docker_engine`).

## 2. Container-Bound Line Endings & File Locking
- **LF Line Endings (`\n`):** Always write `Caddyfile`, `Dockerfile.prod`, `docker-compose.yml`, `.env.secrets`, and container shell scripts with `encoding="utf-8", newline="\n"`. CRLF (`\r\n`) breaks Linux containers and Caddy parsing.
- **Windows File Handles:** Explicitly close `SpooledTemporaryFile` and temporary file handles before moving, renaming, or unlinking to prevent `WinError 32` sharing violations.

## 3. Cross-Platform Docker PTY & File Permissions
- **No POSIX-Only PTY Imports on Windows:** For the Commit `13` WebSocket `Shell`, talk directly to the Docker Engine API (`/containers/{id}/exec`, `/exec/{id}/start` with `Tty: true`, `/exec/{id}/resize`) via `npipe:////./pipe/docker_engine` on Windows (`pywin32` / named-pipe socket adapter) and `/var/run/docker.sock` on POSIX. Guard `pty`/`fcntl`/`termios` strictly off Windows.
- **Owner-Only Secrets (`0600`):** Apply `os.chmod(path, 0o600)` on POSIX and restrict file ACLs to the current user on Windows (via `pywin32` or `icacls`) for `.env.secrets` and the launch `X-LocalProd-Token` file.

## 4. Windows `spawn`-Safe `multiprocessing` (Commit `21`)
- Windows uses `spawn` (never `fork`). Keep all `multiprocessing.Process` targets, queues, and IPC payloads top-level picklable dataclasses/dicts—never closures, lambdas, or live `httpx.AsyncClient` objects. Protect CLI entrypoints properly.

## 5. Python 3.12 Standards
- Use explicit `self.` / `cls.` instance and class references inside methods.
- Annotate public functions, models, and return types; use Pydantic v2 for API/config contracts.
- Invoke external tools with `subprocess.run([...], shell=False, timeout=...)` and raise explicit contextual errors—never bare `except: pass`.
- Keep all code clean under `.venv\Scripts\python.exe -m ruff check localprod tests`.
