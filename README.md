# Git submodule + Snyk test project

**Note:** Vulnerabilities and dependency versions here are **intentional** for testing Snyk. Do not use in production.

This repo is set up to test how **Snyk** (SCA and SAST) handles:

1. **Vulnerable dependencies** – see `requirements.txt` (e.g. PyYAML 5.1, old requests).
2. **Code vulnerabilities that cross from root into a “submodule” folder** – user input flows from `main.py` / `app/web.py` (root) into `shared_lib/` (the other folder). SAST should still find these cross-folder flows.

## Layout

- **Root:** `main.py` (CLI), `app/web.py` (Flask) – entry points that take user input and call into `shared_lib`.
- **shared_lib/** – intended to represent a git submodule; contains vulnerable sinks:
  - `database.py` – SQL built from user input (SQL injection).
  - `shell.py` – user input passed to `os.system` (command injection).
  - `render.py` – user input passed to `eval` (code injection).

## Using as a real git submodule

To turn `shared_lib` into an actual git submodule:

1. Create a new repo (e.g. `shared-lib-repo`) and push the contents of `shared_lib/` there.
2. From this repo root:
   ```bash
   rm -rf shared_lib   # remove the folder (back it up if needed)
   git submodule add <url-of-shared-lib-repo> shared_lib
   ```
3. Run Snyk SAST on the repo root and see whether findings are reported across the submodule boundary.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
python main.py 42
python main.py run "echo hello"
FLASK_APP=app/web.py flask run
```

## Snyk

- **SCA:** `snyk test` (or Snyk MCP SCA scan) on this directory to see dependency issues.
- **SAST:** Run Snyk Code (e.g. `snyk code test` or Snyk MCP code scan) on the project path to see cross-folder (root → shared_lib) code vulnerabilities.
