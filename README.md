# marmoset-code-diff

Automates the instructor workflow for UW Marmoset:

- log in (ADFS + Duo)
- authenticate as instructor account (`t35brown`)
- open assignment (`a[0-9]+`)
- open matched student row
- download latest student submission
- download canonical submission (`*-canonical`) if not already cached
- diff canonical vs student code

## Requirements

- Python 3.12+
- Playwright Chromium + deps
- Linux server is fine (headless by default)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
playwright install chromium
playwright install-deps chromium
```

## First-time secret setup

Store your long Marmoset password encrypted at rest:

```bash
python marmoset_diff.py --init-encrypted-password
```

This writes:

- `~/.config/marmoset_diff/password.enc`

## Typical usage

```bash
python marmoset_diff.py --student "Fatima" --assignment a5
```

## Session reuse

The script reuses Playwright session state so reruns usually skip full login + Duo.

- Default session file: `~/.config/marmoset_diff/playwright_state.json`
- Force fresh login: `--no-session-cache`
- Custom session state path: `--session-state /path/to/state.json`

## Output

By default output goes under:

- `downloads/<assignment>/solution/`
- `downloads/<assignment>/student_<matched-account>/`
- `downloads/<assignment>/diff.patch`

## Diff behavior

Diff includes only files that:

- exist in both trees
- are `*.h` or `*.cpp`
- are not under a `build` directory

Line endings are normalized (`CRLF`/`LF`) to reduce noisy diffs.

## Notes

- Base URL is hardcoded to `https://marmoset.student.cs.uwaterloo.ca`
- Username defaults to `t35brown@uwaterloo.ca`
- On failures, debug HTML/PNG is written to `debug/`
