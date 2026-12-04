# security-review-sample

> **This repository contains an intentionally vulnerable application** (tag `v0-vulnerable`)
> and its fixed version (`main`). It is for demonstration only. Do not deploy either version
> or copy code from the vulnerable one.

This is a complete sample of my fixed-price engagement: **a security review of your backend,
API or AI-built app, delivered with the fixes.** The target is a small FastAPI notes app with
an LLM assistant. I wrote it for this sample and planted the kinds of bugs that AI-assisted
codebases commonly ship with. The model is stubbed, so everything runs offline.

## What you get

1. **A report** ([REPORT.md](REPORT.md)): executive summary, findings ranked by severity, a
   copy-paste curl reproduction for each finding, and the fix.
2. **Fix commits**: one small, reviewable commit (or PR) per finding, written against your
   code and style. See them all with `git log --oneline v0-vulnerable..main`.
3. **Regression tests**: one test module per finding. Each fails on the vulnerable code and
   passes on the fix, so the bug cannot quietly come back.
4. **A re-test**: after your fixes are merged, I verify every finding again and update the report.

## Findings in this sample

| ID | Finding | Severity | Fix |
|---|---|---|---|
| F-01 | Notes readable and deletable by any user (IDOR) | High | [`abda7f9`](https://github.com/yuvalshavit14/security-review-sample/commit/abda7f9) |
| F-02 | SQL injection in notes search | High | [`fbfadf8`](https://github.com/yuvalshavit14/security-review-sample/commit/fbfadf8) |
| F-03 | JWT signature not verified | High | [`5440da3`](https://github.com/yuvalshavit14/security-review-sample/commit/5440da3) |
| F-04 | No rate limit on login | Medium | [`42697a6`](https://github.com/yuvalshavit14/security-review-sample/commit/42697a6) |
| F-05 | Server-side request forgery in URL import and assistant | High | [`a9366e8`](https://github.com/yuvalshavit14/security-review-sample/commit/a9366e8) |
| F-06 | Path traversal in attachments | High | [`6d3bf24`](https://github.com/yuvalshavit14/security-review-sample/commit/6d3bf24) |
| F-07 | Assistant tools run without authorization (prompt injection) | High | [`aca56b8`](https://github.com/yuvalshavit14/security-review-sample/commit/aca56b8) |
| F-08 | Secrets in source control and logs | Medium | [`ff80d7b`](https://github.com/yuvalshavit14/security-review-sample/commit/ff80d7b) |

## Check it yourself

Requires [uv](https://docs.astral.sh/uv/).

```sh
git clone https://github.com/yuvalshavit14/security-review-sample
cd security-review-sample
uv sync

git checkout v0-vulnerable && uv run pytest   # 36 failed, 5 passed: every finding reproduces
git checkout main && uv run pytest            # 41 passed
```

The 5 tests that pass on the vulnerable version are positive controls. They confirm the fixes
did not break legitimate use.

To run the app and try the curl reproductions from the report:

```sh
git checkout v0-vulnerable
uv run uvicorn --factory app.main:create_app --port 8000
```

On `main`, set `NOTES_JWT_SECRET` (32+ characters) for tokens that survive a restart. Data
goes to `./data` unless `NOTES_DATA_DIR` says otherwise.

## Layout

```
app/        the application (FastAPI, SQLite, PyJWT, httpx; the LLM is a local stub)
tests/      one regression test module per finding: test_f01_*.py ... test_f08_*.py
REPORT.md   the client-facing report
```

## About

I'm Yuval Shavit. I did web vulnerability research and low-level development in IDF Unit 8200,
then worked as a founding engineer at LayerX (AI-agent and browser security, acquired by
Akamai), Oligo Security (runtime application security) and Rookout (acquired by Dynatrace).
I work on fixed-price, asynchronous engagements.

## License

[MIT](LICENSE)
