# security-review-sample

> **Warning: intentionally vulnerable application. For demonstration only. Do not deploy it or reuse its code.**

A small notes API with an LLM assistant, written as the target of a sample security review:
FastAPI, SQLite, JWT auth, file attachments, URL import, and an assistant that calls tools.
The model is a local stub, so everything runs offline.

```sh
uv sync
uv run uvicorn --factory app.main:create_app
```

Data is written to `./data` (override with `NOTES_DATA_DIR`). API docs: http://127.0.0.1:8000/docs
