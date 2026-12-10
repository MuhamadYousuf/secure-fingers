"""Root entrypoint for Vercel / `uvicorn main:app` from the repo root.

The actual application lives in backend/main.py; this just re-exports it so Vercel's
entrypoint detection finds an `app` at the repository root.
"""
from backend.main import app  # noqa: F401
