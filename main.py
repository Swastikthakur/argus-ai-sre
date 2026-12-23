"""Vercel ASGI entry point for the restricted embedded recruiter sandbox."""

import os

os.environ.setdefault("ARGUS_DEMO_MODE", "embedded")
os.environ.setdefault("ARGUS_SERVERLESS", "1")
os.environ.setdefault("ARGUS_PUBLIC_DEMO", "1")
if os.getenv("VERCEL") and not os.getenv("ARGUS_DATABASE_URL"):
    raise RuntimeError("Configure ARGUS_DATABASE_URL as a private environment variable.")
from argus.api import app  # noqa: E402,F401
