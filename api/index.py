"""
Vercel Serverless WSGI Entrypoint for SecureVault Micro-Finance.

Adds `securevault/` to sys.path and exports the Flask WSGI `app` instance.
Vercel automatically invokes `app` for all routes rewritten via `vercel.json`.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
APP_DIR = ROOT_DIR / "securevault"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from app import app  # noqa: E402, F401
