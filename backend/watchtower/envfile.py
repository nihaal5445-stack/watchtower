"""Load KEY=VALUE settings from an env file without overriding real environment variables.

Search order: $WATCHTOWER_ENV, ~/.watchtower.env (survives re-unzipping the repo), <repo>/.env.
Values are never printed or logged.
"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ENV = Path(__file__).resolve().parents[2] / ".env"


def load_env() -> str | None:
    candidates = [os.environ.get("WATCHTOWER_ENV"), str(Path.home() / ".watchtower.env"), str(REPO_ENV)]
    for c in candidates:
        if c and Path(c).is_file():
            for line in Path(c).read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key, value = key.strip().removeprefix("export ").strip(), value.strip().strip("'\"")
                if key and key not in os.environ:
                    os.environ[key] = value
            return c
    return None
