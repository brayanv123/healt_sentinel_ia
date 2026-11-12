"""Run the API and dashboard directly with ``python backend/main.py``.

The application itself lives in :mod:`backend.healt_sentinel_ia.main`; this
small module exists so the active file can be used as a convenient VS Code
launch target as well as an ASGI import target for Uvicorn.
"""

from pathlib import Path
import os
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]

# ``python backend/main.py`` has ``backend/`` (rather than the project root)
# on sys.path, so a relative import would fail.  Keep normal package imports
# untouched when Uvicorn loads ``backend.main:app``.
if __package__:
    from .healt_sentinel_ia.main import app
else:
    sys.path.insert(0, str(PROJECT_ROOT))
    from backend.healt_sentinel_ia.main import app


def main() -> None:
    """Start the dashboard server and reload after local code changes."""
    import uvicorn

    # The reload worker imports ``backend.main:app`` independently.  Its
    # working directory must therefore be the project root too.
    os.chdir(PROJECT_ROOT)
    uvicorn.run(
        "backend.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        reload_dirs=[str(PROJECT_ROOT / "backend"), str(PROJECT_ROOT / "frontend")],
    )


if __name__ == "__main__":
    main()
