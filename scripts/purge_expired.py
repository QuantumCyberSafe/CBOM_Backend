"""Apply DATA_RETENTION_DAYS once (cron / Kubernetes CronJob without celery beat). Same as `python -m app.cli purge-expired`."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["purge-expired"]))
