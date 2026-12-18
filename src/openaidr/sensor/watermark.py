"""Until when this sensor captured agent activity, kept across restarts.

While the sensor runs, it writes ``coverage.json`` in its data directory every
few seconds, and once more when it stops cleanly. After a restart, the previous
run's last time starts the downtime window: activity written from then on was
not captured live. Transcript collectors read files written in that window from
their start.
"""

import json
import time
from pathlib import Path

from openaidr.core.files import atomic_write

INTERVAL_S = 5
# The longest window recovered; an older part stays skipped.
MAX_WINDOW_S = 168 * 3600


class Coverage:
    def __init__(self, directory):
        self.path = Path(directory) / "coverage.json"
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            data = None
        self.previous = data if isinstance(data, dict) else None

    def start(self, now=None):
        """When the previous run last captured, or None without a window.

        There is none after a first installation or a lost data directory,
        when the previous run was disabled by the backend, or when the clock
        moved back. A clean stop records its exact time; after a crash, the
        last time the run was alive.
        """
        now = time.time() if now is None else now
        data = self.previous
        if not data or data.get("disabled") is not False:
            return None
        moment = data.get("stopped_at", data.get("alive_at"))
        if type(moment) not in (int, float) or not 0 < moment <= now:
            return None
        return float(moment)

    def since(self, now=None):
        """The window's start for the collectors, clipped to its most recent part."""
        now = time.time() if now is None else now
        moment = self.start(now)
        return None if moment is None else max(moment, now - MAX_WINDOW_S)

    def beat(self, disabled):
        self._write({"alive_at": time.time(), "disabled": bool(disabled)})

    def stopped(self, disabled):
        moment = time.time()
        self._write({"alive_at": moment, "stopped_at": moment, "disabled": bool(disabled)})

    def _write(self, data):
        atomic_write(self.path, json.dumps(data, separators=(",", ":")))
