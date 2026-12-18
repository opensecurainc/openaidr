"""Read a workspace report for the current enrollment and cache it for offline use."""

import json
from pathlib import Path

import httpx

from openaidr.core.files import atomic_write
from .config import Config, configuration_lock
from .runtime import Client
from .usage import identity


def connection_scope(config):
    if (config.get("connection_mode", "organization") == "organization" and config.enrolled()
            and not config.get("disabled") and not config.get("desktop_removal")):
        return identity(config)
    return None


def read(config, params):
    days, zone, scope = params.get("days"), params.get("time_zone"), params.get("scope")
    if type(days) is not int or days not in (1, 30) or not isinstance(zone, str) or not 0 < len(zone) <= 128:
        raise ValueError("Invalid workspace usage period or time zone.")
    with configuration_lock(config.path):
        config = Config.load(config.path)
        if not scope or scope != connection_scope(config):
            raise ValueError("The workspace connection changed. Refresh usage.")
        client = Client.from_config(config)

    period = "24h" if days == 1 else "30d"
    result = None
    denied = False
    try:
        result = client.post("usage/device-report", {"range": period, "time_zone": zone}, timeout=8)
    except httpx.HTTPStatusError as exc:
        denied = exc.response.status_code < 500 and exc.response.status_code != 429
    except httpx.TransportError:
        pass
    finally:
        client.close()

    with configuration_lock(config.path):
        current = Config.load(config.path)
        if connection_scope(current) != scope:
            raise ValueError("The workspace connection changed. Refresh usage.")
        directory = Path(config["data_dir"])
        path = directory / f"workspace-usage-{days}.json"
        if denied:
            for length in (1, 30):
                (directory / f"workspace-usage-{length}.json").unlink(missing_ok=True)
            raise ValueError("Workspace usage is unavailable for this connection. You can view usage on this device.")
        stale = result is None
        if stale:
            try:
                cached = json.loads(path.read_bytes())
                if cached["scope"] == scope:
                    result = cached["report"]
            except (OSError, ValueError, KeyError, TypeError):
                pass
        if (not isinstance(result, dict) or result.get("version") != 1 or result.get("source") != "workspace"
                or result.get("sensor_id") != config["sensor_id"]
                or (config.get("tenant_id") and result.get("tenant_id") != config["tenant_id"])
                or result.get("range") != period or result.get("timezone") != zone
                or not result.get("revision") or not result.get("until") or not result.get("since")
                or not isinstance(result.get("summary"), dict) or not result.get("series")):
            raise ValueError("Could not read this workspace report. You can view usage on this device.")
        if not stale:
            try:
                atomic_write(path, json.dumps({"scope": scope, "report": result}, separators=(",", ":")))
            except OSError:
                pass
        return {**result, "scope": scope, "offline": stale}
