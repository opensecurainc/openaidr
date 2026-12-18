"""OpenAIDR's first-party mirror and shared, exact-model token rates."""

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
import json
import math
import re
import time

import httpx

URL = "https://api.opensecura.ai/v1/pricing/models"
MAX_BYTES = 16 << 20
FIELDS = ("input_cost_per_token", "cache_read_input_token_cost", "cache_creation_input_token_cost",
          "output_cost_per_token")
TIERS = {"": "", "standard": "", "default": "", "auto": "", "priority": "_priority",
         "fast": "_priority", "ultrafast": "_ultrafast", "batch": "_batches", "flex": "_flex"}
CONTEXT = re.compile(r"_above_([0-9]{1,8})k_tokens")


def token_rates(item):
    rates = {}
    for name, value in item.items():
        if name.startswith(FIELDS):
            if type(value) not in (float, int) or not math.isfinite(value) or not 0 <= value <= 2**53:
                raise ValueError("Invalid token price")
            rates[name] = value
    return rates


def rates_from_feed(data):
    """Separate direct OpenAI quotes from additional exact IDs used by the display."""
    if not isinstance(data, dict):
        raise ValueError("Invalid model pricing catalog")
    openai, others = {}, {}
    for model, item in data.items():
        if (not isinstance(item, dict) or not item.get("litellm_provider")
                or item.get("mode") not in ("chat", "responses") or "tiered_pricing" in item):
            continue
        if FIELDS[0] not in item or FIELDS[-1] not in item:
            continue
        direct = "/" not in model and item["litellm_provider"] == "openai"
        try:
            rates = token_rates(item)
        except (ValueError, OverflowError):
            if direct:
                raise
            continue
        (openai if direct else others)[model] = rates
    if not openai:
        raise ValueError("No supported model prices")
    return openai, others


def token_cost(rates, tier, counts, attrs, *, hour_writes=0):
    suffix = TIERS.get(tier)
    if suffix is None:
        return None
    total_input = sum(counts[:3])
    thresholds = {int(match[1]) for key in rates if (match := CONTEXT.search(key))}
    threshold = max((size for size in thresholds if total_input > size * 1000), default=0)
    context = f"_above_{threshold}k_tokens" if threshold else ""
    units = dict(zip(FIELDS, counts))
    if counts[2]:
        retention = attrs.get("prompt_cache_retention")
        if retention == "12h":
            units[FIELDS[2] + "_above_12hr"] = units.pop(FIELDS[2])
        elif retention not in (None, "", "30m"):
            return None
    if hour_writes:
        units[FIELDS[2]] -= hour_writes
        units[FIELDS[2] + "_above_1hr"] = hour_writes
    cost = Decimal(0)
    for field, count in units.items():
        if count:
            rate = rates.get(field + context + suffix)
            if rate is None:
                return NotImplemented
            cost += count * Decimal(str(rate))
    return cost


def close_intervals(history, rows, published, revision, updated, updated_at):
    """Retain previously witnessed rates, stopping before any unobserved gap."""
    if updated_at < published:
        # A rollback replaces the current rates, but does not invalidate
        # observations that predate the restored catalog.
        retained = {}
        for name, intervals in history.items():
            cutoff = updated[name][0] if name in updated else updated_at + .000001
            for start, end, rates, source in intervals:
                if start < cutoff:
                    retained.setdefault(name, []).append((start, min(end, cutoff), rates, source))
        return retained
    result = dict(history)
    for name, (start, rates) in rows.items():
        replacement = updated.get(name)
        if replacement and tuple(replacement) == (start, rates):
            continue
        # Publication is evidence through that microsecond. An intervening
        # upstream revision could have been missed before our next download.
        end = published + .000001
        if replacement:
            end = min(end, replacement[0])
        if start < end:
            result[name] = [*history.get(name, ()), (start, end, rates, revision)]
    return result


def rates_at(rows, history, model, stamp, revision):
    record = rows.get(model)
    if record and record[0] <= stamp:
        return record[0], record[1], revision
    for start, end, rates, previous_revision in reversed(history.get(model, ())):
        if start <= stamp < end:
            return start, rates, previous_revision
    return None


@dataclass(frozen=True)
class Snapshot:
    revision: str
    published_at: datetime
    rows: dict
    other_models: dict
    other_effective: dict = field(default_factory=dict)
    notice: str = ""
    history: dict = field(default_factory=dict)
    generation: int = 0

    def rates_at(self, model, when):
        if when is None:
            return None
        return rates_at(self.rows, self.history, model, when.timestamp(), self.revision)

    def quote(self, model, tier, counts, attrs, when):
        record = self.rates_at(model, when)
        return NotImplemented if record is None else token_cost(record[1], tier, counts, attrs)


def utc_stamp(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.utcoffset() is None or stamp.utcoffset().total_seconds() != 0:
        raise ValueError("UTC timestamp required")
    return stamp


def parse_snapshot(payload):
    if not isinstance(payload, dict) or type(payload.get("schema_version")) is not int or payload["schema_version"] != 1:
        raise ValueError("Invalid catalog schema")
    revision = payload.get("upstream_commit", "")
    if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Invalid catalog revision")
    notice = payload.get("license")
    if not isinstance(notice, str) or not notice.strip() or len(notice) > 16_384:
        raise ValueError("Invalid pricing license")
    try:
        published = utc_stamp(payload["published_at"])
        models, others = rates_from_feed(payload["models"])
        effective = {name: utc_stamp(payload["effective_from"][name]).timestamp() for name in (*models, *others)}
        rows = {name: (effective[name], rates) for name, rates in models.items()}
    except (KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError("Invalid catalog metadata") from exc
    if published.timestamp() > time.time() + 300 or any(start <= 0 or start > published.timestamp() for start in effective.values()):
        raise ValueError("Invalid catalog effective dates")
    return Snapshot(revision, published, rows, others, {key: effective[key] for key in others}, notice)


def download_catalog(client, url, etag=""):
    headers = {"If-None-Match": etag} if etag else {}
    with client.stream("GET", url, headers=headers, follow_redirects=False) as response:
        if response.status_code == 304 and etag:
            return None, etag
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("Unexpected catalog response")
        deadline = time.monotonic() + 20
        body = bytearray()
        for chunk in response.iter_bytes(chunk_size=65536):
            if time.monotonic() > deadline:
                raise TimeoutError("Pricing download took too long")
            if len(body) + len(chunk) > MAX_BYTES:
                raise ValueError("Oversized pricing catalog")
            body.extend(chunk)
        current = response.headers.get("etag", "")
        if len(current) > 256 or not current.isascii() or not current.isprintable():
            current = ""
        return body, current


def fetch_snapshot(client, etag, *, url=None):
    body, current = download_catalog(client, url or URL, etag)
    return (parse_snapshot(json.loads(body)) if body is not None else None), current
