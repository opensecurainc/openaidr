"""Cached LiteLLM list prices for local token accounting."""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
from pathlib import Path
import random
import re
import threading
import time

import httpx

from openaidr.core.files import atomic_write
from openaidr.core.model_pricing import (
    MAX_BYTES, FIELDS, Snapshot, close_intervals, download_catalog, fetch_snapshot,
    rates_at, rates_from_feed, token_cost, token_rates, utc_stamp,
)
from . import network_proxy
from .config import configuration_lock

DAY = 86400
HOUR = 3600
FEED = "model_prices_and_context_window.json"


def fetch_prices(client, previous):
    """Return the snapshot, mirror ETag and the direct feed's effective time, if used."""
    try:
        snapshot, etag = fetch_snapshot(client, previous.etag)
        return snapshot, etag, None
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 401:
            raise

    # Pin the file to the commit that supplies its earliest known price date.
    commits = f"https://api.github.com/repos/BerriAI/litellm/commits?path={FEED}&sha=main&per_page=1"
    body, _ = download_catalog(client, commits)
    try:
        commit = json.loads(body)[0]
        revision = commit["sha"]
        effective = utc_stamp(commit["commit"]["committer"]["date"]).timestamp()
    except (KeyError, IndexError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError("Invalid LiteLLM commit metadata") from exc
    now = datetime.now(timezone.utc)
    if (not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision)
            or not 0 < effective <= now.timestamp()):
        raise ValueError("Invalid LiteLLM revision or date")
    if revision == previous.revision:
        snapshot = Snapshot(revision, now, previous.rows, previous.other_models, previous.other_effective)
        return snapshot, previous.etag, effective

    body, _ = download_catalog(client, f"https://raw.githubusercontent.com/BerriAI/litellm/{revision}/{FEED}")
    models, others = rates_from_feed(json.loads(body))
    rows = {name: (effective, rates) for name, rates in models.items()}
    other_effective = dict.fromkeys(others, effective)
    # An unrelated feed edit must not reset a model's known pricing interval.
    if previous.revision:
        for name, rates in models.items():
            if name in previous.rows and previous.rows[name][1] == rates:
                rows[name] = previous.rows[name]
        for name, rates in others.items():
            if previous.other_models.get(name) == rates:
                other_effective[name] = previous.other_effective[name]
    # A mirror ETag can only validate the snapshot it came with.
    return Snapshot(revision, now, rows, others, other_effective), "", effective


def encode_cache(cached):
    def encode(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    payload = encode(cached)
    excess = len(payload) - MAX_BYTES
    if excess <= 0:
        return payload
    sections = (cached["history"], cached["other_history"])
    intervals = sorted((entry for section in sections for entries in section.values() for entry in entries),
                       key=lambda entry: entry[1])
    discarded = set()
    for entry in intervals:
        discarded.add(id(entry))
        excess -= len(encode(entry))
        if excess <= 0:
            break
    for section in sections:
        for name, entries in list(section.items()):
            section[name] = [entry for entry in entries if id(entry) not in discarded]
            if not section[name]:
                del section[name]
    payload = encode(cached)
    if len(payload) > MAX_BYTES:
        raise ValueError("Latest model prices exceed the cache limit")
    return payload


class Catalog:
    def __init__(self, config):
        self.config = config
        self.path = Path(config["data_dir"]) / "model-pricing.json"
        self.published = 0
        self.revision = ""
        self.rows = {}
        self.other_models = {}
        self.other_effective = {}
        self.history = {}
        self.other_history = {}
        self.legacy = None
        self.initial_fallback = 0
        self.etag = ""
        self.checked = 0
        self.missing = set()
        self.lock = threading.Lock()
        self.next_attempt = time.time() + random.uniform(0, 60)
        self.due = 0
        try:
            with self.path.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("Oversized pricing cache")
            cached = json.loads(raw)
            checked, etag = cached["checked"], cached["etag"]
            if not (type(checked) in (int, float) and 0 < checked <= time.time()
                    and isinstance(etag, str) and etag.isascii() and len(etag) <= 256
                    and etag.isprintable()):
                raise ValueError("Invalid pricing cache metadata")
            rows = self._restore(cached["models"], checked)
            others = {k: token_rates(v) for k, v in cached.get("other_models", {}).items()}
            revision = cached.get("upstream_commit", "")
            if revision:
                effective, published = cached["other_effective"], cached["published_at"]
                if (not re.fullmatch("[0-9a-f]{40}", revision) or type(published) not in (int, float)
                        or not 0 < published <= checked + 300 or effective.keys() != others.keys()
                        or any(type(v) not in (int, float) or not 0 < v <= published for v in effective.values())):
                    raise ValueError("Invalid cached mirror metadata")
                legacy = cached.get("legacy")
                if legacy:
                    if any(type(legacy[k]) not in (int, float) or not 0 < legacy[k] <= published
                           for k in ("checked", "until")):
                        raise ValueError("Invalid legacy pricing dates")
                    legacy["rates"] = {k: token_rates(v) for k, v in legacy["rates"].items()}
                self.history = self._restore_history(cached.get("history", {}), published)
                self.other_history = self._restore_history(cached.get("other_history", {}), published)
                initial = cached.get("initial_fallback", 0)
                if "initial_fallback" not in cached and not (etag or legacy or self.history or self.other_history):
                    # Older direct downloads have one file date for the entire
                    # initial snapshot and no mirror ETag.
                    dates = {start for start, _ in rows.values()} | set(effective.values())
                    if len(dates) == 1:
                        initial = dates.pop()
                if type(initial) in (float, int) and 0 < initial <= published and not legacy:
                    self.initial_fallback = initial
                self.legacy = legacy
                self.published, self.revision, self.other_effective = published, revision, effective
                self.etag = etag
                self.due = checked + DAY * random.uniform(.95, 1)
            self.rows, self.other_models, self.checked = rows, others, checked
        except (OSError, KeyError, ValueError, TypeError, RecursionError, AttributeError, OverflowError):
            pass

    @staticmethod
    def _restore(rows, checked):
        if not isinstance(rows, dict) or not rows:
            raise ValueError("Empty price cache")
        result = {}
        for model, (start, item) in rows.items():
            rates = token_rates(item)
            if (type(start) not in (float, int) or not 0 < start <= checked + 300
                    or FIELDS[0] not in rates or FIELDS[-1] not in rates):
                raise ValueError("Invalid cached model price")
            result[model] = (start, rates)
        return result

    @staticmethod
    def _restore_history(history, published):
        result = {}
        for name, intervals in history.items():
            result[name] = []
            for start, end, rates, revision in intervals:
                if (type(start) not in (float, int) or type(end) not in (float, int)
                        or not 0 < start < end <= published + .000001 or not re.fullmatch("[0-9a-f]{40}", revision)):
                    raise ValueError("Invalid cached price interval")
                result[name].append((start, end, token_rates(rates), revision))
        return result

    def quote(self, model, tier, counts, attrs, when):
        """Defer to bundled pricing when the catalog has no applicable quote."""
        if when is None:
            return NotImplemented
        record = rates_at(self.rows, self.history, model, when.timestamp(), self.revision)
        if record is None:
            if model and len(model) <= 256:
                with self.lock:
                    if len(self.missing) < 128 and model not in self.missing:
                        self.missing.add(model)
                        self.due = min(self.due, max(self.checked + HOUR, time.time()))
            return NotImplemented
        return token_cost(record[1], tier, counts, attrs)

    def cache_identity(self):
        try:
            stat = self.path.stat()
            return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns
        except FileNotFoundError:
            return None

    def refresh(self):
        with configuration_lock(self.path):
            identity, previous = self.cache_identity(), Catalog(self.config)
        now = time.time()
        options = network_proxy.transport_options(self.config, True)
        try:
            with httpx.Client(timeout=10, **options) as client:
                snapshot, etag, fallback_start = fetch_prices(client, previous)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (429, 503):
                delay = exc.response.headers.get("retry-after", "")
                try:
                    seconds = int(delay) if delay.isdecimal() else (
                        parsedate_to_datetime(delay).astimezone(timezone.utc).timestamp() - now)
                    self.next_attempt = max(self.next_attempt, now + seconds)
                except (ValueError, TypeError, OverflowError):
                    pass
            raise
        history, other_history = previous.history, previous.other_history
        legacy = previous.legacy
        initial = previous.initial_fallback
        if snapshot is None:
            rows, others = previous.rows, previous.other_models
            revision, effective, published = previous.revision, previous.other_effective, previous.published
        else:
            published = snapshot.published_at.timestamp()
            rows, others = snapshot.rows, snapshot.other_models
            revision, effective = snapshot.revision, snapshot.other_effective
            if fallback_start is None:
                legacy = None
                initial = 0
            elif not previous.rows:
                # The direct file dates its last edit, not each model's price.
                # Keep the first snapshot as a display-only comparison point.
                initial = fallback_start
            elif previous.rows and not previous.revision:
                # Old offline caches have no dated intervals. Keep their display
                # estimates separate from the new, versioned price evidence.
                rates = dict(previous.other_models)
                rates.update((model, row[1]) for model, row in previous.rows.items())
                legacy = dict(checked=previous.checked, until=fallback_start, rates=rates)
            history, other_history = {}, {}
            if previous.revision:
                history = close_intervals(previous.history, previous.rows, previous.published, previous.revision, rows, published)
                old_other = {k: (previous.other_effective[k], v) for k, v in previous.other_models.items()}
                new_other = {k: (effective[k], v) for k, v in others.items()}
                other_history = close_intervals(previous.other_history, old_other, previous.published, previous.revision, new_other, published)
                for intervals in (history, other_history):
                    for name in list(intervals):
                        intervals[name] = [record for record in intervals[name] if record[1] >= now - 31 * DAY]
                        if not intervals[name]:
                            del intervals[name]
        # Include the notice in each cached copy. Publish data and its ETag together.
        notice = Path(__file__).with_name("litellm-LICENSE.txt").read_text(encoding="utf-8")
        cached = dict(license=notice, checked=now, etag=etag, models=rows, other_models=others,
                      upstream_commit=revision, other_effective=effective, published_at=published,
                      history=history, other_history=other_history, initial_fallback=initial)
        if legacy and now - 31 * DAY < legacy["until"]:
            cached["legacy"] = legacy
        with configuration_lock(self.path):
            if self.cache_identity() == identity:
                atomic_write(self.path, encode_cache(cached).decode("utf-8"))
            # Another refresh may have completed while the HTTP request ran.
            committed = Catalog(self.config)
            with self.lock:
                self.rows, self.other_models = committed.rows, committed.other_models
                self.checked, self.etag, self.due = committed.checked, committed.etag, committed.due
                self.revision, self.other_effective, self.published = committed.revision, committed.other_effective, committed.published
                self.history, self.other_history = committed.history, committed.other_history
                self.legacy = committed.legacy
                self.initial_fallback = committed.initial_fallback

    def run(self, stop, paused):
        while not stop.is_set():
            now = time.time()
            if not paused() and now >= max(self.due, self.next_attempt):
                self.next_attempt = now + HOUR
                if now >= self.checked + DAY * .95:
                    with self.lock:
                        self.missing.clear()
                try:
                    self.refresh()
                except Exception:
                    # Pricing is best effort. Collection continues with the last valid cache.
                    pass
            stop.wait(30)
