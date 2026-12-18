"""Deliver retained Antigravity request accounting to the current workspace."""

from datetime import datetime, timezone
import time

import httpx

from openaidr.core.model_pricing import utc_stamp

from . import usage, usage_estimates
from .config import Config
from .model_pricing import Catalog


BATCH = 100
ENDPOINT = "usage/antigravity-requests"


class Delivery:
    def __init__(self, config, queue, paused, version):
        self.config, self.queue, self.paused, self.version = config, queue, paused, version
        self.scope = usage.identity(config)
        self.enrolled_at = 0
        self.quote_key = None
        self.quote = None

    def current(self):
        saved = Config.load(self.config.path)
        options = saved.get("telemetry") or {}
        if (self.paused() or saved.get("disabled") or saved.get("desktop_removal") or not saved.enrolled()
                or saved.get("connection_mode", "organization") != "organization"
                or not options.get("enabled", True) or "antigravity" in options.get("disabled_agents", [])
                or usage.identity(saved) != self.scope or saved["data_dir"] != self.config["data_dir"]):
            return None
        return saved

    def pending(self, since, until, revision):
        # The recovery receipt and its pricing inputs survive detail compaction.
        # Select by acknowledgment, so late files with older timestamps still ship.
        with self.queue.lock:
            return self.queue.db.execute("""
                SELECT p.event_key,p.happened_at,p.model,p.tier,p.cached,p.incoming,p.outgoing,
                    p.written,p.retention,p.hour_writes
                FROM usage_recovered r JOIN usage_price_inputs p USING(event_key)
                LEFT JOIN antigravity_delivery d ON d.scope=? AND d.event_key=r.event_key
                WHERE r.application='antigravity' AND p.application='antigravity'
                    AND p.happened_at=r.happened_at AND r.happened_at>=? AND r.happened_at<=?
                    AND (d.event_key IS NULL OR (d.retry_at<=? AND (
                        d.priced IS NULL OR (d.priced=0 AND d.quote_revision<>?))))
                ORDER BY r.happened_at,r.event_key LIMIT ?
            """, (self.scope, since, until, time.time(), revision, BATCH)).fetchall()

    def verify(self, result, config, count):
        if (not isinstance(result, dict) or type(result.get("accepted")) is not int or result["accepted"] != count
                or result.get("sensor_id") != config["sensor_id"] or not isinstance(result.get("tenant_id"), str)
                or not result["tenant_id"] or (config.get("tenant_id") and result["tenant_id"] != config["tenant_id"])):
            raise ValueError("Antigravity accounting response did not match this enrollment")
        stamp = utc_stamp(result["enrolled_at"])
        if stamp.timestamp() <= 0:
            raise ValueError("Invalid enrollment timestamp")
        return result["tenant_id"], stamp.timestamp()

    def deliver(self, stop):
        from .runtime import Client

        config = self.current()
        if config is None or stop.is_set():
            return
        now = usage.datetime.now(timezone.utc)
        cutoff = usage.local_start(now, 30).timestamp()
        key = usage_estimates.cache_key(config)
        revision = f"{self.version}/{key}"
        if not self.pending(max(cutoff, self.enrolled_at), now.timestamp(), revision):
            return
        client = Client.from_config(config, self.version)
        try:
            discovery = client.post(ENDPOINT, {"requests": []}, timeout=8)
            enrollment = self.verify(discovery, config, 0)
            self.enrolled_at = enrollment[1]
            if self.quote is None or self.quote_key != key:
                self.quote = usage_estimates.historical_quote(Catalog(config))
                self.quote_key = key
            while not stop.is_set() and self.current() is not None:
                rows = self.pending(max(cutoff, self.enrolled_at), now.timestamp(), revision)
                if not rows:
                    break
                batch = [(self.record(row), row["happened_at"]) for row in rows]
                if not self.send(client, config, enrollment, revision, batch, stop):
                    break
                if len(batch) < BATCH:
                    break
                stop.wait(0.25)
        finally:
            client.close()

    def record(self, row):
        stamp = row["happened_at"]
        cost, price_date = self.quote(
            row["model"], "antigravity", stamp, row["tier"], row["cached"],
            row["incoming"], row["outgoing"], row["written"], row["retention"], row["hour_writes"])
        if cost is not None and cost > 2**53 - 1:
            cost, price_date = None, None
        return dict(
            request_id=row["event_key"], happened_at=datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
            model=row["model"].strip() if row["model"].isprintable() else "Unattributed",
            input_tokens=row["incoming"] - row["written"], cache_read_tokens=row["cached"],
            cache_write_tokens=row["written"], output_tokens=row["outgoing"], estimated_cost_usd=cost,
            price_date=datetime.fromtimestamp(price_date, timezone.utc).date().isoformat() if price_date else None,
        )

    def send(self, client, config, enrollment, revision, batch, stop):
        if stop.is_set() or self.current() is None:
            return False
        try:
            result = client.post(ENDPOINT, {"requests": [item for item, _ in batch]}, timeout=8)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 409:
                raise
            if len(batch) > 1:
                # The server rejects a conflicting batch atomically. Deliver
                # its unaffected halves and isolate each conflicting identity.
                mid = len(batch) // 2
                return (self.send(client, config, enrollment, revision, batch[:mid], stop)
                        and self.send(client, config, enrollment, revision, batch[mid:], stop))
            item, stamp = batch[0]
            with self.queue.lock, self.queue.db:
                self.queue.db.execute("""INSERT INTO antigravity_delivery VALUES (?,?,?,NULL,'',?)
                    ON CONFLICT(scope,event_key) DO UPDATE SET retry_at=excluded.retry_at""",
                    (self.scope, item["request_id"], stamp, time.time() + 3600))
            return True

        if self.verify(result, config, len(batch)) != enrollment:
            raise ValueError("Antigravity accounting enrollment changed during delivery")
        with self.queue.lock, self.queue.db:
            self.queue.db.executemany("""INSERT INTO antigravity_delivery VALUES (?,?,?,?,?,0)
                ON CONFLICT(scope,event_key) DO UPDATE SET priced=max(coalesce(priced,0),excluded.priced),
                    quote_revision=excluded.quote_revision,retry_at=0""", [
                (self.scope, item["request_id"], stamp, int(item["estimated_cost_usd"] is not None), revision)
                for item, stamp in batch])
        return True

    def run(self, stop):
        delay = 30
        while not stop.is_set():
            try:
                self.deliver(stop)
                delay = 30
            except Exception:
                # Older workspaces and network failures leave all unconfirmed
                # requests eligible until the local history retention expires.
                delay = min(300, delay * 2)
            stop.wait(delay)
