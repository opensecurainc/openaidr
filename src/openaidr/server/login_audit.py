"""Best-effort audit records for interactive sign-in attempts.

Successful sign-ins are always recorded. Failed attempts are recorded up to
``LIMIT`` times per source address and account each minute; later attempts in
that minute are counted in the next recorded failure for the same key. The
audit table is append-only, so a count cannot be added to an earlier row.
Recording never changes the sign-in response.
"""

import ipaddress
import logging
import re
import threading
import time

log = logging.getLogger(__name__)

WINDOW = 60.0
LIMIT = 5
MAX_KEYS = 10_000
SUCCEEDED, FAILED = "auth.login", "auth.login_failed"
# Users sometimes type a password into the email field: keep only
# email-shaped input, never arbitrary submitted text.
EMAIL = re.compile(r"[^@\s\x00-\x1f\x7f]{1,64}@[^@\s\x00-\x1f\x7f.]+(?:\.[^@\s\x00-\x1f\x7f.]+)+")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def attempted_email(value):
    if isinstance(value, str):
        value = value.strip().lower()
        if len(value) <= 254 and EMAIL.fullmatch(value):
            return value
    return ""


def source_address(request):
    client = request.client
    if client and client.host:
        host = client.host
    else:
        # Unix-socket backends sit behind the bundled Caddy proxy, which
        # replaces client-supplied X-Forwarded-For with the connecting address.
        host = request.headers.get("x-forwarded-for", "").rsplit(",", 1)[-1].strip()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return ""


class LoginAudit:
    def __init__(self, st, clock=time.monotonic):
        self.st, self.clock = st, clock
        self.lock = threading.Lock()
        self.windows = {}

    def admit(self, key):
        """Return previously suppressed attempts to report, or None to suppress."""
        now = self.clock()
        with self.lock:
            if key not in self.windows and len(self.windows) >= MAX_KEYS:
                self.windows = {k: v for k, v in self.windows.items() if now - v[0] < WINDOW}
                if len(self.windows) >= MAX_KEYS:
                    key = ("overflow",)
            start, recorded, suppressed = self.windows.get(key, (None, 0, 0))
            if start is None or now - start >= WINDOW:
                start, recorded = now, 0
            if recorded >= LIMIT:
                self.windows[key] = (start, recorded, suppressed + 1)
                return None
            self.windows[key] = (start, recorded + 1, 0)
            return suppressed

    def _write(self, request, tenant_id, action, actor, target, details):
        address = source_address(request)
        agent = CONTROL.sub("", request.headers.get("user-agent", ""))[:256]
        details.update({k: v for k, v in (("source_address", address), ("user_agent", agent)) if v})
        self.st.audit(tenant_id, actor, action, *target, details)

    def succeeded(self, request, tenant_id, method, account, principal="user"):
        try:
            self._write(request, tenant_id, SUCCEEDED,
                        dict(type=principal, id=account["id"], name=account.get("name", "")),
                        (principal, account["id"]), dict(method=method, email=account.get("email", "")))
        except Exception:
            log.exception("sign-in audit failed")

    def failed(self, request, tenant_id, method, reason, *, account=None, email="", principal="user"):
        try:
            email = account.get("email", "") if account else attempted_email(email)
            key = (tenant_id, principal, source_address(request), account["id"] if account else "")
            suppressed = self.admit(key)
            if suppressed is None:
                return
            details = dict(method=method, reason=reason)
            if email:
                details["email"] = email
            if suppressed:
                details["suppressed_attempts"] = suppressed
            actor = (dict(type=principal, id=account["id"], name=account.get("name", "")) if account
                     else dict(type="anonymous", id="", name=email))
            self._write(request, tenant_id, FAILED, actor, (principal, account["id"] if account else ""), details)
        except Exception:
            log.exception("sign-in audit failed")
