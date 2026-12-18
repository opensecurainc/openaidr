"""Interactive sign-in attempts are audited without changing sign-in results."""

import os

from fastapi.testclient import TestClient

from openaidr.server import login_audit
from openaidr.server.app import create_app
from openaidr.server.auth import hash_password
from openaidr.server.config import Config
from openaidr.server.store import new_id
from test_store import db, tenant  # noqa: F401

PASSWORD = "test-password-123"


def sign_ins(db, tenant_id):
    return db.many(
        "SELECT tenant_id,actor_type,actor_id,actor_name,action,target_type,target_id,details FROM audit_log "
        "WHERE action LIKE 'auth.login%' AND tenant_id IS NOT DISTINCT FROM $1 ORDER BY at,id",
        tenant_id,
    )


def test_password_sign_ins_record_outcomes_without_secrets(db, monkeypatch):
    workspace = tenant(db)
    user = db.create_user(workspace["id"], new_id() + "@example.test", "Owner", hash_password(PASSWORD), "owner")
    disabled = db.create_user(workspace["id"], new_id() + "@example.test", "Former", hash_password(PASSWORD), "viewer")
    db.execute("UPDATE tenant_users SET status='disabled' WHERE id=$1", disabled["id"])
    url = os.environ["OPENAIDR_TEST_DATABASE_URL"]
    cfg = Config(database_url=url, tenant_id=workspace["id"])
    cfg.set_services("api,ingest")
    headers = {"X-OpenAIDR-CSRF": "1", "User-Agent": "Browser\x07/1"}
    client = TestClient(create_app(cfg, db), headers=headers)
    try:
        for email, password, status in (
            ("missing@example.test", PASSWORD, 401),
            ("secret-typed-here", PASSWORD, 401),
            (user["email"], "wrong-password", 401),
            (disabled["email"], PASSWORD, 403),
            (user["email"], PASSWORD, 200),
        ):
            assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == status
        rows = sign_ins(db, workspace["id"])
        assert [(r["action"], r["details"].get("reason"), r["actor_id"], r["details"].get("email")) for r in rows] == [
            ("auth.login_failed", "unknown_account", "", "missing@example.test"),
            ("auth.login_failed", "unknown_account", "", None),
            ("auth.login_failed", "invalid_password", user["id"], user["email"]),
            ("auth.login_failed", "account_disabled", disabled["id"], disabled["email"]),
            ("auth.login", None, user["id"], user["email"]),
        ]
        assert rows[0]["actor_type"] == "anonymous" and rows[-1]["actor_type"] == "user"
        assert all(r["details"]["method"] == "password" and r["details"]["user_agent"] == "Browser/1" for r in rows)
        assert not any(secret in str(r) for r in rows for secret in (PASSWORD, "wrong-password", "secret-typed-here"))
        listed = client.get("/api/v1/audit", params={"category": "sign_ins"}).json()["items"]
        assert [r["action"] for r in listed] == ["auth.login"] + ["auth.login_failed"] * 4
        db.audit(workspace["id"], {"type": "user", "id": user["id"]}, "policy.update", "policy", workspace["id"])
        db.audit(workspace["id"], {"type": "user", "id": user["id"]}, "dashboard.page.view", "dashboard_page", "/")
        listed = client.get("/api/v1/audit", params={"category": "actions"}).json()["items"]
        assert [r["action"] for r in listed] == ["policy.update"]
        listed = client.get("/api/v1/audit", params={"category": "all"}).json()["items"]
        assert len(listed) == 7

        # Recording is best effort: an audit failure never changes the sign-in result.
        def broken(*args, **kwargs):
            raise RuntimeError("audit unavailable")

        monkeypatch.setattr(db, "audit", broken)
        assert client.post("/api/v1/auth/login", json={"email": user["email"], "password": "wrong-password"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"email": user["email"], "password": PASSWORD}).status_code == 200
    finally:
        client.close()


def test_repeated_failures_are_bounded_and_counted():
    now = [0.0]
    audit = login_audit.LoginAudit(None, clock=lambda: now[0])
    first = [audit.admit("key") for _ in range(login_audit.LIMIT + 3)]
    assert first == [0] * login_audit.LIMIT + [None] * 3
    assert audit.admit("other") == 0
    now[0] += login_audit.WINDOW
    assert audit.admit("key") == 3
    assert audit.admit("key") == 0


def test_attempted_email_keeps_only_email_shaped_input():
    assert login_audit.attempted_email(" User@Example.COM ") == "user@example.com"
    for value in ("hunter2", "p@ss", "a@b", "two words@example.com", None, 7, "x" * 250 + "@example.com"):
        assert login_audit.attempted_email(value) == ""
