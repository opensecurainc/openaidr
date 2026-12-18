"""Access audit records identify approver, access, changes and removal."""

import os
import re
from datetime import datetime
from pathlib import Path

from fastapi.testclient import TestClient

from openaidr.server.app import create_app
from openaidr.server.auth import hash_password
from openaidr.server.config import Config
from openaidr.server.permissions import ROLES
from test_store import db, tenant  # noqa: F401

PASSWORD = "test-password-123"
HEADERS = {"X-OpenAIDR-CSRF": "1"}


def record(db, action, target_id):
    return db.one(
        "SELECT at,actor_id,actor_name,details FROM audit_log WHERE action=$1 AND target_id=$2 ORDER BY at DESC LIMIT 1",
        action, target_id,
    )


def test_tenant_access_lifecycle_records_approval_changes_and_removal(db):
    workspace = tenant(db)
    owner = db.create_tenant_owner(workspace["id"], "owner@example.test", "Owner", hash_password(PASSWORD),
                                   "Workspace Owner")
    created = record(db, "user.create", owner["id"])["details"]
    assert created["approved_by"] == {"type": "operator", "id": "", "name": "Workspace Owner"}
    assert (created["name"], created["roles"]) == ("Owner", list(ROLES))

    cfg = Config(database_url=os.environ["OPENAIDR_TEST_DATABASE_URL"], tenant_id=workspace["id"])
    cfg.set_services("api,ingest")
    app = create_app(cfg, db)
    admin, member = TestClient(app, headers=HEADERS), TestClient(app, headers=HEADERS)
    try:
        assert admin.post("/api/v1/auth/login", json={"email": owner["email"], "password": PASSWORD}).status_code == 200
        invite = admin.post("/api/v1/users/invites", json={"email": "new@example.test", "roles": ["security_analyst"]})
        assert invite.status_code == 201, invite.text
        accepted = member.post("/api/v1/auth/accept-invite",
                               json={"token": invite.json()["token"], "name": "New User", "password": PASSWORD})
        assert accepted.status_code == 200, accepted.text
        user_id = accepted.json()["user"]["id"]

        for ident in (owner["id"], owner["id"].upper(), owner["id"].replace("-", "")):
            path = "/api/v1/users/" + ident
            assert admin.patch(path, json={"status": "disabled"}).status_code == 409
            assert admin.delete(path).status_code == 409
        assert admin.get("/api/v1/auth/me").status_code == 200

        # A withdrawn invitation records the access it would have granted.
        withdrawn = admin.post("/api/v1/users/invites", json={"email": "later@example.test", "roles": ["it_admin"]})
        assert withdrawn.status_code == 201, withdrawn.text
        assert admin.delete("/api/v1/users/invites/" + withdrawn.json()["id"]).status_code == 204
        entry = record(db, "invite.delete", withdrawn.json()["id"])
        assert entry["actor_id"] == owner["id"]
        assert {key: entry["details"][key] for key in ("email", "roles", "approved_by", "accepted")} == {
            "email": "later@example.test", "roles": ["it_admin"],
            "approved_by": {"type": "user", "id": owner["id"]}, "accepted": False,
        }

        # Provisioning: who, approved by whom and when, which roles, granted when.
        approval = record(db, "invite.create", invite.json()["id"])
        grant = record(db, "invite.accept", user_id)
        assert approval["actor_id"] == owner["id"] and approval["actor_name"] == "Owner"
        assert grant["actor_name"] == "New User"
        assert {key: grant["details"][key] for key in ("email", "name", "roles", "invite_id", "approved_by")} == {
            "email": "new@example.test", "name": "New User", "roles": ["security_analyst"],
            "invite_id": invite.json()["id"],
            "approved_by": {"type": "user", "id": owner["id"], "name": "Owner"},
        }
        approved_at = datetime.fromisoformat(grant["details"]["approved_at"])
        assert approved_at <= grant["at"] and abs((approval["at"] - approved_at).total_seconds()) < 5

        # Modification: previous and resulting access, with the account identity.
        endpoint = "/api/v1/users/" + user_id
        assert admin.patch(endpoint, json={"roles": ["it_admin"]}).status_code == 200
        change = record(db, "user.update", user_id)
        assert change["actor_name"] == "Owner"
        assert {key: change["details"][key] for key in (
            "email", "name", "roles_before", "roles_after", "roles_added", "roles_removed", "status_before", "status_after",
        )} == {
            "email": "new@example.test", "name": "New User", "roles_before": ["security_analyst"],
            "roles_after": ["it_admin"], "roles_added": ["it_admin"], "roles_removed": ["security_analyst"],
            "status_before": "active", "status_after": "active",
        }

        # Deprovisioning: disabling removes access when it is recorded.
        assert admin.patch(endpoint, json={"status": "disabled"}).status_code == 200
        disabled = record(db, "user.update", user_id)["details"]
        assert (disabled["status_before"], disabled["status_after"], disabled["roles_removed"]) == ("active", "disabled", [])
        assert member.get("/api/v1/auth/me").status_code in (401, 403)

        # Deletion removes the account row; the record still names the account.
        assert admin.delete(endpoint).status_code == 204
        removal = record(db, "user.delete", user_id)["details"]
        assert {key: removal[key] for key in ("email", "name", "roles_removed", "status_before", "status_after")} == {
            "email": "new@example.test", "name": "New User", "roles_removed": ["it_admin"],
            "status_before": "disabled", "status_after": "deleted",
        }
        assert db.scalar("SELECT count(*) FROM tenant_users WHERE id=$1", user_id) == 0
    finally:
        admin.close()
        member.close()


def test_only_recorded_privacy_erasure_deletes_audit_rows():
    """Audit rows are kept at least one year, so no code path may delete them by age.

    The only direct delete is the request-scoped privacy erasure in migration 0158.
    """
    root = Path(__file__).resolve().parents[1]
    statement = re.compile(r"\b(?:DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?|DROP\s+TABLE(?:\s+IF\s+EXISTS)?)\s+(?:\w+\.)?audit_log\b[^;]*",
                           re.IGNORECASE)
    found = {
        path.relative_to(root).as_posix(): [match.group(0) for match in statement.finditer(path.read_text(encoding="utf-8"))]
        for folder in ("src", "deploy") for path in (root / folder).rglob("*") if path.suffix in (".py", ".sql")
    }
    found = {path: matches for path, matches in found.items() if matches}
    assert found == {"src/openaidr/server/migrations/0158_customer_data_lifecycle.sql": [
        "DELETE FROM audit_log WHERE tenant_id=p_tenant AND target_id=ANY(p_targets::text[])",
    ]}
