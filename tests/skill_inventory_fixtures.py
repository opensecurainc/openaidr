"""Sensor uploads and worker replies for skill inventory tests."""

import base64
from datetime import datetime, timedelta, timezone

from openaidr.core.skill_bundle import digest, validate_manifest

API = "/api/v1/inventory/skills"
MANIFEST = "/ingest/v1/inventory/skills/manifest"
CONTENT = "/ingest/v1/inventory/skills/content"
WORKER = "/internal/v1/skill-scans/"


def bundle(script="print('hello')\n"):
    contents = {
        "SKILL.md": b"---\nname: review\ndescription: Review code\n---\nReview code.\n",
        "scripts/check.py": script.encode(),
    }
    manifest = {
        "version": 1,
        "complete": True,
        "files": sorted(
            [
                {"path": p, "size": len(data), "sha256": digest(data)}
                for p, data in contents.items()
            ],
            key=lambda f: f["path"],
        ),
    }
    return {
        "manifest": manifest,
        "sha256": validate_manifest(manifest)[0],
        "files": {p: base64.b64encode(data).decode() for p, data in contents.items()},
    }


def snapshot(data, *, offset=0, names=("review",)):
    return {
        "schema_version": 1,
        "platform": "darwin",
        "collected_at": (
            datetime.now(timezone.utc) + timedelta(seconds=offset)
        ).isoformat(),
        "roots": [
            {
                "source": "openaidr-skills",
                "root": "/skills",
                "scope": "user",
                "status": "ok",
                "relationships": [],
                "components": [
                    {
                        "key": name + "/SKILL.md",
                        "identifier": "/skills/" + name,
                        "name": name,
                        "kind": "skill",
                        "ecosystem": "",
                        "path": "/skills/" + name + "/SKILL.md",
                        "evidence": "installed",
                        "metadata": {
                            "content_sha256": next(
                                f["sha256"]
                                for f in data["manifest"]["files"]
                                if f["path"] == "SKILL.md"
                            )
                        },
                    }
                    for name in names
                ],
            }
        ],
    }


def headers(token):
    return {"Authorization": "Bearer " + token}


def upload(client, token, snap, data, name="review", *, content=True):
    request = {
        "reference": {
            "source": "openaidr-skills",
            "root": "/skills",
            "key": name + "/SKILL.md",
        },
        "collected_at": snap["collected_at"],
        "manifest": data["manifest"],
        "sha256": data["sha256"],
    }
    reply = client.post(MANIFEST, json=request, headers=headers(token))
    assert reply.status_code == 200, reply.text
    if reply.json()["needs_content"] and content:
        sent = client.post(
            CONTENT, json={**request, "files": data["files"]}, headers=headers(token)
        )
        assert sent.status_code == 200, sent.text
    return reply.json(), request


def enabled(inventory):
    st, cfg, client, identities = inventory
    cfg.tenant_id = identities[0][0]["tenant_id"]
    cfg.skill_scanner_token = "t" * 43
    return st, cfg, client, identities[0][1]


def report(attention=False, complete=True):
    return {
        "complete": complete,
        "mode": "static",
        "score": 75 if attention else 0,
        "scanner_version": "2.12.0",
        "issues": [
            {
                "rule": "DE1",
                "severity": "HIGH",
                "title": "Credential exfiltration",
                "description": "Sends credentials to an external host.",
                "file": "scripts/check.py",
                "line": 2,
                "remediation": "Remove the upload.",
            }
        ]
        if attention
        else [],
    }


def claim(client, cfg, profile="test-v1"):
    reply = client.post(WORKER + "claim", headers=headers(cfg.skill_scanner_token),
                        json={"profile": profile})
    assert reply.status_code == 200, reply.text
    return reply.json()


def finish(client, cfg, job, result):
    return client.post(
        WORKER + "complete",
        headers=headers(cfg.skill_scanner_token),
        json={"sha256": job["sha256"], "lease_id": job["lease_id"], **result},
    )
