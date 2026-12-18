"""Credential field rules in the openaidr-common source."""

import json
from pathlib import Path
import time

import pytest

from openaidr_common.redact import SecretRedactor

ROOT = Path(__file__).resolve().parents[1]
REDACTOR = SecretRedactor(ROOT / "packages/common/src/openaidr_common/secret-redaction.yaml")
CASES = [
    case for path in sorted((ROOT / "tests/fixtures").glob("secret-redaction*.json"))
    for case in json.loads(path.read_text(encoding="utf-8"))
]
UUID = "3f1c9a52-7b4e-4d18-9c06-5e2ab7d41f93"
KEY = "aB3dE5fG7hJ9kL2mN4pQ"


@pytest.mark.parametrize(
    "before,secret,after",
    [
        (r'{\"password\": \"', "synthetic-password", r'\", \"page\": 2}'),
        (r"export TOKEN=\'", "synthetic-token", r"\' && run"),
        ('"password": "', "synth&etic;pass,word", '", "page": 2'),
        ("sessionKey: ", UUID, "\nnext: 1"),
        ('ADMIN_SESSION_KEY = "', UUID, '";'),
        ("-H 'X-Session-Key:", UUID, "' https://example.com"),
        ("setRequestProperty('X-Session-Key', '", UUID, "')"),
        (r'{\"x-session-key\":\"', UUID, r'\"}'),
        ("appKey: ", KEY, "\n"),
        ("secret_key = '", KEY, "'"),
        ("SK = '", KEY, "'\nENDPOINT"),
    ],
)
def test_credential_fields_are_redacted(before, secret, after):
    result, names = REDACTOR.redact(before + secret + after)
    assert names
    assert result.startswith(before + "[REDACTED:")
    assert result.endswith("]" + after)
    assert REDACTOR.redact(result) == (result, [])


@pytest.mark.parametrize(
    "source",
    [
        f"user_id: {UUID} trace={UUID}",
        "session_key = request.headers.get('X-Session-Key')",
        "session_key = keys[0] or load_key2(name)",
        'public static final String SESSION_KEY_HEADER = "X-Session-Key";',
        "secretKey: database.password",
        "app_key: string; signing key rotation, step 2",
        "encryption_key: https://kms.example.com/v1/keys/2",
        r"if (\"password\" === field.type1.value) {}",
        r'access-key: \"<path:secret/data/team/app#access-key#1>\"',
        r'{\"token\": \"${GITHUB_TOKEN}\"}',
        "ASK = 'aB3dE5fG7hJ9kL2mN4pQ' and SK = read()",
        "cat /private/tmp/session/-Uexample.html --token-count 5",
    ],
)
def test_ordinary_text_is_preserved(source):
    assert REDACTOR.redact(source) == (source, [])


@pytest.mark.parametrize(
    "key", ["sessionKey", "x-session-key", "accessKeySecret", "dbPassword", "refreshToken", "app_key", "appKey"]
)
def test_structured_credential_names(key):
    assert REDACTOR.is_secret_key(key)


@pytest.mark.parametrize(
    "key", ["monkey", "tokenizer", "maxTokens", "secretName", "sessionId", "hockey", "passwordless", "keyboard"]
)
def test_structured_ordinary_names(key):
    assert not REDACTOR.is_secret_key(key)


def test_existing_credentials_keep_their_rule_and_context():
    for case in CASES:
        result, names = REDACTOR.redact(case["before"] + case["secret"] + case["after"])
        assert names, case["name"]
        assert case["secret"] not in result, case["name"]
        assert result.startswith(case["before"] + "[REDACTED:"), case["name"]
        assert result.endswith("]" + case["after"]), case["name"]


def test_rules_stay_fast_on_long_lines():
    started = time.perf_counter()
    for text in ("password=" * 30000, "session_key " * 30000, 'token: "' + "a" * 300000, "key,app" * 40000):
        REDACTOR.redact(text)
    assert time.perf_counter() - started < 10
