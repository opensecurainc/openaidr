"""Sensor capture filtering with the shared credential redactor."""

import copy
import json
import re

from openaidr_common.redact import (
    SecretRedactor as SecretRedactor,
    _REDACTOR as _REDACTOR,
    contains_secret as contains_secret,
    is_secret_key as is_secret_key,
    redact_string as redact_string,
    redact_value as redact_value,
)

_MARKER = re.compile(r"\[REDACTED(?::[a-z0-9-]+)?\]")
_FIELD_MARKER = "[REDACTED:assignment]"


def _compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class _ObjectPairs:
    def __init__(self, pairs):
        self.pairs = pairs


class _FieldRedactor:
    """Apply the shared rules to each field of one JSON document.

    Serialized JSON escapes the quotes that credential rules match on, and a
    replacement beside one can make the document unreadable. Checking each
    field keeps both the rule context and the surrounding evidence.
    """

    def __init__(self, document):
        lower = document.lower()
        # JSON can hide a keyword behind a Unicode escape or an escaped URL slash.
        escaped = "\\u" in lower or "\\/" in lower
        self.rules = copy.copy(_REDACTOR)
        # Large documents can hold thousands of fields. Only rules whose
        # keywords occur somewhere in the document can match any of them.
        self.rules.patterns = [
            rule for rule in _REDACTOR.patterns
            if escaped or not rule[3] or any(word in lower for word in rule[3])
        ]
        self.changed = False
        self.names = {}

    def names_credential(self, key):
        """Whether the text rules treat ``key=value`` as a credential."""
        if key not in self.names:
            self.names[key] = self.assigned(key, "synthetic1")
        return self.names[key]

    def assigned(self, key, value):
        prefix = key + "="
        clean = self.rules.redact(f"{prefix}{value}")[0]
        # Several rules recognize credential field names, each with its own label.
        return clean.startswith(prefix) and _MARKER.fullmatch(clean[len(prefix):]) is not None

    def plain(self, text):
        clean, names = self.rules.redact(text)
        self.changed = self.changed or bool(names)
        return clean

    def text(self, text, key):
        if text.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(text, object_pairs_hook=_ObjectPairs)
            except (ValueError, RecursionError):
                pass
            else:
                before, self.changed = self.changed, False
                clean = self.value(parsed)
                touched, self.changed = self.changed, before or self.changed
                return _compact(clean) if touched else text
        if key:
            # Some rules, such as Basic authorization, need the field name.
            prefix = key + ": "
            clean, names = self.rules.redact(prefix + text)
            if clean.startswith(prefix):
                self.changed = self.changed or bool(names)
                return clean[len(prefix):]
        return self.plain(text)

    def value(self, value, key=None):
        if isinstance(value, (dict, _ObjectPairs)):
            pairs = value.items() if isinstance(value, dict) else value.pairs
            reserved = value if isinstance(value, dict) else {name for name, _ in pairs}
            result = {}
            for name, item in pairs:
                label = self.plain(name) if isinstance(name, str) else name
                while label in result or (label != name and label in reserved):
                    label += " [duplicate]"
                result[label] = self.value(item, name if isinstance(name, str) else None)
            return result
        if isinstance(value, (list, tuple)):
            return [self.value(item, key) for item in value]
        hidden = False
        if key and isinstance(value, str):
            hidden = value and not _MARKER.fullmatch(value) and self.names_credential(key)
        elif key and isinstance(value, (int, float)) and not isinstance(value, bool):
            # Keep the text rules' minimum length, so short counters stay readable.
            hidden = self.names_credential(key) and self.assigned(key, value)
        if hidden:
            self.changed = True
            return _FIELD_MARKER
        return self.text(value, key) if isinstance(value, str) else value


def redact_fields(value):
    """Redact nested JSON field by field and return ``(value, changed)``."""
    document = _compact(value)
    fields = _FieldRedactor(document)
    if not fields.rules.patterns:
        return value, False
    try:
        return fields.value(value), fields.changed
    except RecursionError:
        # Extremely deep input keeps its evidence through the text rules.
        text, names = redact_string(document)
        try:
            return json.loads(text), bool(names)
        except ValueError:
            return {"_redacted": True}, True


def redact_event(event, capture):
    limit = capture.get("max_text_bytes") or 16384
    evidence = event.get("evidence")

    def mark_gap(reason):
        if (
            isinstance(evidence, dict)
            and evidence.get("version") == 1
            and isinstance(evidence.get("gaps"), list)
            and reason not in evidence["gaps"]
        ):
            evidence["gaps"].append(reason)

    def omit(obj, key):
        if key in obj:
            obj.pop(key)
            mark_gap("capture_disabled")

    if event.get("kind") in ("prompt", "response") and not capture.get(
        event["kind"] + "_text"
    ):
        omit(event, "text")
    if not capture.get("raw"):
        omit(event, "raw")
    tool = event.get("tool", {})
    if not capture.get("tool_input"):
        omit(tool, "input")
    if not capture.get("tool_output"):
        omit(tool, "output")

    def redact(text):
        if capture.get("redact"):
            text, names = redact_string(text)
            if names:
                event["redacted"] = True
        return text

    def clean(text):
        text = redact(text)
        if len(text.encode()) > limit:
            event["truncated"] = True
            text = text.encode()[:limit].decode("utf-8", errors="ignore")
        return text

    for obj, key in (
        (event, "text"),
        (event.get("command", {}), "text"),
        (tool, "output"),
    ):
        if obj.get(key):
            obj[key] = clean(obj[key])
    for section, keys in (
        ("command", ("cwd", "description")),
        ("file", ("path",)),
        ("network", ("url", "host")),
        ("session", ("cwd",)),
    ):
        obj = event.get(section)
        if not isinstance(obj, dict):
            continue
        for key in keys:
            if isinstance(obj.get(key), str):
                obj[key] = redact(obj[key])

    def fields(value):
        if capture.get("redact"):
            value, changed = redact_fields(value)
            if changed:
                event["redacted"] = True
        return value

    if tool.get("input") is not None:
        tool["input"] = fields(tool["input"])
        text = _compact(tool["input"])
        if len(text.encode()) > limit:
            tool["input"] = {
                "_truncated": True,
                "prefix": text.encode()[:limit].decode("utf-8", errors="ignore"),
            }
            event["truncated"] = True
    if "raw" in event:
        event["raw"] = fields(event["raw"])
        if len(json.dumps(event["raw"]).encode()) > 4 * limit:
            event.pop("raw")
            event["truncated"] = True
    if event.get("redacted"):
        mark_gap("content_redacted")
    if event.get("truncated"):
        mark_gap("content_truncated")
