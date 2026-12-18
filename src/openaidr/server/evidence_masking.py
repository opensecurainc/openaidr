"""Credential masking the server applies to sensor content before storing it.

The sensor masks credentials before sending, but an older sensor can miss forms
that the current shared rules recognize. The server repeats the sensor's own
masking with every capture permission granted, so it hides credentials without
removing or truncating anything the sensor chose to send. Identifiers, evidence
ordering, and counters are untouched.
"""

import copy

from openaidr.core.redact import redact_event, redact_value
from openaidr.core.telemetry import scrub_export

# Everything the sensor permitted is kept; only credential masking applies.
_CAPTURE = {
    "redact": True, "prompt_text": True, "response_text": True, "raw": True,
    "tool_input": True, "tool_output": True, "max_text_bytes": 1 << 62,
}


# Identifiers a broader fallback must not change, by section.
_IDENTITY = {None: ("id", "time", "kind"), "agent": ("product",), "session": ("id", "registration_id"),
             "tool": ("call_id",), "source": ("hook_request_id",), "export": ("id", "record"),
             "evidence": ("version", "logical_id", "observation_id", "stream_id", "sequence", "part")}
UNREADABLE = "[REDACTED:unreadable]"


def _broad(value):
    """Mask every string when the sensor's field masking cannot read a record.

    A malformed record is usually rejected and retained for diagnosis; it must
    not keep a credential because its shape was unexpected.
    """
    try:
        result = redact_value(value)
    except (TypeError, AttributeError, ValueError, RecursionError):
        return UNREADABLE
    if isinstance(value, dict) and isinstance(result, dict):
        for section, keys in _IDENTITY.items():
            source = value if section is None else value.get(section)
            target = result if section is None else result.get(section)
            if isinstance(source, dict) and isinstance(target, dict):
                target.update({key: source[key] for key in keys if key in source and isinstance(source[key], (str, int))})
    return result


def mask_event(event):
    """Return a copy of one event with credentials masked."""
    if not isinstance(event, dict):
        return _broad(event)
    try:
        result = copy.deepcopy(event)
        redact_event(result, _CAPTURE)
    except (TypeError, AttributeError, ValueError, RecursionError):
        return _broad(event)
    return result


def mask_rejected_event(event):
    """A rejected record can contain credentials outside the normal event fields."""
    return _broad(mask_event(event))


def mask_export(signal, payload):
    """Return one OTLP export with the sensor's credential masking applied again.

    All collection permissions are granted, so only credentials and the raw API
    bodies that the sensor never forwards are removed.
    """
    try:
        return scrub_export(signal, payload, capture_prompts=True, capture_tool_details=True)
    except (TypeError, AttributeError, ValueError, KeyError, RecursionError):
        return _broad(payload)
