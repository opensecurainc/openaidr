import json
import re
from pathlib import Path

import yaml


class SecretRedactor:
    def __init__(self, rules_path):
        rules = yaml.safe_load(Path(rules_path).read_text(encoding="utf-8"))
        if (
            not isinstance(rules, dict)
            or not isinstance(rules.get("patterns"), list)
            or not rules["patterns"]
        ):
            raise ValueError("secret redaction rules must contain a patterns list")
        key_pattern = rules.get("secret_key_pattern")
        if not isinstance(key_pattern, str) or not key_pattern:
            raise ValueError("secret redaction rules must contain secret_key_pattern")
        self.secret_key_pattern = re.compile(key_pattern, re.I)
        self.patterns = []
        names = set()
        for rule in rules["patterns"]:
            if not isinstance(rule, dict):
                raise ValueError("secret redaction pattern must be an object")
            if set(rule) - {"name", "pattern", "group", "keywords"}:
                raise ValueError("secret redaction pattern has unsupported fields")
            name, expression, group = (
                rule.get("name"),
                rule.get("pattern"),
                rule.get("group", 0),
            )
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"[a-z0-9-]+", name)
                or name in names
                or not isinstance(expression, str)
                or not expression
                or type(group) is not int
            ):
                raise ValueError("invalid secret redaction pattern")
            keywords = rule.get("keywords", [])
            if not isinstance(keywords, list) or any(
                not isinstance(word, str) or not word for word in keywords
            ):
                raise ValueError(f"invalid keywords for {name}")
            pattern = re.compile(expression)
            if not 0 <= group <= pattern.groups:
                raise ValueError(f"invalid capture group for {name}")
            self.patterns.append(
                (name, pattern, group, tuple(word.lower() for word in keywords))
            )
            names.add(name)

    def is_secret_key(self, key):
        return bool(self.secret_key_pattern.search(key))

    def redact(self, text):
        spans = []
        lower = text.lower()
        for order, (name, pattern, group, keywords) in enumerate(self.patterns):
            if keywords and not any(word in lower for word in keywords):
                continue
            for match in pattern.finditer(text):
                start, end = match.span(group)
                if start >= 0 and end > start:
                    spans.append((start, end, order, name))
        if not spans:
            return text, []

        # Match the original text so one rule cannot hide a larger secret from
        # another rule. Overlapping matches redact their full combined span.
        merged = []
        for start, end, order, name in sorted(spans):
            if merged and start < merged[-1][1]:
                previous = merged[-1]
                previous[1] = max(previous[1], end)
                if order < previous[2]:
                    previous[2:] = [order, name]
            else:
                merged.append([start, end, order, name])
        parts, cursor = [], 0
        for start, end, _, name in merged:
            parts.extend((text[cursor:start], "[REDACTED:" + name + "]"))
            cursor = end
        parts.append(text[cursor:])
        names = [
            name for _, name in sorted({(order, name) for _, _, order, name in spans})
        ]
        return "".join(parts), names


_REDACTOR = SecretRedactor(Path(__file__).with_name("secret-redaction.yaml"))

# Nesting beyond this is treated as a credential rather than recursed into.
MAX_DEPTH = 100


def redact_string(text):
    return _REDACTOR.redact(text)


def is_secret_key(key):
    return _REDACTOR.is_secret_key(key)


def _unique_redacted_key(marker, used, next_id):
    # Ordinal suffix is independent of the secret. Skip names already taken by
    # kept keys or earlier replacements in this dict.
    while True:
        candidate = f"{marker}#{next_id[0]}"
        next_id[0] += 1
        if candidate not in used:
            return candidate


def contains_secret(value, _depth=0):
    if _depth > MAX_DEPTH:
        return True
    if isinstance(value, list):
        return any(contains_secret(item, _depth + 1) for item in value)
    if not isinstance(value, str):
        return False
    if redact_string(value)[1]:
        return True
    if not value.lstrip().startswith(("{", "[", '"')):
        return False
    secret_key = False

    def object_values(pairs):
        nonlocal secret_key
        secret_key |= any(is_secret_key(key) or redact_string(key)[1] for key, _ in pairs)
        # Inspect every value, including duplicate keys that a dict would drop.
        return [item for _, item in pairs]

    try:
        decoded = json.loads(value, object_pairs_hook=object_values)
    except ValueError:
        return False
    except RecursionError:
        return True
    return secret_key or contains_secret(decoded, _depth + 1)


class _JsonObject:
    """Keep object members until redaction can give every member a safe key."""

    def __init__(self, pairs):
        self.pairs = pairs


_REDACTION_MARKER = re.compile(
    r"\[REDACTED:(?:"
    + "|".join(re.escape(name) for name, *_ in _REDACTOR.patterns)
    + r")\]"
)


def _secret_field(key):
    # Generated names can themselves contain words such as "secret-key".
    # Ignore only recognized marker contents, retaining the surrounding field
    # name so e.g. password-[REDACTED:github-token] remains a secret field.
    return is_secret_key(_REDACTION_MARKER.sub("[REDACTED]", key))


def _redact_pairs(pairs, keys, items):
    reserved = {key for (key, _), (_, changed) in zip(pairs, keys) if not changed}
    result, next_suffix, next_id, changed = {}, {}, [1], False
    for (original_key, _), (key, key_changed), (item, item_changed) in zip(pairs, keys, items):
        # Preserve the public ordinal format for credentials and reserve literal keys.
        key = _unique_redacted_key(key, reserved, next_id) if key_changed else original_key
        safe_key = key
        if safe_key in result:
            suffix = next_suffix.get(key, 2)
            while True:
                safe_key = f"{key} [{suffix}]"
                suffix += 1
                if safe_key not in result and safe_key not in reserved:
                    break
            next_suffix[key] = suffix
        reserved.add(safe_key)
        result[safe_key] = item
        changed |= key_changed or safe_key != key or item_changed
    return result, changed


def _quoted_text(original, text, changed, quoted):
    if quoted:
        if not changed:
            return original, False
        for _ in range(quoted):
            text = _json_text(text)
    return text, changed


def _json_text(value):
    # Decoding escaped text can expose a lone surrogate. Keep those code points
    # escaped so a previously UTF-8-safe string stays safe to transmit or hash.
    return re.sub(
        "[\ud800-\udfff]", lambda match: f"\\u{ord(match[0]):04x}",
        json.dumps(value, ensure_ascii=False),
    )


def _redact_value(value):
    # Keep traversal iterative and bound the result for downstream JSON encoders.
    result, active = [None], {}
    stack = [("visit", value, result, 0, 0)]
    while stack:
        operation, *args = stack.pop()
        if operation == "object":
            identity, pairs, keys, items, target, index = args
            target[index] = _redact_pairs(pairs, keys, items)
            del active[identity]
            continue
        if operation == "array":
            identity, items, target, index = args
            target[index] = ([item for item, _ in items], any(changed for _, changed in items))
            del active[identity]
            continue
        if operation == "text":
            original, text, quoted, child, target, index = args
            try:
                safe, changed = child[0]
                rendered = _json_text(safe)
            except ValueError:
                rendered, names = redact_string(text)
                changed = bool(names)
            target[index] = _quoted_text(original, rendered, changed, quoted)
            continue

        item, target, index, depth = args
        if depth > MAX_DEPTH:
            target[index] = ("[REDACTED:depth-limit]", True)
            continue
        if isinstance(item, (dict, list, _JsonObject)):
            identity = id(item)
            if identity in active:
                target[index] = ("[REDACTED:depth-limit]", True)
                continue
            active[identity] = item
            if isinstance(item, (dict, _JsonObject)):
                pairs = list(item.items()) if isinstance(item, dict) else item.pairs
                keys, items = [None] * len(pairs), [None] * len(pairs)
                stack.append(("object", identity, pairs, keys, items, target, index))
                for position in reversed(range(len(pairs))):
                    key, child = pairs[position]
                    if _secret_field(key):
                        items[position] = ("[REDACTED]", child != "[REDACTED]")
                    else:
                        stack.append(("visit", child, items, position, depth + 1))
                    stack.append(("visit", key, keys, position, depth))
            else:
                items = [None] * len(item)
                stack.append(("array", identity, items, target, index))
                for position in reversed(range(len(item))):
                    stack.append(("visit", item[position], items, position, depth + 1))
            continue
        if not isinstance(item, str):
            target[index] = (item, False)
            continue

        original, quoted = item, 0
        # Peel quoted JSON iteratively rather than consuming a frame per layer.
        while item.lstrip().startswith('"'):
            try:
                decoded = json.loads(item)
            except ValueError:
                break
            if not isinstance(decoded, str):
                break
            item, quoted = decoded, quoted + 1
        if item.lstrip().startswith(("{", "[")):
            try:
                decoded = json.loads(item, object_pairs_hook=_JsonObject)
            except RecursionError:
                target[index] = ("[REDACTED:depth-limit]", True)
                continue
            except ValueError:
                pass
            else:
                child = [None]
                stack.append(("text", original, item, quoted, child, target, index))
                stack.append(("visit", decoded, child, 0, depth + 1))
                continue
        text, names = redact_string(item)
        target[index] = _quoted_text(original, text, bool(names), quoted)
    return result[0]


def redact_value(value):
    """Redact nested evidence without dropping duplicate or colliding members."""
    return _redact_value(value)[0]
