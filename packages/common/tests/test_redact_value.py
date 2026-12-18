"""Credential redaction keeps nested evidence and JSON-in-text well formed."""

import copy
import json
from pathlib import Path
import unittest

from openaidr_common.redact import MAX_DEPTH, is_secret_key, redact_string, redact_value


CASES = [
    case for path in sorted((Path(__file__).resolve().parents[3] / "tests/fixtures").glob("secret-redaction*.json"))
    for case in json.loads(path.read_text(encoding="utf-8"))
]
SECRET = "ghp_" + "a" * 36
OTHER_SECRET = "ghp_" + "b" * 36
MARKER = "[REDACTED:github-token]"


class RedactValueTests(unittest.TestCase):
    def assert_safe_idempotent(self, source):
        safe = redact_value(source)
        self.assertNotIn(SECRET, json.dumps(safe))
        self.assertNotIn(OTHER_SECRET, json.dumps(safe))
        self.assertEqual(redact_value(safe), safe)
        return safe

    def test_dictionary_keys_are_redacted_without_mutating_input(self):
        source = {SECRET: {"note": "first"}, "nested": [{OTHER_SECRET: "second"}]}
        original = copy.deepcopy(source)
        safe = self.assert_safe_idempotent(source)
        self.assertEqual(safe, {MARKER + "#1": {"note": "first"}, "nested": [{MARKER + "#1": "second"}]})
        self.assertEqual(source, original)

    def test_escaped_json_member_names_are_redacted(self):
        text = '{"\\u0067hp_' + "a" * 36 + '": "keep this evidence"}'
        safe = self.assert_safe_idempotent(text)
        self.assertEqual(json.loads(safe), {MARKER + "#1": "keep this evidence"})

    def test_quoted_escaped_json_scalar_is_inspected(self):
        text = '"\\u0067hp_' + "a" * 36 + '"'
        self.assertEqual(json.loads(self.assert_safe_idempotent(text)), MARKER)

    def test_nested_quoted_json_scalar_is_inspected(self):
        text = '"\\u0067hp_' + "a" * 36 + '"'
        for _ in range(8):
            text = json.dumps(text)
        safe = self.assert_safe_idempotent(text)
        for _ in range(9):
            safe = json.loads(safe)
        self.assertEqual(safe, MARKER)

    def test_quoted_json_inside_a_dictionary_key_is_inspected(self):
        key = '"\\u0067hp_' + "a" * 36 + '"'
        safe = self.assert_safe_idempotent({key: "keep"})
        self.assertEqual(safe, {json.dumps(MARKER) + "#1": "keep"})

    def test_duplicate_json_members_preserve_all_values_and_order(self):
        text = '{"evidence":"earlier", "evidence":"later", "tail":3}'
        safe = self.assert_safe_idempotent(text)
        self.assertEqual(list(json.loads(safe).items()), [
            ("evidence", "earlier"), ("evidence [2]", "later"), ("tail", 3),
        ])

    def test_duplicate_secret_named_members_are_all_redacted(self):
        safe = self.assert_safe_idempotent('{"password":"one","password":"two","tail":"keep"}')
        self.assertEqual(json.loads(safe), {
            "password": "[REDACTED]", "password [2]": "[REDACTED]", "tail": "keep",
        })

    def test_nested_duplicate_members_and_secret_keys_keep_values(self):
        text = '{"items":[{"' + SECRET + '":"first","' + OTHER_SECRET + '":"second"}],"items":[]}'
        safe = self.assert_safe_idempotent(text)
        self.assertEqual(json.loads(safe), {
            "items": [{MARKER + "#1": "first", MARKER + "#2": "second"}], "items [2]": [],
        })

    def test_original_safe_key_names_are_reserved_in_either_order(self):
        for pairs in [
            [(SECRET, "first"), (MARKER, "literal"), (MARKER + " [2]", "literal two"), (OTHER_SECRET, "last")],
            [(MARKER, "literal"), (MARKER + " [2]", "literal two"), (SECRET, "first"), (OTHER_SECRET, "last")],
        ]:
            with self.subTest(pairs=pairs):
                safe = self.assert_safe_idempotent(dict(pairs))
                self.assertEqual(safe[MARKER], "literal")
                self.assertEqual(safe[MARKER + " [2]"], "literal two")
                self.assertEqual(safe[MARKER + "#1"], "first")
                self.assertEqual(safe[MARKER + "#2"], "last")
                self.assertEqual(len(safe), len(pairs))

    def test_duplicate_suffix_does_not_overwrite_existing_evidence(self):
        safe = self.assert_safe_idempotent('{"x":1,"x":2,"x [2]":3,"x":4}')
        self.assertEqual(list(json.loads(safe).items()), [
            ("x", 1), ("x [3]", 2), ("x [2]", 3), ("x [4]", 4),
        ])

    def test_many_colliding_keys_preserve_each_value(self):
        pairs = [("ghp_" + str(index).zfill(36), index) for index in range(100)]
        pairs.extend((MARKER + f"#{index}", -index) for index in range(2, 102))
        safe = redact_value(dict(pairs))
        self.assertEqual(len(safe), len(pairs))
        self.assertEqual(list(safe.values()), [value for _, value in pairs])
        self.assertEqual(redact_value(safe), safe)

    def test_benign_quoted_text_keeps_exact_bytes(self):
        values = [
            '  "\\u0068ello" \n', '"\\u8a3c\\u62e0"', '"[]"', '"null"',
            json.dumps(' { "x" : 1, "list": [ true, null, "\\u8a3c" ] } '),
            '"quote: \\\"hello\\\""',
        ]
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(redact_value(value).encode(), value.encode())
                self.assertEqual(redact_value({value: "keep"}), {value: "keep"})

    def test_plain_json_keeps_existing_normalization(self):
        value = ' { "number": 1, "label": "証拠", "values": [true, null, 2.5] } '
        self.assertEqual(redact_value(value), json.dumps(json.loads(value), ensure_ascii=False))

    def test_typed_metadata_and_selected_authorization_object_are_preserved(self):
        value = {
            "id": "79f588be-7096-4c66-aeeb-3caf8eec8b3c", "version": 1,
            "sequence": 7, "gaps": ["content_redacted"], "enabled": True,
            "ratio": 2.5, "missing": None, "nested": [1, False, "証拠🙂"],
        }
        self.assertEqual(redact_value(value), value)
        auth = {"assessment": "Authorized", "policy_revision": 7, "evidence_indices": [0, 2]}
        self.assertEqual(redact_value(auth), auth)
        # Whole-report sanitization is still not safe; callers select prose.
        self.assertEqual(redact_value({"authorization": auth}), {"authorization": "[REDACTED]"})

    def test_nonsecret_json_number_and_unicode_behavior(self):
        value = '{"n":1e3,"big":123456789012345678901234567890,"negative":-0.0,"unicode":"証拠🙂","nil":null}'
        safe = redact_value(value)
        self.assertEqual(json.loads(safe), json.loads(value))
        self.assertEqual(safe, json.dumps(json.loads(value), ensure_ascii=False))

    def test_deep_dictionary_and_list_shapes(self):
        value = SECRET
        for index in range(MAX_DEPTH):
            value = {"child": value} if index % 2 else [value]
        safe = redact_value(value)
        for index in reversed(range(MAX_DEPTH)):
            safe = safe["child"] if index % 2 else safe[0]
        self.assertEqual(safe, MARKER)

    def test_dictionary_depth_limit_hides_the_excess_subtree(self):
        value = SECRET
        for _ in range(600):
            value = {"child": value}
        safe = redact_value(value)
        for _ in range(MAX_DEPTH + 1):
            safe = safe["child"]
        self.assertEqual(safe, "[REDACTED:depth-limit]")

    def test_cycles_are_withheld_and_shared_children_are_allowed(self):
        cyclic_list = []
        cyclic_list.append(cyclic_list)
        cyclic_dict = {}
        cyclic_dict["child"] = cyclic_dict
        for value in (cyclic_list, cyclic_dict):
            with self.subTest(kind=type(value).__name__):
                self.assertIn("[REDACTED:depth-limit]", json.dumps(redact_value(value)))
        shared = {"note": SECRET}
        self.assertEqual(redact_value([shared, shared]), [{"note": MARKER}, {"note": MARKER}])

    def test_changed_quoted_json_keeps_lone_surrogates_escaped(self):
        secret = "".join(f"\\u{ord(char):04x}" for char in SECRET)
        value = '"' + secret + ' \\ud800"'
        safe = self.assert_safe_idempotent(value)
        self.assertEqual(json.loads(safe), MARKER + " \ud800")
        self.assertIn("\\ud800", safe)
        safe.encode("utf-8")

    def test_known_markers_do_not_become_secret_field_names(self):
        marker = "[REDACTED:confluent-secret-key]"
        self.assertEqual(redact_value({marker: "evidence"}), {marker: "evidence"})
        for key in ("password", "password-" + marker, "credential." + marker,
                    "[REDACTED:unknown-secret-key]"):
            with self.subTest(key=key):
                self.assertEqual(redact_value({key: "sensitive"}), {key: "[REDACTED]"})

    def test_deep_benign_quoted_text_is_unchanged(self):
        value = "public notes"
        for _ in range(17):
            value = json.dumps(value)
        self.assertEqual(redact_value(value), value)

    def test_malformed_json_retains_existing_text_fallback(self):
        for value in ["[not JSON", '{"x": ' + SECRET, '"unterminated ' + SECRET]:
            with self.subTest(value=value):
                self.assertEqual(redact_value(value), redact_string(value)[0])

    def test_all_bundled_rules_remain_idempotent(self):
        self.assertEqual(len(CASES), 108)
        for case in CASES:
            with self.subTest(rule=case["name"]):
                text = case["before"] + case["secret"] + case["after"]
                safe, names = redact_string(text)
                self.assertTrue(names)
                self.assertNotIn(case["secret"], safe)
                self.assertTrue(safe.startswith(case["before"]))
                self.assertTrue(safe.endswith(case["after"]))
                self.assertEqual(redact_string(safe), (safe, []))

    def test_all_bundled_credentials_as_keys_preserve_evidence_and_idempotence(self):
        for case in CASES:
            with self.subTest(rule=case["name"]):
                key = case["before"] + case["secret"] + case["after"]
                safe = redact_value({key: "Nonsecret evidence"})
                expected = "[REDACTED]" if is_secret_key(key) else "Nonsecret evidence"
                self.assertEqual(list(safe.values()), [expected])
                self.assertEqual(redact_value(safe), safe)
                safe_key = next(iter(safe)).removesuffix("#1")
                self.assertNotIn(case["secret"], safe_key)
                while safe_key.lstrip().startswith('"'):
                    safe_key = json.loads(safe_key)
                self.assertNotIn(case["secret"], safe_key)


if __name__ == "__main__":
    unittest.main()
