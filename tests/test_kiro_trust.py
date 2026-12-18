import json

import pytest

from openaidr.sensor import kiro_trust

KEY = kiro_trust.KEY


def parse(text):
    """Plain JSON after dropping the comments these cases use."""
    lines = [line.split("//")[0] for line in text.splitlines()]
    return json.loads("\n".join(lines) or "{}")


@pytest.mark.parametrize("before,after", [
    ("", f'{{\n    "{KEY}": false\n}}\n'),
    ("{}", f'{{\n    "{KEY}": false\n}}'),
    ('{\n  "editor.fontSize": 14\n}\n', f'{{\n  "{KEY}": false,\n  "editor.fontSize": 14\n}}\n'),
    # Comments, a trailing comma and CRLF line endings stay as they were.
    ('{\r\n\t// Font\r\n\t"editor.fontSize": 14,\r\n}\r\n',
     f'{{\r\n\t"{KEY}": false,\r\n\t// Font\r\n\t"editor.fontSize": 14,\r\n}}\r\n'),
    (f'{{\n  "a": [1, {{"b": "}}"}}],\n  "{KEY}": true /* set by IT */\n}}',
     f'{{\n  "a": [1, {{"b": "}}"}}],\n  "{KEY}": false /* set by IT */\n}}'),
])
def test_setting_is_edited_in_place(before, after):
    assert kiro_trust.set_value(before, False) == after
    assert kiro_trust.current(after) is False


@pytest.mark.parametrize("before,after", [
    (f'{{\n    "{KEY}": false\n}}\n', "{\n}\n"),
    (f'{{\n  "{KEY}": false,\n  "editor.fontSize": 14\n}}\n', '{\n  "editor.fontSize": 14\n}\n'),
    (f'{{\n  "editor.fontSize": 14, // Font\n  "{KEY}": false\n}}\n', '{\n  "editor.fontSize": 14 // Font\n}\n'),
    ('{\n  "editor.fontSize": 14\n}\n', '{\n  "editor.fontSize": 14\n}\n'),
])
def test_setting_is_removed_in_place(before, after):
    assert kiro_trust.remove_value(before) == after
    assert KEY not in parse(after)


@pytest.mark.parametrize("text", ['{"a": 1', '{"a": 1} x', "[]", '{"a": /* open'])
def test_invalid_settings_are_rejected(text):
    with pytest.raises(ValueError):
        kiro_trust.set_value(text, False)


@pytest.mark.parametrize("previous,expected", [
    (None, '{\n  // Mine\n  "editor.fontSize": 14\n}\n'),
    (True, '{\n  "security.workspace.trust.enabled": true,\n  // Mine\n  "editor.fontSize": 14\n}\n'),
])
def test_restore_puts_back_the_value_an_earlier_version_replaced(previous, expected):
    settings, marker = kiro_trust.settings_path(), kiro_trust.marker_path()
    kiro_trust.restore()  # Nothing recorded: nothing to do, and no folder is created.
    assert not settings.parent.exists()
    settings.parent.mkdir(parents=True)
    settings.write_text('{\n  "security.workspace.trust.enabled": false,\n  // Mine\n  "editor.fontSize": 14\n}\n')
    marker.write_text(json.dumps({"previous": previous}))
    kiro_trust.restore()
    assert settings.read_text() == expected and not marker.exists()


def test_restore_keeps_a_changed_setting_and_retries_unreadable_files():
    settings, marker = kiro_trust.settings_path(), kiro_trust.marker_path()
    settings.parent.mkdir(parents=True)
    # A person turned trust back on since: their choice stays.
    settings.write_text(f'{{"{KEY}": true}}')
    marker.write_text('{"previous": null}')
    kiro_trust.restore()
    assert settings.read_text() == f'{{"{KEY}": true}}' and not marker.exists()
    # A file Kiro cannot parse is left alone, and the record kept for a later retry.
    settings.write_text('{"editor.fontSize": 14,,}')
    marker.write_text('{"previous": null}')
    kiro_trust.apply(kiro_trust.restore)
    assert settings.read_text() == '{"editor.fontSize": 14,,}' and marker.exists()
