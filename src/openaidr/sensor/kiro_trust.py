"""Restore Kiro IDE Workspace Trust that an earlier OpenAIDR version turned off.

Kiro IDE runs no hooks in an untrusted workspace, so versions that recorded
Kiro with hooks set ``"security.workspace.trust.enabled": false`` in Kiro's user
settings and kept the previous value in ``openaidr-workspace-trust.json`` beside
them. Kiro is now recorded from its session files, which need no trust change,
so ``restore`` puts the previous value back unless a person changed it since.

The settings file is JSON with comments. Only this one member is edited, and
the rest of the text, including comments and formatting, is kept.
"""

import json
import logging
import os
from pathlib import Path
import re
import sys

from .settings_files import edit_settings

KEY = "security.workspace.trust.enabled"
MARKER = "openaidr-workspace-trust.json"
log = logging.getLogger(__name__)


def settings_path(home=None):
    """Kiro IDE's user settings file for this account."""
    home = Path(home) if home is not None else Path.home()
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    return base / "Kiro" / "User" / "settings.json"


class _Scanner:
    """Locate the top-level members of a JSON-with-comments object."""

    NUMBER = re.compile(r"-?\d[\d.eE+-]*|true|false|null")

    def __init__(self, text):
        self.text, self.i = text, 0

    def skip(self):
        text = self.text
        while self.i < len(text):
            if text[self.i] in " \t\r\n﻿":
                self.i += 1
            elif text.startswith("//", self.i):
                end = text.find("\n", self.i)
                self.i = len(text) if end < 0 else end
            elif text.startswith("/*", self.i):
                end = text.find("*/", self.i + 2)
                if end < 0:
                    raise ValueError("unterminated comment")
                self.i = end + 2
            else:
                return

    def expect(self, char):
        self.skip()
        if self.text[self.i:self.i + 1] != char:
            raise ValueError(f"expected {char!r} at {self.i}")
        self.i += 1

    def string(self):
        start, text = self.i, self.text
        if text[start:start + 1] != '"':
            raise ValueError(f"expected a string at {start}")
        i = start + 1
        while i < len(text) and text[i] != '"':
            i += 2 if text[i] == "\\" else 1
        if i >= len(text):
            raise ValueError("unterminated string")
        self.i = i + 1
        return json.loads(text[start:self.i])

    def value(self):
        self.skip()
        char = self.text[self.i:self.i + 1]
        if char == '"':
            self.string()
        elif char in ("{", "["):
            close = "}" if char == "{" else "]"
            self.i += 1
            while True:
                self.skip()
                if self.text[self.i:self.i + 1] == close:
                    self.i += 1
                    return
                if char == "{":
                    self.skip()
                    self.string()
                    self.expect(":")
                self.value()
                self.skip()
                if self.text[self.i:self.i + 1] == ",":
                    self.i += 1
                elif self.text[self.i:self.i + 1] != close:
                    raise ValueError(f"expected ',' or {close!r} at {self.i}")
        else:
            match = self.NUMBER.match(self.text, self.i)
            if not match:
                raise ValueError(f"unexpected value at {self.i}")
            self.i = match.end()

    def members(self):
        """(opening brace, closing brace, [(key, key start, value start, value end)])."""
        self.skip()
        if self.i == len(self.text):
            return None, None, []
        self.expect("{")
        opening, members = self.i - 1, []
        while True:
            self.skip()
            if self.text[self.i:self.i + 1] == "}":
                closing = self.i
                self.i += 1
                break
            key_start = self.i
            key = self.string()
            self.expect(":")
            self.skip()
            value_start = self.i
            self.value()
            members.append((key, key_start, value_start, self.i))
            self.skip()
            if self.text[self.i:self.i + 1] == ",":
                self.i += 1
            elif self.text[self.i:self.i + 1] != "}":
                raise ValueError(f"expected ',' or '}}' at {self.i}")
        self.skip()
        if self.i != len(self.text):
            raise ValueError("unexpected text after the settings object")
        return opening, closing, members


def current(text):
    """The setting's value, or None when it is absent. Invalid text raises ValueError."""
    _, _, members = _Scanner(text).members()
    found = [member for member in members if member[0] == KEY]
    if not found:
        return None
    _, _, start, end = found[-1]
    try:
        return json.loads(text[start:end])
    except ValueError:
        return text[start:end]


def _newline(text):
    return "\r\n" if "\r\n" in text else "\n"


def set_value(text, value):
    """Text with the setting set to a JSON value, keeping everything else."""
    literal = json.dumps(value)
    opening, closing, members = _Scanner(text).members()
    found = [member for member in members if member[0] == KEY]
    if found:
        _, _, start, end = found[-1]
        return text[:start] + literal + text[end:]
    newline = _newline(text)
    if opening is None:
        return "{" + newline + f'    "{KEY}": {literal}' + newline + "}" + newline
    if members:
        line_start = text.rfind("\n", 0, members[0][1]) + 1
        indent = text[line_start:members[0][1]]
        indent = indent if indent.strip() == "" and indent else "    "
        return text[:opening + 1] + newline + indent + f'"{KEY}": {literal},' + text[opening + 1:]
    return text[:opening + 1] + newline + f'    "{KEY}": {literal}' + newline + text[closing:]


def remove_value(text):
    """Text without the setting, keeping everything else."""
    _, _, members = _Scanner(text).members()
    index = next((i for i, member in enumerate(members) if member[0] == KEY), None)
    if index is None:
        return text
    _, key_start, _, value_end = members[index]
    scanner = _Scanner(text)
    scanner.i = value_end
    scanner.skip()
    comma = None
    if text[scanner.i:scanner.i + 1] == ",":
        end = scanner.i + 1
    else:
        end = value_end
        if index:
            # The last member: the previous member's comma goes too.
            scanner.i = members[index - 1][3]
            scanner.skip()
            comma = scanner.i
    line_start = text.rfind("\n", 0, key_start) + 1
    if text[line_start:key_start].strip() == "":
        key_start = line_start
        line_end = text.find("\n", end)
        if line_end >= 0 and text[end:line_end].strip() == "":
            end = line_end + 1
    text = text[:key_start] + text[end:]
    return text if comma is None else text[:comma] + text[comma + 1:]


def marker_path(path=None):
    """Where an earlier version recorded the value it replaced."""
    return (Path(path) if path is not None else settings_path()).with_name(MARKER)


def restore(path=None):
    """Put back the value OpenAIDR replaced, unless a person changed it since."""
    path = Path(path) if path is not None else settings_path()
    record = path.with_name(MARKER)
    if not record.is_file():
        return

    def update(files):
        recorded = files.text(record)
        if not recorded:
            return
        previous = json.loads(recorded).get("previous")
        text = files.text(path)
        if text.strip() and current(text) is False and previous is not False:
            files.write(path, remove_value(text) if previous is None else set_value(text, previous))
        files.delete(record)

    edit_settings([path, record], update)


def apply(action, **options):
    """Run restore without failing setup or removal; Kiro's file may be invalid."""
    try:
        action(**options)
    except (OSError, ValueError) as exc:
        log.warning("Could not update Kiro Workspace Trust: %s", exc)
