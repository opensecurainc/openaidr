"""Kiro hooks that earlier OpenAIDR versions installed, for status and removal.

Kiro is now recorded from its session files (see ``collectors``): Kiro shows a
chat card for every hook it runs. OpenAIDR no longer installs these hooks; the
sensor removes its own and restores Kiro Workspace Trust (``hooks.retire``).

Kiro IDE 1.x and Kiro CLI V3 load every ``*.json`` file in ``~/.kiro/hooks``
(``$KIRO_HOME/hooks``) for all workspaces and every agent, including the
default agent. OpenAIDR owns ``openaidr.json`` there and never edits the
user's other hook files. The file uses Kiro's ``v1`` format::

    {"version": "v1", "hooks": [{"name": ..., "trigger": "PreToolUse",
      "action": {"type": "command", "command": ...}, "timeout": 3, "enabled": true}]}

Kiro restricts actions only through a hook's exit code and adds a successful
hook's stdout to the agent context. The listener returns no output for Kiro
and the launchers exit 0, so these hooks record activity and the backend's
evaluated decisions but never restrict an action, in either policy mode.
"""

import os
from pathlib import Path
import shlex

from . import hook_runtime, kiro_trust
from .settings_files import edit_settings

VERSION = "v1"


def _hooks(document):
    if not isinstance(document, dict) or document.get("version") != VERSION:
        raise ValueError("unsupported Kiro hook file version")
    entries = document.get("hooks")
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise ValueError("Kiro hooks must be a list of objects")
    return entries


def _command(entry):
    action = entry.get("action")
    return action.get("command") if isinstance(action, dict) and action.get("type") == "command" else None


def _ours(entry):
    from . import hooks

    command = _command(entry)
    return isinstance(command, str) and hooks.our_handler({"command": command})


def _load(path, text=None):
    from . import hooks

    return hooks.load_settings(path, text=text)


def present(path):
    """True when the file holds any OpenAIDR command, runnable or not."""
    try:
        return any(_ours(entry) for entry in _hooks(_load(path)))
    except (OSError, ValueError):
        return False


def _disabled(entries):
    ours = [entry for entry in entries if _ours(entry)]
    return bool(ours) and all(entry.get("enabled") is False for entry in ours)


def disabled(path):
    """Every OpenAIDR hook in the file was turned off, for example in Kiro."""
    try:
        return _disabled(_hooks(_load(path)))
    except (OSError, ValueError):
        return False


def commands(path):
    """The OpenAIDR command of each managed event; raises for other content."""
    entries = _hooks(_load(path))
    return {entry.get("trigger"): _command(entry) for entry in entries if _ours(entry)}


def uninstall(path, config_path):
    """Delete the managed file; leave a file at this path that is not ours."""
    path = Path(path)

    def update(files):
        text = files.text(path)
        if not text:
            return
        try:
            entries = _hooks(_load(path, text))
        except ValueError:
            return
        if entries and all(_ours(entry) for entry in entries):
            files.delete(path)
        elif any(_ours(entry) for entry in entries):
            kept = {"version": VERSION, "hooks": [entry for entry in entries if not _ours(entry)]}
            from . import hooks

            files.write(path, hooks.settings_text(path, kept))

    edit_settings([path], update)
    hook_runtime.cleanup(hook_runtime.directory(path, "kiro"), "kiro", config_path)
    # Restore Kiro Workspace Trust, which earlier versions turned off for these hooks.
    kiro_trust.apply(kiro_trust.restore)


def available(path, config_path=None, *, match_config=False):
    """Each managed event has exactly one enabled, unfiltered, quiet OpenAIDR command."""
    from . import hooks

    try:
        entries = [entry for entry in _hooks(_load(path)) if _ours(entry)]
        for event in hooks.managed_events("kiro"):
            matching = [entry for entry in entries if entry.get("trigger") == event]
            if len(matching) != 1:
                return False
            entry = matching[0]
            if entry.get("enabled", True) is not True or entry.get("matcher") not in (None, ""):
                return False
            if entry.get("timeout") != hooks.hook_timeout(event, "kiro"):
                return False
            command = _command(entry)
            handler = {"type": "command", "command": command, "timeout": entry["timeout"]}
            if not hooks.available({"hooks": [handler]}, event, "kiro"):
                return False
            if match_config:
                parts, _ = hook_runtime.arguments(command, windows=os.name == "nt")
                if parts[1:] != hooks.command_args("", event, "kiro", config_path)[1:]:
                    return False
                if os.name != "nt":
                    runner = Path(shlex.split(command)[4])
                    if hook_runtime.posix_config(runner.read_text()).get("socket_path") != hooks.native_socket(config_path):
                        return False
        return len(entries) == len(hooks.managed_events("kiro"))
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return False


def current(path, config_path):
    return available(path, config_path, match_config=True)


def executables(path):
    try:
        return {hook_runtime.arguments(command, windows=os.name == "nt")[0][0]
                for command in commands(path).values()}
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return set()
