"""Install a dependency-free OpenCode or Kilo Code plugin without modifying user plugins.

Kilo Code (CLI and VS Code extension) is an OpenCode fork that loads the same plugin, so one
generated file serves both hosts; the host is recorded in its marker and configuration.
"""

import json
import ipaddress
import os
from pathlib import Path
import shlex

from . import hook_runtime
from .settings_files import edit_settings
from .config import Config

# Host agent -> display name used in the generated file's marker line.
HOSTS = {"opencode": "OpenCode", "kilo": "Kilo"}
MARKERS = {agent: f"// OpenAIDR {name} hook plugin v1\n" for agent, name in HOSTS.items()}
MARKER = MARKERS["opencode"]
PREFIX = "const openaidr = "


def host_of(text):
    """The host agent named by a generated plugin's marker line, or None."""
    return next((agent for agent, marker in MARKERS.items() if text.startswith(marker + PREFIX)), None)


def telemetry_destination(config_path, agent="opencode"):
    """Use the configured loopback receiver without telemetry credentials."""
    from urllib.parse import urlsplit
    from .telemetry import settings

    if config_path is None or not Path(config_path).is_file():
        return None
    options = settings(Config.load(config_path))
    if not options["enabled"] or agent in (options.get("disabled_agents") or []):
        return None
    endpoint = "http://" + options["listen"] + "/v1/logs"
    parsed = urlsplit(endpoint)
    if not ipaddress.ip_address(parsed.hostname).is_loopback or parsed.username or parsed.password:
        raise ValueError(f"{HOSTS[agent]} usage requires the loopback telemetry receiver")
    return {"endpoint": endpoint}


def render(config):
    marker = MARKERS[config.get("host", "opencode")]
    return marker + PREFIX + json.dumps(config, ensure_ascii=True) + ";\n" + Path(__file__).with_suffix(".js").read_text()


def read(path):
    text = Path(path).read_text()
    host = host_of(text)
    if host is None:
        raise ValueError("not an OpenAIDR plugin")
    line = text[len(MARKERS[host] + PREFIX):].partition("\n")[0]
    config = json.loads(line.removesuffix(";"))
    # The marker names the host, so a configuration that disagrees is not ours.
    if not isinstance(config, dict) or config.get("host", "opencode") != host or text != render(config):
        raise ValueError("plugin has changed")
    return config


def owned(text):
    """True for a file that any host's generated plugin wrote."""
    return any(text.startswith(marker) for marker in MARKERS.values())


def present(path):
    try:
        return owned(Path(path).read_text())
    except OSError:
        return False


def install(path, executable, config_path, agent="opencode"):
    from . import hooks

    path = Path(path)
    directory = hook_runtime.directory(path)

    def update(files):
        existing = files.text(path)
        if existing and not owned(existing):
            raise ValueError(f"{path}: an unrelated plugin already uses this path")
        commands = {event: hooks.command_line(executable, event, agent, config_path, health_dir=directory)
                    for event in hooks.managed_events(agent)}
        config = {"host": agent, "commands": commands,
                  "invocations": {event: shlex.split(command) for event, command in commands.items()},
                  "timeout": hooks.hook_timeout("PreToolUse", agent),
                  "telemetry": telemetry_destination(config_path, agent)}
        files.write(path, render(config))

    hook_runtime.register(config_path, directory)
    edit_settings([path], update)


def uninstall(path, config_path, agent="opencode"):
    path = Path(path)

    def update(files):
        if owned(files.text(path)):
            files.delete(path)

    edit_settings([path], update)
    hook_runtime.cleanup(hook_runtime.directory(path), agent, config_path)


def available(path, config_path=None, *, match_config=False):
    from . import hooks

    try:
        config = read(path)
        agent = config.get("host", "opencode")
        if config["timeout"] != hooks.hook_timeout("PreToolUse", agent):
            return False
        if match_config and config.get("telemetry") != telemetry_destination(config_path, agent):
            return False
        for event in hooks.managed_events(agent):
            command = config["commands"][event]
            if config["invocations"][event] != shlex.split(command):
                return False
            handler = {"type": "command", "command": command, "timeout": config["timeout"]}
            if not hooks.available({"hooks": [handler]}, event, agent):
                return False
            if match_config:
                parts, _ = hook_runtime.arguments(command, windows=os.name == "nt")
                if parts[1:] != hooks.command_args("", event, agent, config_path)[1:]:
                    return False
                if os.name != "nt":
                    runner = Path(shlex.split(command)[4])
                    if hook_runtime.posix_config(runner.read_text()).get("socket_path") != hooks.native_socket(config_path):
                        return False
        return True
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return False


def current(path, config_path):
    return available(path, config_path, match_config=True)


def executables(path):
    try:
        return {hook_runtime.arguments(command, windows=os.name == "nt")[0][0]
                for command in read(path)["commands"].values()}
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return set()
