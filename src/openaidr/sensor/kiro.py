"""Kiro IDE and Kiro CLI configuration locations, shared by sensor features.

Kiro IDE 1.x and Kiro CLI share one user directory, ``~/.kiro``. ``KIRO_HOME``
replaces it for sessions that set it, so a device can hold both. Kiro ignores
a ``KIRO_HOME`` that is relative, a filesystem root, or the home directory or
one of its ancestors; those values select the default here too.
"""

import os
from pathlib import Path

DEFAULT = ".kiro"


def environment_root(home=None):
    """The ``KIRO_HOME`` directory this process would use, or None."""
    value = os.environ.get("KIRO_HOME", "")
    if not value:
        return None
    path, home = Path(value), Path(home) if home is not None else Path.home()
    if not path.is_absolute() or path.parent == path or home == path or home.is_relative_to(path):
        return None
    return path


def config_roots(home=None):
    """Candidate Kiro directories, without reading or creating them."""
    home = Path(home) if home is not None else Path.home()
    selected = environment_root(home)
    default = home / DEFAULT
    return (selected, default) if selected is not None and selected != default else (default,)
