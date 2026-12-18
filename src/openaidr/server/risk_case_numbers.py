"""Parse the optional exact case-number match alongside literal text search."""

import re


def search_number(value):
    match = re.fullmatch(r"(?:C-)?([0-9]+)", value, re.IGNORECASE)
    if match:
        number = int(match[1])
        if 0 < number <= 2147483647:
            return number
    return None
