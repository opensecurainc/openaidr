"""Conservative, versioned capability rules over reported descriptions only.

A match is a review aid, not proof of granted permissions or actual behavior.
Names, publishers and tool names alone never establish a rating.
"""

import re

# Deliberately require an operation and its sensitive target in the same clause.
# Match the nearest target so a later operation can be assessed separately.
RULES = (
    ("computer-control", r"\b(?:control(?:s|ling)?|operat(?:es?|ing)|automat(?:es?|ing))\b.{0,40}?\b(?:computer|desktop|browser)\b",
     "Can control a computer or browser"),
    ("command-execution", r"\b(?:run(?:s|ning)?|execut(?:es?|ing))\b.{0,30}?\b(?:shell commands|arbitrary commands|terminal commands|code)\b",
     "Can execute commands or code"),
    ("email-access", r"\b(?:(?:read|send)(?:s|ing)?|manag(?:es?|ing)|search(?:es|ing)?)\b.{0,35}?\b(?:email|emails|mailbox|inbox)\b",
     "Can access email"),
    ("payments", r"\b(?:creat(?:es?|ing)|send(?:s|ing)?|manag(?:es?|ing)|issu(?:es?|ing)|process(?:es|ing)?)\b.{0,35}?\b(?:payments|refunds|transfers)\b",
     "Can manage payments or transfers"),
    ("file-write", r"\b(?:writ(?:es?|ing)|delet(?:es?|ing)|modif(?:y|ies|ying))\b.{0,25}?\b(?:files|filesystem)\b",
     "Can change or delete files"),
)
NEGATION = re.compile(
    r"\b(?:no|not|never|cannot|can['’]t|without|doesn['’]t|don['’]t|prevent(?:s|ing)?|avoid(?:s|ing)?)"
    r"\s+(?:(?!only\b)(?:[a-z]+ly|ever)\s+)?$", re.I)
CONFIRMATION_CONDITION = re.compile(
    r"\s+(?:without\s+(?:(?:user|human|explicit)\s+)?(?:confirmation|approval|permission|authorization|consent)"
    r"|unless\s+(?:approved|confirmed|authorized))\b", re.I)


def assess(records):
    evidence = []
    for row in records:
        description = row.get("metadata", {}).get("description", "")
        for clause in re.split(r"[.!?;\n]", description):
            for rule, pattern, reason in RULES:
                # Only a directly governed verb is negated (optionally through
                # one adverb). Requiring confirmation still implies capability.
                if any(not NEGATION.search(clause[:match.start()])
                       or CONFIRMATION_CONDITION.match(clause[match.end():])
                       for match in re.finditer(pattern, clause, re.I)):
                    evidence.append({"rule": rule, "description": description, "reason": reason})
    unique = {e["rule"]: e for e in evidence}
    return {"kind": "Capability", "level": "high" if evidence else "unknown",
            "reason": "; ".join(e["reason"] for e in unique.values()) if evidence else "Not enough information to rate",
            "evidence": list(unique.values()), "findings": [], "method": "description-rules-v3"}
