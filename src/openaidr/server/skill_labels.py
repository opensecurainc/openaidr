"""Match retained skill fact labels to the current scanner report."""

import hashlib
import json


MAX_PAGE = 20_000
V1 = "skill-label.1"
V1_INPUT_VERSION = 3
INPUT_VERSION = 4
SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _line(text, limit=1000):
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def build(item):
    """Reconstruct the exact page used to identify the stored label."""
    report, manifest = item["report"], item["manifest"] or {}
    name = _line(item["name"], 150) or "Unnamed skill"
    description = _line(item.get("description"), 1500)
    lines = [f"Skill: {name}",
             "Publisher description (unverified): " + (description or "None provided"),
             "Agents: " + (", ".join(item.get("agents") or []) or "Unknown agent")]
    files = manifest.get("files") or []
    lines.append(f"Files ({len(files)}):")
    for entry in files[:100]:
        lines.append(f"- {_line(entry.get('path'), 300)} ({entry.get('size', 0)} bytes)"
                     + (" [not collected]" if "skip" in entry else ""))
    if len(files) > 100:
        lines.append(f"- {len(files) - 100} more files not listed")
    coverage = "complete" if report.get("complete") else "partial"
    lines.append(f"Scan: {'AI review' if report.get('mode') == 'llm' else 'static checks'}, "
                 f"scanner score {report.get('score')}/100, coverage {coverage}")
    reasons = (report.get("coverage") or {}).get("reasons") or []
    if reasons:
        lines.append("Coverage notes:")
        for reason in reasons[:20]:
            where = reason.get("file") or ""
            lines.append("- " + _line(reason.get("message"), 300) + (f" ({where})" if where else ""))
    # Scored findings first; findings the AI review rejected follow, marked as not scored.
    issues = sorted(report.get("issues") or [], key=lambda issue: (issue.get("scored") is False,
                                                                     SEVERITY.get(issue.get("severity"), 5)))
    lines.append(f"Findings ({len(issues)}):" if issues else "Findings: none")
    text, truncated = "\n".join(lines), False
    for index, issue in enumerate(issues, 1):
        title, detail = _line(issue.get("title"), 300), _line(issue.get("description"), 1200)
        file, line = issue.get("file") or "", issue.get("line") or None
        block = (f"\n[{index}] {issue.get('severity')} {_line(issue.get('rule'), 80)} "
                 f"{file + (f':{line}' if line else '') or 'no file'} - {title}"
                 + (f"\n    Description: {detail}" if detail else "")
                 + (f"\n    Remediation: {_line(issue.get('remediation'), 600)}" if issue.get("remediation") else "")
                 + ("\n    Not scored: the AI review rejected this match, or it is a coverage gap."
                    if issue.get("scored") is False else ""))
        if len(text) + len(block) > MAX_PAGE - 120:
            text += f"\n[{len(issues) - index + 1} lower-severity findings omitted for length]"
            truncated = True
            break
        text += block
    if len(text) > MAX_PAGE:
        text, truncated = text[:MAX_PAGE], True
    page = {"path": "/ai-skills", "title": ("AI Skills › " + name)[:200], "text": text, "truncated": truncated}
    return page, input_hash(page, INPUT_VERSION)


def input_hash(page, input_version):
    data = json.dumps([input_version, page["title"], page["text"]], ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()


def published(st, tenant, hashes):
    """Read only labels bound to the current report, manifest, and app metadata."""
    from .skill_scanning import BASE

    if not hashes:
        return {}
    rows = st.many("""SELECT sha256,input_hash,label,owner,audience FROM skill_labels
        WHERE tenant_id=$1 AND status='complete' AND sha256=ANY($2::text[])""", tenant, hashes)
    if not rows:
        return {}
    stored = {row["sha256"]: row for row in rows}
    inputs = st.many(BASE + """SELECT g.id AS sha256,g.name,g.description,g.agents,b.manifest,b.report
        FROM grouped g JOIN skill_bundles b ON b.tenant_id=$1 AND b.sha256=g.id
        WHERE g.bundle_complete AND (b.status='complete' OR b.rescan_report_status IN ('complete','stale'))
        AND b.report IS NOT NULL
        AND g.id=ANY($2::text[])""", tenant, list(stored))
    result = {}
    for item in inputs:
        sha = item["sha256"]
        row = stored[sha]
        page, digest = build(item)
        if row["input_hash"] == digest or (
            row["label"].get("version") == V1 and row["input_hash"] == input_hash(page, V1_INPUT_VERSION)
        ):
            result[sha] = {"label": row["label"], "label_status": "complete",
                           "label_owner": row["owner"], "label_audience": row["audience"]}
    return result
