import type { RiskCase } from "../../src/components/risk-cases";

export function emptyRiskCases() {
  return {
    groups: { sessions: { items: [], total: 0, offset: 0, limit: 5 }, users: { items: [], total: 0, offset: 0, limit: 5 } },
  };
}

export function emptyRiskReview() {
  return { runs: [] };
}

/** Mirrors case_queue.py. Counts describe the full population before filters. */
export function riskCaseQueue(rows: RiskCase[], params: URLSearchParams, repeatIds: string[] = [], coverageUnavailable = false) {
  const queue = params.get("queue") || "attention";
  const open = rows.filter((row) => row.outcome === "review" && !row.archived_at);
  const tests = open.filter((row) => row.routing_status === "confirmed" && row.review_routing?.kind === "expected_test");
  const investigating = open.filter((row) => row.workflow_state === "investigating");
  const attention = open.filter((row) => !tests.includes(row) && (row.workflow_state !== "investigating" || (row.peak ?? 0) >= 80));
  const since = "2026-09-21T20:00:00Z", until = "2026-10-21T20:00:00Z";
  const closed = rows.filter((row) => row.outcome !== "review" && !row.archived_at && row.closed_at && row.closed_at >= since && row.closed_at <= until);
  function group(source: RiskCase[]) {
    const repeats = source.filter((row) => repeatIds.includes(row.id));
    return repeats.length ? [{ ...repeats[0], occurrence_count: repeats.length, first_opened_at: repeats[0].opened_at,
      last_opened_at: repeats.at(-1)!.opened_at }, ...source.filter((row) => !repeatIds.includes(row.id))] : source;
  }
  let items = queue === "closed" ? closed : queue === "investigating" ? investigating : attention;
  const q = (params.get("q") || "").toLowerCase();
  items = items.filter((row) => (`${row.title} ${row.summary} ${row.reported_user} ${row.hostname} ${row.accounts?.join(" ")}`.toLowerCase().includes(q) ||
    row.number !== undefined && String(row.number) === q.replace(/^c-/, "")) &&
    (!params.get("severity") || row.severity === params.get("severity")));
  const caseTotal = items.length;
  // Like the backend, a case without repeats is its own one-member group.
  const repeatOf = params.get("repeat_of");
  const after = params.get("after");
  const anchor = !repeatOf && queue === "attention" && after && repeatIds.includes(after) && items.some((row) => row.id === after)
    ? items.find((row) => repeatIds.includes(row.id))?.id : after;
  if (repeatOf) items = items.filter((row) => repeatIds.includes(repeatOf) ? repeatIds.includes(row.id) : row.id === repeatOf);
  else if (queue === "attention") items = group(items);
  const severities = ["critical", "high", "medium", "low", "informational"];
  items.sort((a, b) => queue === "closed" ? b.closed_at!.localeCompare(a.closed_at!) :
    (severities.includes(a.severity ?? "") ? severities.indexOf(a.severity!) : 5) - (severities.includes(b.severity ?? "") ? severities.indexOf(b.severity!) : 5) ||
    (b.peak ?? -1) - (a.peak ?? -1) || (b.last_opened_at ?? b.opened_at).localeCompare(a.last_opened_at ?? a.opened_at));
  if (after) {
    const index = items.findIndex((row) => row.id === anchor);
    return { next_case_id: index < 0 ? null : items[index + 1]?.id ?? null };
  }
  // A two-row page keeps boundary tests small; two is a supported API limit.
  const offset = Number(params.get("offset") || 0), limit = 2;
  return { queue, items: items.slice(offset, offset + limit).map((row) => ({ ...row, pending: row.workflow_state === "investigating" })), total: items.length, offset, limit,
    ...(queue === "attention" ? { grouped: !params.has("repeat_of"), case_total: params.has("repeat_of") ? items.length : caseTotal,
      ...(params.has("repeat_of") ? { repeat_of: params.get("repeat_of") } : {}) } : {}),
    counts: { attention: group(attention).length, investigating: investigating.length, expected_test_cases: tests.length,
      expected_test_runs: new Set(tests.map((row) => row.review_routing!.run)).size, closed: closed.length,
      closed_tp: closed.filter((row) => row.outcome === "tp").length, closed_fp: closed.filter((row) => row.outcome === "fp").length },
    coverage: coverageUnavailable ? null : { window_days: 7, flagged_sessions: 12, investigated_sessions: 9, waiting_sessions: 3 },
    since, until };
}

/** Existing review summaries contain calibration runs as well as expected tests. */
export function riskCaseReview(rows: RiskCase[]) {
  const open = rows.filter((row) => row.outcome === "review" && !row.archived_at);
  const runs = new Map<string, { name: string; scenarios: Set<string>; case_count: number }>();
  for (const row of open) {
    const routing = row.routing_status === "confirmed" ? row.review_routing : null;
    if (routing && routing.kind !== "false_alarm") {
      const run = runs.get(routing.run) ?? { name: routing.run, scenarios: new Set<string>(), case_count: 0 };
      run.scenarios.add(routing.scenario); run.case_count++; runs.set(routing.run, run);
    }
  }
  return { runs: [...runs.values()].map(({ scenarios, ...run }) => ({ ...run, scenario_count: scenarios.size })) };
}
