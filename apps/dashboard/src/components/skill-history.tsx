"use client";

import { useState, type PointerEvent } from "react";
import { Bar, CartesianGrid, ComposedChart, ReferenceDot, ReferenceLine, ResponsiveContainer, usePlotArea, XAxis, YAxis, ZIndexLayer } from "recharts";
import { ChartReadout, TimeAxisTick } from "@/components/chart-readout";
import { EmptyState, ErrorState, LoadingState } from "@/components/page-layout";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, number, type APIOptions } from "@/lib/api";
import { chartTicks, chartTimestamp } from "@/lib/chart";
import { useResource } from "@/lib/use-resource";

const measures = { need_action: "Need action", scanned: "Skills scanned" } as const;
type Measure = keyof typeof measures;
type Day = { day: string; need_action: number | null; scanned: number | null };
type History = { days: Day[] };
const color = "var(--chart-1)";
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

function validHistory(history: History) {
  return Array.isArray(history?.days) && history.days.length === 30 && history.days.every((row, i, days) => {
    if (!row || !/^\d{4}-\d{2}-\d{2}$/.test(row.day)) return false;
    const time = Date.parse(row.day);
    return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === row.day
      && (!i || time - Date.parse(days[i - 1].day) === 86_400_000)
      && (row.scanned === null) === (row.need_action === null)
      && [row.scanned, row.need_action].every(value => value === null || (Number.isSafeInteger(value) && value >= 0));
  });
}

async function loadHistory(path: string, options: APIOptions) {
  const history = await api<History>(path, options);
  if (!validHistory(history)) throw new Error("The skill history response is incompatible.");
  return history;
}

export function useSkillHistory() {
  return useResource<History>("inventory/skills/history", 30_000, false, { validate: validHistory, load: loadHistory });
}

function countText(value: number | null) {
  return value === null ? "No record" : `${number(value)} ${value === 1 ? "skill" : "skills"}`;
}

function DayTargets({ count, onSelect, onLeave }: {
  count: number; onSelect: (index: number) => void; onLeave: () => void;
}) {
  const plot = usePlotArea();
  if (!plot) return null;
  function select(event: PointerEvent<SVGRectElement>) {
    const bounds = event.currentTarget.getBoundingClientRect();
    const index = Math.floor((event.clientX - bounds.left) * count / bounds.width);
    onSelect(Math.max(0, Math.min(count - 1, index)));
  }
  return <ZIndexLayer zIndex={1000}>
    <rect {...plot} fill="transparent" aria-hidden="true" onPointerEnter={select} onPointerUp={select}
      onPointerMove={event => { if (event.movementX || event.movementY) select(event); }}
      onPointerLeave={event => { if (event.pointerType === "mouse") onLeave(); }} />
  </ZIndexLayer>;
}

function HistoryPlot({ days, measure, singleRecord }: { days: Day[]; measure: Measure; singleRecord?: Day }) {
  const [selected, setSelected] = useState<{ index: number; keyboard: boolean } | null>(null);
  const series = days.map(day => ({ ...day, timestamp: Date.parse(day.day) }));
  const ticks = chartTicks(Math.max(...days.map(day => day[measure] ?? 0)), true);
  const timeTicks = [0, 7, 14, 21, 29].map(index => series[index].timestamp);
  const label = measures[measure];
  const day = selected && series[selected.index];
  return <div className="relative h-48 min-w-0 overflow-x-clip number focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
    role="application" tabIndex={0} aria-label={`${label}, daily skill count over the last 30 UTC days`}
    onFocus={event => { if (event.target === event.currentTarget && event.currentTarget.matches(":focus-visible")) setSelected({ index: 0, keyboard: true }); }}
    onBlur={() => setSelected(null)}
    onKeyDown={event => {
      if (event.key === "Escape") setSelected(null);
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      const step = event.key === "ArrowRight" ? 1 : -1;
      setSelected(current => ({ index: Math.max(0, Math.min(days.length - 1, (current?.index ?? 0) + step)), keyboard: true }));
    }}>
    <ResponsiveContainer width="100%" height="100%" minWidth={0}>
      <ComposedChart data={series} margin={{ top: 12, right: 8, bottom: 0, left: 0 }} accessibilityLayer={false}>
        <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
        <XAxis dataKey="timestamp" ticks={timeTicks} tick={<TimeAxisTick start={timeTicks[0]} end={timeTicks[4]} daily />}
          tickLine={false} axisLine={false} interval="preserveStartEnd" minTickGap={28} />
        <YAxis ticks={ticks} domain={[0, ticks.at(-1)!]} tickFormatter={value => compact.format(value)}
          tickLine={false} axisLine={false} width={Math.max(28, ...ticks.map(value => compact.format(value).length * 8 + 10))} />
        <Bar dataKey={measure} fill={color} radius={[2, 2, 0, 0]} isAnimationActive={false} />
        {singleRecord?.[measure] === 0 && <ReferenceDot x={Date.parse(singleRecord.day)} y={0} r={0}
          label={{ value: "0", position: "top", className: "fill-foreground text-xs number" }} />}
        {day && <ReferenceLine x={day.timestamp} stroke="var(--chart-axis)" />}
        <DayTargets count={days.length} onSelect={index => setSelected({ index, keyboard: false })}
          onLeave={() => setSelected(current => current?.keyboard ? current : null)} />
      </ComposedChart>
    </ResponsiveContainer>
    {selected && day && <div role="status" className={`pointer-events-none absolute top-2 ${selected.index < days.length / 2 ? "left-2" : "right-2"}`}>
      <ChartReadout timestamp={chartTimestamp(day.day, true)} rows={[{ label, value: countText(day[measure]), color }]} />
    </div>}
  </div>;
}

export function SkillAssessmentSummary({ critical, scanned, installations, history }: {
  critical: number | string; scanned: number | string; installations: number | undefined;
  history: ReturnType<typeof useSkillHistory>;
}) {
  const [measure, setMeasure] = useState<Measure>("need_action");
  const days = history.data?.days;
  const records = days?.filter(day => day[measure] !== null);
  const last = records?.at(-1);
  const figures = [
    { key: "need_action", value: critical, detail: "All Critical" },
    { key: "scanned", value: scanned, detail: installations === undefined ? "Installation count unavailable" : `${number(installations)} installations` },
  ] as const;
  return <Card role="region" aria-label="Skill assessment summary" className="grid min-w-0 gap-4 p-4 md:grid-cols-[12rem_minmax(0,1fr)]">
    <div role="group" aria-label="History measure" className="grid grid-cols-2 content-start gap-2 md:grid-cols-1">
      {figures.map(({ key, value, detail }) => <Button key={key} type="button" variant="ghost" aria-pressed={measure === key}
        className="h-auto min-w-0 flex-col items-start gap-0 border border-transparent px-3 py-2 text-left whitespace-normal aria-pressed:border-primary aria-pressed:bg-accent"
        onClick={() => setMeasure(key)}>
        <span>{measures[key]}</span>
        <span className="figure text-display font-semibold wrap-anywhere">{typeof value === "number" ? number(value) : value}</span>
        <span className="text-xs font-normal text-muted-foreground">{detail}</span>
      </Button>)}
    </div>
    <div className="min-w-0">
      <h2 className="text-sm font-semibold">{measures[measure]}</h2>
      <p className="mb-2 text-xs text-muted-foreground">Daily skill count · Last 30 days · UTC
        {records && records.length > 0 && records.length < 30 && ` · ${records.length} of 30 days recorded`}
        {records && records.length > 1 && records.every(day => day[measure] === 0) && " · 0 skills on every recorded day"}
      </p>
      <div className="min-h-48">
        {history.error && <ErrorState title={days ? "Skill history is stale" : "Unable to load skill history"}
          message={`${history.error}${last ? ` Last record: ${chartTimestamp(last.day, true)}.` : ""}`} onRetry={history.reload} />}
        {!days && !history.error && <LoadingState label="Loading skill history…" />}
        {days && (records?.length ? <HistoryPlot key={measure} days={days} measure={measure} singleRecord={records.length === 1 ? last : undefined} />
          : <EmptyState title="No skill history yet" description="History starts after the next daily record." />)}
      </div>
      {days && <details className="mt-1 text-sm">
        <summary className="w-fit cursor-pointer rounded-sm py-1 font-medium text-primary focus-visible:outline-2 focus-visible:outline-ring">View daily counts</summary>
        <Table aria-label={`${measures[measure]} daily counts`}><TableHeader><TableRow>
          <TableHead>Day (UTC)</TableHead><TableHead className="text-right">{measures[measure]} (skills)</TableHead>
        </TableRow></TableHeader><TableBody>{days.map(day => <TableRow key={day.day}>
          <TableCell>{chartTimestamp(day.day, true)}</TableCell><TableCell className="number text-right">{countText(day[measure])}</TableCell>
        </TableRow>)}</TableBody></Table>
      </details>}
    </div>
  </Card>;
}
