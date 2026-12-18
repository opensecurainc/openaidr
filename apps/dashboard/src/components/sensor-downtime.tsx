"use client";

import { useTimeZone } from "@/components/time-zone-context";
import { EmptyState, ErrorState, LoadingState, PageSection, TableLayout } from "@/components/page-layout";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type DeviceHealth } from "@/lib/api";
import { useResource } from "@/lib/use-resource";

type DowntimeWindow = { covered_until: string; resumed_at: string; received_at: string };
type Downtime = { items: DowntimeWindow[]; limit: number };

function validDowntime(value: Downtime) {
  return Boolean(value && Array.isArray(value.items) && value.items.every((item) =>
    item && [item.covered_until, item.resumed_at, item.received_at].every((time) =>
      typeof time === "string" && !Number.isNaN(Date.parse(time)))));
}

/** A duration such as "2 days 3 h", "45 min", or "12 s". */
export function downtimeDuration(from: string, to: string) {
  const seconds = Math.max(0, Math.round((Date.parse(to) - Date.parse(from)) / 1000));
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return minutes % 60 ? `${hours} h ${minutes % 60} min` : `${hours} h`;
  const days = Math.floor(hours / 24);
  return `${days} ${days === 1 ? "day" : "days"}${hours % 24 ? ` ${hours % 24} h` : ""}`;
}

/** Periods the selected sensor reported without live capture, newest first. */
export function SensorDowntimePanel({ devices, sensorId }: { devices: DeviceHealth[]; sensorId: string }) {
  const { dateTime } = useTimeZone();
  const selected = devices.find((device) => device.id === sensorId) || devices[0];
  const resource = useResource<Downtime>(selected ? `sensors/${selected.id}/downtime` : null, 60000, true,
    { validate: validDowntime });
  const data = resource.data && validDowntime(resource.data) ? resource.data : null;
  const name = selected ? selected.label || selected.hostname || selected.id : "";
  return (
    <PageSection title="Sensor downtime" className="mb-4"
      description={`Periods without live capture that ${name || "the sensor"} reported after it restarted. Agent activity from these periods is recovered from transcripts when the organization allows it.`}>
      {resource.error && <ErrorState message={resource.error} onRetry={resource.reload} />}
      {!data && !resource.error && (resource.data !== null
        ? <ErrorState message="The server returned an invalid downtime list." onRetry={resource.reload} />
        : <LoadingState label="Loading sensor downtime" />)}
      {data && data.items.length === 0 && <EmptyState title="No downtime reported"
        description="A sensor reports each period it was stopped once it restarts, on versions that recover downtime." />}
      {data && data.items.length > 0 && (
        <TableLayout label="Sensor downtime periods" capped>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Stopped capturing</TableHead>
                <TableHead>Resumed</TableHead>
                <TableHead>Duration</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.items.map((item) => (
                <TableRow key={item.covered_until}>
                  <TableCell className="number whitespace-nowrap">{dateTime(item.covered_until)}</TableCell>
                  <TableCell className="number whitespace-nowrap">{dateTime(item.resumed_at)}</TableCell>
                  <TableCell className="number whitespace-nowrap">{downtimeDuration(item.covered_until, item.resumed_at)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableLayout>
      )}
    </PageSection>
  );
}
