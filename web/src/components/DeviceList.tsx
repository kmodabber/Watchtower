import { useState } from "react";

import { useDevices } from "../api/queries";
import { deviceHref } from "../route";
import { SeverityBadge } from "./SeverityBadge";
import { sortDevices, type SortDir, type SortKey } from "./sortDevices";
import { StatusDot } from "./StatusDot";

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: "name", label: "Name" },
  { key: "type", label: "Type" },
  { key: "vendor", label: "Vendor" },
  { key: "ip", label: "IP" },
  { key: "status", label: "Status" },
  { key: "last_seen", label: "Last seen" },
  { key: "highest_severity", label: "Risk" },
];

function formatTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

export default function DeviceList() {
  const { data, isPending, isError } = useDevices();
  // null keeps the API's order (worst risk first)
  const [sort, setSort] = useState<{ key: SortKey; dir: SortDir } | null>(null);

  if (isPending) return <p className="muted">Loading devices…</p>;
  if (isError) return <p role="alert">Could not load devices. Retrying…</p>;
  if (data.length === 0) return <p className="muted">No devices found yet.</p>;

  const devices = sort ? sortDevices(data, sort.key, sort.dir) : data;

  function toggle(key: SortKey) {
    setSort((current) =>
      current?.key === key
        ? { key, dir: current.dir === "asc" ? "desc" : "asc" }
        : { key, dir: "asc" },
    );
  }

  return (
    <section>
      <div className="sort-picker">
        <label>
          Sort by{" "}
          <select
            value={sort?.key ?? ""}
            onChange={(e) => {
              const value = e.target.value;
              setSort(value ? { key: value as SortKey, dir: "asc" } : null);
            }}
          >
            <option value="">Worst risk first</option>
            {COLUMNS.map((c) => (
              <option key={c.key} value={c.key}>
                {c.label}
              </option>
            ))}
          </select>
        </label>
        {sort && (
          <button type="button" onClick={() => toggle(sort.key)}>
            {sort.dir === "asc" ? "Ascending" : "Descending"}
          </button>
        )}
      </div>

      <table className="device-table">
        <thead>
          <tr>
            {COLUMNS.map((c) => (
              <th
                key={c.key}
                aria-sort={
                  sort?.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : "none"
                }
              >
                <button type="button" onClick={() => toggle(c.key)}>
                  {c.label}
                  {sort?.key === c.key ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <td data-label="Name">
                <a href={deviceHref(d.id)}>{d.name}</a>
              </td>
              <td data-label="Type">{d.type ?? "Unknown"}</td>
              <td data-label="Vendor">{d.vendor ?? "-"}</td>
              <td data-label="IP">{d.ip ?? "-"}</td>
              <td data-label="Status">
                <StatusDot status={d.status} />
              </td>
              <td data-label="Last seen" title={d.last_seen}>
                {formatTime(d.last_seen)}
              </td>
              <td data-label="Risk">
                <SeverityBadge severity={d.highest_severity} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}