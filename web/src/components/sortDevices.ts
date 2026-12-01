import type { Device, Severity } from "../api/types";

export type SortKey =
  | "name"
  | "type"
  | "vendor"
  | "ip"
  | "status"
  | "last_seen"
  | "highest_severity";
export type SortDir = "asc" | "desc";

// High first, so "asc" on severity means worst first.
const SEVERITY_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

function ipNumber(ip: string | null): number | null {
  if (ip === null) return null;
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return null;
  return parts.reduce((total, n) => total * 256 + n, 0);
}

function sortValue(device: Device, key: SortKey): string | number | null {
  switch (key) {
    case "name":
      return device.name.toLowerCase();
    case "type":
      return device.type?.toLowerCase() ?? null;
    case "vendor":
      return device.vendor?.toLowerCase() ?? null;
    case "ip":
      return ipNumber(device.ip);
    case "status":
      return device.status;
    case "last_seen":
      return device.last_seen; // ISO 8601 UTC text sorts correctly as text
    case "highest_severity":
      return device.highest_severity === null ? null : SEVERITY_RANK[device.highest_severity];
  }
}

/** Return a sorted copy. Empty values always go last. */
export function sortDevices(devices: Device[], key: SortKey, dir: SortDir): Device[] {
  const sign = dir === "asc" ? 1 : -1;
  return [...devices].sort((a, b) => {
    const left = sortValue(a, key);
    const right = sortValue(b, key);
    if (left === null && right === null) return 0;
    if (left === null) return 1;
    if (right === null) return -1;
    if (left < right) return -sign;
    if (left > right) return sign;
    return 0;
  });
}