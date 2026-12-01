import type { Severity } from "../api/types";

export function SeverityBadge({ severity }: { severity: Severity | null }) {
  if (severity === null) return <span className="muted">None</span>;
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}