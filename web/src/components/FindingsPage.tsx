import { useDevices, useFindings } from "../api/queries";
import { deviceHref } from "../route";
import { sortFindings } from "./sortFindings";

export default function FindingsPage() {
  const findings = useFindings(true); // open findings only
  const devices = useDevices();
  const names = new Map((devices.data ?? []).map((d) => [d.id, d.name]));
  const count = findings.data?.length;

  return (
    <section>
      <div className="page-title">
        <h2>Risks to fix</h2>
        {count !== undefined && count > 0 && (
          <p className="muted">
            {count} open, worst first
          </p>
        )}
      </div>

      {findings.isPending && <p className="muted">Loading risks…</p>}
      {findings.isError && <p role="alert">Could not load risks. Retrying…</p>}
      {count === 0 && <p className="muted">No risks found. Nice work.</p>}

      {findings.data &&
        sortFindings(findings.data).map((f) => (
          <article className="finding" key={f.id}>
            <div className="finding-head">
              <span className={`badge sev-${f.severity}`}>{f.severity}</span>
              <h3>{f.title}</h3>
            </div>
            <p className="finding-meta">
              <a href={deviceHref(f.device_id)}>
                {names.get(f.device_id) ?? `Device ${f.device_id}`}
              </a>
              {f.port !== null && ` · port ${f.port}`}
            </p>
            <p>{f.explanation}</p>
            <p>
              <strong>How to fix:</strong> {f.fix}
            </p>
          </article>
        ))}
    </section>
  );
}