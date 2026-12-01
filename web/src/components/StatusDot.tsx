export function StatusDot({ status }: { status: string }) {
  const label = status === "online" ? "Online" : status === "gone" ? "Gone" : status;
  return (
    <span className="status-cell">
      <span className={`status-dot status-${status}`} aria-hidden="true" />
      {label}
    </span>
  );
}