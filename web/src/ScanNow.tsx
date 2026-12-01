import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./api/client";
import { POLL_MS } from "./api/queries";
import type { Scan } from "./api/types";

function isFinished(scan: Scan | null | undefined): boolean {
  return scan?.status === "done" || scan?.status === "failed";
}

function durationLabel(scan: Scan): string | null {
  if (!scan.finished_at) return null;
  const durationMs = Date.parse(scan.finished_at) - Date.parse(scan.started_at);
  if (!Number.isFinite(durationMs) || durationMs < 0) return null;
  const seconds = Math.round(durationMs / 1000);
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

export default function ScanNow() {
  const queryClient = useQueryClient();
  const [requestId, setRequestId] = useState<number | null>(null);
  const lastRefreshedScan = useRef<number | null>(null);

  const submit = useMutation({
    mutationFn: () => api.requestScan("full"),
    onSuccess: (request) => setRequestId(request.id),
  });

  const progress = useQuery({
    queryKey: ["scan-now-progress", requestId],
    enabled: requestId !== null,
    queryFn: async () => {
      if (requestId === null) throw new Error("No scan request");
      const request = await api.scanRequest(requestId);
      const scan = request.scan_id === null ? null : await api.scan(request.scan_id);
      return { request, scan };
    },
    refetchInterval: (query) => isFinished(query.state.data?.scan) ? false : POLL_MS,
  });

  const scan = progress.data?.scan;
  const settledId = isFinished(scan) ? (scan?.id ?? null) : null;
  useEffect(() => {
    if (settledId === null || lastRefreshedScan.current === settledId) return;
    lastRefreshedScan.current = settledId;
    for (const key of ["health", "devices", "findings", "changes", "scans", "scores"]) {
      void queryClient.invalidateQueries({ queryKey: [key] });
    }
  }, [queryClient, settledId]);

  const active = requestId !== null && !isFinished(scan);
  const disabled = submit.isPending || active;

  let status: string | null = null;
  let statusState = "pending";
  if (submit.isPending) {
    status = "Queueing scan…";
  } else if (submit.isError) {
    status = "Could not queue scan. Try again.";
    statusState = "failed";
  } else if (requestId !== null) {
    if (progress.isError) {
      status = "Unable to check scan status; retrying…";
      statusState = "failed";
    } else if (scan?.status === "failed") {
      status = `Scan failed${scan.error ? `: ${scan.error}` : "."}`;
      statusState = "failed";
    } else if (scan?.status === "done") {
      const duration = durationLabel(scan);
      status = duration ? `Done in ${duration}` : "Done";
      statusState = "done";
    } else if (progress.data?.request.picked_up_at) {
      status = "Running…";
    } else {
      status = "Queued…";
    }
  }

  return (
    <div className="scan-now">
      <button type="button" disabled={disabled} onClick={() => submit.mutate()}>
        {submit.isPending ? "Queueing…" : "Scan Now"}
      </button>
      {status && <p className="scan-now-status" data-state={statusState} role="status" aria-live="polite">{status}</p>}
    </div>
  );
}
