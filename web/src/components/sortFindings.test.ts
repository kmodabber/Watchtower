import { describe, expect, it } from "vitest";

import type { Finding } from "../api/types";
import { sortFindings } from "./sortFindings";

function finding(id: number, severity: Finding["severity"]): Finding {
  return {
    id, device_id: 1, rule_id: `RF-${id}`, port: null, severity, title: "t",
    explanation: "e", fix: "f", first_seen: "2026-11-19T06:00:00Z",
    last_seen: "2026-11-19T06:00:00Z", closed_at: null,
  };
}

const ids = (list: Finding[]) => list.map((f) => f.id);

describe("sortFindings", () => {
  it("puts worst severity first", () => {
    const list = [finding(1, "low"), finding(2, "high"), finding(3, "medium")];
    expect(ids(sortFindings(list))).toEqual([2, 3, 1]);
  });

  it("keeps the API order within the same severity and does not change the input", () => {
    const list = [finding(5, "high"), finding(4, "high"), finding(6, "info")];
    expect(ids(sortFindings(list))).toEqual([5, 4, 6]);
    expect(ids(list)).toEqual([5, 4, 6]);
  });
});