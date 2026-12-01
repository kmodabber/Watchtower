import { describe, expect, it } from "vitest";

import type { Device } from "../api/types";
import { sortDevices } from "./sortDevices";

function device(overrides: Partial<Device>): Device {
  return {
    id: 1,
    name: "device",
    mac: "aa:bb:cc:dd:ee:ff",
    ip: "172.28.0.2",
    vendor: null,
    hostname: null,
    type: null,
    type_confidence: null,
    status: "online",
    trusted: false,
    muted: false,
    first_seen: "2026-11-19T06:00:00Z",
    last_seen: "2026-11-19T06:00:00Z",
    highest_severity: null,
    open_findings: 0,
    ...overrides,
  };
}

const names = (list: Device[]) => list.map((d) => d.name);

describe("sortDevices", () => {
  it("sorts severity worst first, with no findings last", () => {
    const list = [
      device({ name: "clean" }),
      device({ name: "low", highest_severity: "low" }),
      device({ name: "high", highest_severity: "high" }),
    ];
    expect(names(sortDevices(list, "highest_severity", "asc"))).toEqual(["high", "low", "clean"]);
  });

  it("keeps empty values last in both directions", () => {
    const list = [device({ name: "none" }), device({ name: "cam", type: "camera" })];
    expect(names(sortDevices(list, "type", "asc"))).toEqual(["cam", "none"]);
    expect(names(sortDevices(list, "type", "desc"))).toEqual(["cam", "none"]);
  });

  it("sorts IP addresses numerically, not as text", () => {
    const list = [
      device({ name: "b", ip: "172.28.0.10" }),
      device({ name: "a", ip: "172.28.0.9" }),
    ];
    expect(names(sortDevices(list, "ip", "asc"))).toEqual(["a", "b"]);
  });

  it("sorts names ignoring case and does not change the input", () => {
    const list = [device({ name: "router" }), device({ name: "Camera" })];
    expect(names(sortDevices(list, "name", "asc"))).toEqual(["Camera", "router"]);
    expect(names(list)).toEqual(["router", "Camera"]);
  });
});