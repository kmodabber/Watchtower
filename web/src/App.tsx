import DevicePage from "./DevicePage";
import ScanNow from "./ScanNow";
import { useDevices, useHealth } from "./api/queries";
import DeviceList from "./components/DeviceList";
import FindingsPage from "./components/FindingsPage";
import { deviceRouteId, findingsHref, isFindingsRoute, useHash } from "./route";

export default function App() {
  const health = useHealth();
  const hash = useHash();
  const deviceId = deviceRouteId(hash);
  const onFindings = isFindingsRoute(hash);

  return (
    <div className="layout">
      <header className="header">
        <h1>Watchtower</h1>
        <nav className="nav" aria-label="Main">
          <a href="#/" aria-current={onFindings ? undefined : "page"}>
            Devices
          </a>
          <a href={findingsHref} aria-current={onFindings ? "page" : undefined}>
            Findings
          </a>
        </nav>
        <div className="header-actions">
          <span className="status">
            {health.isError ? "API unreachable" : health.data?.database_ok ? "Online" : "Loading…"}
          </span>
          <ScanNow />
        </div>
      </header>
      <main className="content">
        {onFindings ? (
          <FindingsPage />
        ) : deviceId === null ? (
          <DevicesHome />
        ) : (
          <DevicePage key={deviceId} rawId={deviceId} />
        )}
      </main>
    </div>
  );
}

function DevicesHome() {
  const devices = useDevices();
  const count = devices.data?.length;
  return (
    <>
      <div className="page-title">
        <h2>Devices</h2>
        {count !== undefined && (
          <p className="muted">
            {count} {count === 1 ? "device" : "devices"} on your network
          </p>
        )}
      </div>
      <DeviceList />
    </>
  );
}