import { ModuleDashboard } from "./ModuleDashboard";

export function ApiSecurityPage() {
  return (
    <ModuleDashboard
      module="api_security"
      title="API security"
      description="API request monitoring, authentication failure analysis, input validation failures, probe patterns and rate anomalies. Rules operate on controlled event telemetry only; the platform does not scan third-party systems."
    />
  );
}

export function NetworkPage() {
  return (
    <ModuleDashboard
      module="network"
      title="Network monitoring"
      description="Network telemetry analysis for large outbound transfers, restricted destination ports, connection bursts and domains that match active threat indicators. Telemetry is ingested from owned or authorized sources."
    />
  );
}

export function EndpointPage() {
  return (
    <ModuleDashboard
      module="endpoint"
      title="Endpoint monitoring"
      description="Endpoint security telemetry: suspicious process metadata, unsigned binaries, device health posture and endpoint integrity events. There is no covert surveillance or remote control."
    />
  );
}
