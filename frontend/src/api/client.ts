import type {
  AuditLogEntry,
  AuditVerifyResult,
  ContainmentPlaybook,
  DashboardSummary,
  Incident,
  IncidentTimeline,
  IOCIndicator,
  SecurityAlert,
} from '../types/soc';

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const err = (await res.json()) as { detail?: string };
      if (err.detail) detail = err.detail;
    } catch {
      // ignore
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const socApi = {
  getDashboardSummary: (): Promise<DashboardSummary> => requestJson('/api/v1/dashboard/summary'),
  listAlerts: (): Promise<SecurityAlert[]> => requestJson('/api/v1/alerts'),
  listIncidents: (): Promise<Incident[]> => requestJson('/api/v1/incidents'),
  runCorrelation: (): Promise<{
    suppressed_count: number;
    correlated_alerts: number;
    incidents_created: number;
  }> => requestJson('/api/v1/correlation/run', { method: 'POST' }),
  listIocs: (): Promise<IOCIndicator[]> => requestJson('/api/v1/enrichment/iocs'),
  enrichIncident: (id: string): Promise<{ incident_id: string }> =>
    requestJson(`/api/v1/enrichment/incidents/${id}`, { method: 'POST' }),
  getTimeline: (incidentId: string): Promise<IncidentTimeline> =>
    requestJson(`/api/v1/incidents/${incidentId}/timeline`),
  listPlaybooks: (): Promise<ContainmentPlaybook[]> => requestJson('/api/v1/playbooks'),
  approvePlaybook: (id: string, analyst: string): Promise<ContainmentPlaybook> =>
    requestJson(`/api/v1/playbooks/${id}/approve`, {
      method: 'POST',
      body: JSON.stringify({ analyst, notes: 'Approved via SOC workbench.' }),
    }),
  rejectPlaybook: (id: string, analyst: string): Promise<ContainmentPlaybook> =>
    requestJson(`/api/v1/playbooks/${id}/reject`, {
      method: 'POST',
      body: JSON.stringify({ analyst, notes: 'Rejected via SOC workbench.' }),
    }),
  executePlaybook: (id: string, analyst: string): Promise<ContainmentPlaybook> =>
    requestJson(`/api/v1/playbooks/${id}/execute`, {
      method: 'POST',
      body: JSON.stringify({ analyst, notes: 'Executed approved containment.' }),
    }),
  listAuditLogs: (): Promise<AuditLogEntry[]> => requestJson('/api/v1/audit'),
  verifyAuditChain: (): Promise<AuditVerifyResult> => requestJson('/api/v1/audit/verify'),
};
