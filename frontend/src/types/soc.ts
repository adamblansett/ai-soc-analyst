export interface HealthStatus {
  status: string;
  service: string;
  app_name: string;
  version: string;
  environment: string;
  llm_provider: string;
}

export interface DashboardSummary {
  total_alerts: number;
  new_alerts: number;
  suppressed_alerts: number;
  open_incidents: number;
  malicious_iocs: number;
  pending_playbooks: number;
  executed_playbooks: number;
}

export interface SecurityAlert {
  id: string;
  source: string;
  event_time: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  host: string;
  username: string;
  src_ip: string;
  raw_log: string;
  status: string;
  suppressed_by: string | null;
  incident_id: string | null;
}

export interface Incident {
  id: string;
  title: string;
  severity: string;
  status: string;
  primary_host: string;
  primary_user: string;
  primary_ip: string;
  alert_count: number;
  triage_summary: string;
  confidence: number;
}

export interface IOCIndicator {
  id: string;
  incident_id: string | null;
  ioc_type: string;
  value: string;
  reputation: string;
  confidence: number;
  intel_source: string;
  mitre_tactic: string;
  mitre_technique: string;
  notes: string;
}

export interface TimelineEvent {
  step: number;
  event_time: string;
  source: string;
  alert_id: string;
  title: string;
  severity: string;
  entities: string[];
  evidence_snippet: string;
}

export interface IncidentTimeline {
  incident_id: string;
  title: string;
  severity: string;
  executive_summary: string;
  entity_pivots: string[];
  mitre_techniques: Array<{
    technique_id: string;
    tactic: string;
    name: string;
    evidence: string;
  }>;
  events: TimelineEvent[];
}

export interface ContainmentPlaybook {
  id: string;
  incident_id: string;
  action_type: string;
  target: string;
  status: string;
  blast_radius: string;
  dry_run_diff: Record<string, unknown>;
  rationale: string;
  decided_by: string | null;
}

export interface AuditLogEntry {
  id: string;
  sequence_num: number;
  actor: string;
  action: string;
  entity_type: string;
  entity_id: string;
  summary: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_entries: number;
  latest_hash: string | null;
  broken_at_sequence: number | null;
}
