import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Crosshair,
  LayoutDashboard,
  ShieldAlert,
  ShieldCheck,
  TerminalSquare,
} from 'lucide-react';
import { socApi } from './api/client';
import type {
  AuditLogEntry,
  AuditVerifyResult,
  ContainmentPlaybook,
  DashboardSummary,
  HealthStatus,
  Incident,
  IncidentTimeline,
  IOCIndicator,
  SecurityAlert,
} from './types/soc';

type TabId = 'overview' | 'correlation' | 'enrichment' | 'timelines' | 'playbooks' | 'audit';

const TABS: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'SOC Overview', icon: LayoutDashboard },
  { id: 'correlation', label: 'Alerts & Correlation', icon: ShieldAlert },
  { id: 'enrichment', label: 'IOC & MITRE Enrichment', icon: Crosshair },
  { id: 'timelines', label: 'Incident Timelines', icon: Clock },
  { id: 'playbooks', label: 'Containment Playbooks', icon: TerminalSquare },
  { id: 'audit', label: 'Audit Trail', icon: ShieldCheck },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [offline, setOffline] = useState(false);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [iocs, setIocs] = useState<IOCIndicator[]>([]);
  const [playbooks, setPlaybooks] = useState<ContainmentPlaybook[]>([]);
  const [selectedTimeline, setSelectedTimeline] = useState<IncidentTimeline | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResult | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const refreshData = useCallback(async () => {
    try {
      const [sumRes, alertRes, incRes, iocRes, pbRes, audRes] = await Promise.all([
        socApi.getDashboardSummary(),
        socApi.listAlerts(),
        socApi.listIncidents(),
        socApi.listIocs(),
        socApi.listPlaybooks(),
        socApi.listAuditLogs(),
      ]);
      setSummary(sumRes);
      setAlerts(alertRes);
      setIncidents(incRes);
      setIocs(iocRes);
      setPlaybooks(pbRes);
      setAuditLogs(audRes);
      if (incRes.length > 0) {
        const tl = await socApi.getTimeline(incRes[0].id);
        setSelectedTimeline(tl);
      }
    } catch {
      // Keep preview resilient if domain endpoints are unreachable.
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function bootstrap() {
      try {
        const response = await fetch('/api/v1/health');
        if (!response.ok) {
          if (!cancelled) setOffline(true);
          return;
        }
        const payload = (await response.json()) as HealthStatus;
        if (!cancelled) {
          setHealth(payload);
          setOffline(false);
        }
        await refreshData();
      } catch {
        if (!cancelled) setOffline(true);
      }
    }
    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, [refreshData]);

  async function handleRunCorrelation() {
    setErrorMsg(null);
    try {
      const res = await socApi.runCorrelation();
      setBanner(
        `Correlation complete: ${res.suppressed_count} suppressed, ${res.incidents_created} incidents created.`
      );
      await refreshData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Correlation failed.');
    }
  }

  async function handleSelectTimeline(incidentId: string) {
    setErrorMsg(null);
    try {
      const tl = await socApi.getTimeline(incidentId);
      setSelectedTimeline(tl);
      setActiveTab('timelines');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Timeline lookup failed.');
    }
  }

  async function handlePlaybookAction(
    id: string,
    action: 'approve' | 'reject' | 'execute'
  ) {
    setErrorMsg(null);
    try {
      if (action === 'approve') await socApi.approvePlaybook(id, 'SOC Lead');
      else if (action === 'reject') await socApi.rejectPlaybook(id, 'SOC Lead');
      else await socApi.executePlaybook(id, 'SOC Lead');
      setBanner(`Playbook ${action} succeeded.`);
      await refreshData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Playbook action blocked.');
    }
  }

  async function handleVerifyAudit() {
    setErrorMsg(null);
    try {
      const res = await socApi.verifyAuditChain();
      setAuditVerify(res);
      setBanner(
        res.valid
          ? `SHA-256 audit chain verified across ${res.total_entries} entries.`
          : `Audit chain broken at sequence ${res.broken_at_sequence}.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Audit verification failed.');
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-5">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-indigo-600">
              Phase 3 — Self-Hosted Security Operations Workbench
            </p>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
              AI Security Operations &amp; SOC Analyst
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Alert correlation, false-positive suppression, IOC &amp; MITRE enrichment, cited
              incident timelines, and HITL containment playbooks.
            </p>
          </div>
          <div className="flex items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3.5 py-1.5 text-xs font-medium">
            <Activity
              className={`h-3.5 w-3.5 ${
                health?.status === 'ok'
                  ? 'text-emerald-600'
                  : offline
                  ? 'text-amber-600'
                  : 'text-slate-400'
              }`}
            />
            <span>
              {health?.status === 'ok'
                ? `API Healthy (${health.llm_provider})`
                : offline
                ? 'Offline Preview'
                : 'Checking API...'}
            </span>
          </div>
        </div>
        <nav className="mx-auto flex max-w-6xl gap-1 overflow-x-auto px-6">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 border-b-2 px-3.5 py-3 text-sm font-medium whitespace-nowrap transition-colors ${
                  active
                    ? 'border-indigo-600 text-indigo-600'
                    : 'border-transparent text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4" />
                {tab.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 py-8">
        {banner && (
          <div className="flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{banner}</span>
          </div>
        )}
        {errorMsg && (
          <div className="flex items-center gap-2 rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        {activeTab === 'overview' && (
          <section className="space-y-6">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <p className="text-xs font-medium uppercase text-slate-500">Open Incidents</p>
                <p className="mt-2 text-2xl font-bold text-rose-600">
                  {summary?.open_incidents ?? 0}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <p className="text-xs font-medium uppercase text-slate-500">Alerts Telemetry</p>
                <p className="mt-2 text-2xl font-bold text-slate-900">
                  {summary?.total_alerts ?? 0} ({summary?.new_alerts ?? 0} new)
                </p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <p className="text-xs font-medium uppercase text-slate-500">Malicious IOCs</p>
                <p className="mt-2 text-2xl font-bold text-amber-600">
                  {summary?.malicious_iocs ?? 0}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <p className="text-xs font-medium uppercase text-slate-500">
                  Pending Playbooks
                </p>
                <p className="mt-2 text-2xl font-bold text-indigo-600">
                  {summary?.pending_playbooks ?? 0}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => void handleRunCorrelation()}
                className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
              >
                Correlate &amp; Suppress False Positives
              </button>
            </div>
          </section>
        )}

        {activeTab === 'correlation' && (
          <section className="space-y-6">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold">Incidents ({incidents.length})</h2>
              <button
                type="button"
                onClick={() => void handleRunCorrelation()}
                className="rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
              >
                Run Correlation
              </button>
            </div>
            <div className="space-y-3">
              {incidents.map((inc) => (
                <div
                  key={inc.id}
                  className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="font-semibold">{inc.title}</h3>
                      <p className="mt-1 text-xs text-slate-600">{inc.triage_summary}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleSelectTimeline(inc.id)}
                      className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-semibold hover:bg-slate-50"
                    >
                      Inspect Timeline
                    </button>
                  </div>
                </div>
              ))}
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <h3 className="text-sm font-semibold">Alerts ({alerts.length})</h3>
              <ul className="mt-2 space-y-2 text-xs">
                {alerts.map((a) => {
                  const sigmaTags = a.raw_log.match(/\[SIGMA:[^\]]+\]/g) ?? [];
                  return (
                    <li
                      key={a.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-100 p-2"
                    >
                      <span className="flex flex-wrap items-center gap-1.5">
                        <span>
                          <strong>[{a.severity}]</strong> {a.title} ({a.source})
                        </span>
                        {sigmaTags.map((tag) => (
                          <span
                            key={tag}
                            className="rounded bg-amber-100 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-amber-800"
                          >
                            {tag}
                          </span>
                        ))}
                      </span>
                      <span className="font-mono text-slate-500">{a.status}</span>
                    </li>
                  );
                })}
              </ul>
            </div>
          </section>
        )}

        {activeTab === 'enrichment' && (
          <section className="space-y-3">
            <h2 className="text-lg font-semibold">
              Extracted IOCs &amp; MITRE ATT&amp;CK ({iocs.length})
            </h2>
            <div className="grid gap-3 md:grid-cols-2">
              {iocs.map((ioc) => (
                <div key={ioc.id} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                  <div className="flex justify-between">
                    <span className="font-mono text-sm font-semibold">{ioc.value}</span>
                    <span className="rounded bg-rose-100 px-2 py-0.5 text-xs font-semibold text-rose-800">
                      {ioc.reputation}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-600">
                    {ioc.ioc_type.toUpperCase()} · {ioc.intel_source} · {ioc.mitre_technique} (
                    {ioc.mitre_tactic})
                  </p>
                </div>
              ))}
            </div>
          </section>
        )}

        {activeTab === 'timelines' && (
          <section className="space-y-4">
            <h2 className="text-lg font-semibold">Incident Timeline Reconstruction</h2>
            {selectedTimeline ? (
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <h3 className="text-base font-semibold">{selectedTimeline.title}</h3>
                <p className="mt-1 text-sm text-slate-600">{selectedTimeline.executive_summary}</p>
                <div className="mt-4 space-y-2">
                  {selectedTimeline.events.map((ev) => (
                    <div key={ev.alert_id} className="rounded-lg border border-slate-100 p-3 text-xs">
                      <div className="flex justify-between font-semibold">
                        <span>
                          Step {ev.step}: {ev.title} ({ev.source})
                        </span>
                        <span className="font-mono text-slate-500">{ev.event_time}</span>
                      </div>
                      <p className="mt-1 font-mono text-slate-600">{ev.evidence_snippet}</p>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <p className="text-sm text-slate-500">Select an incident to inspect its timeline.</p>
            )}
          </section>
        )}

        {activeTab === 'playbooks' && (
          <section className="space-y-4">
            <h2 className="text-lg font-semibold">
              Advisory Containment Playbooks (HITL Gated)
            </h2>
            {playbooks.map((pb) => (
              <div key={pb.id} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="font-semibold">
                      {pb.action_type} &rarr; <span className="font-mono">{pb.target}</span>
                    </h3>
                    <p className="text-xs text-slate-500">Blast radius: {pb.blast_radius}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="rounded-full bg-slate-100 px-3 py-1 text-xs font-semibold">
                      {pb.status}
                    </span>
                    {pb.status === 'pending' && (
                      <>
                        <button
                          type="button"
                          onClick={() => void handlePlaybookAction(pb.id, 'approve')}
                          className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white"
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => void handlePlaybookAction(pb.id, 'reject')}
                          className="rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white"
                        >
                          Reject
                        </button>
                        <button
                          type="button"
                          onClick={() => void handlePlaybookAction(pb.id, 'execute')}
                          className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100"
                        >
                          Execute
                        </button>
                      </>
                    )}
                    {pb.status === 'approved' && (
                      <button
                        type="button"
                        onClick={() => void handlePlaybookAction(pb.id, 'execute')}
                        className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white"
                      >
                        Execute
                      </button>
                    )}
                  </div>
                </div>
                <pre className="mt-3 overflow-x-auto rounded bg-slate-900 p-3 text-xs text-slate-100">
                  {JSON.stringify(pb.dry_run_diff, null, 2)}
                </pre>
              </div>
            ))}
          </section>
        )}

        {activeTab === 'audit' && (
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold">Immutable SHA-256 Audit Trail</h2>
              <button
                type="button"
                onClick={() => void handleVerifyAudit()}
                className="rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
              >
                Verify Hash Chain
              </button>
            </div>
            {auditVerify && (
              <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                Chain Valid: <strong>{String(auditVerify.valid)}</strong> · Entries:{' '}
                {auditVerify.total_entries}
              </div>
            )}
            <div className="space-y-2">
              {auditLogs.map((entry) => (
                <div key={entry.id} className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                  <div className="flex justify-between font-semibold">
                    <span>
                      #{entry.sequence_num} · {entry.action} ({entry.actor})
                    </span>
                    <span className="font-mono text-slate-500">
                      {entry.entry_hash.slice(0, 16)}...
                    </span>
                  </div>
                  <p className="mt-1 text-slate-600">{entry.summary}</p>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
