import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

function createMockFetch() {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const jsonResp = (data: unknown) => ({
      ok: true,
      status: 200,
      json: async () => data,
    });

    if (url.endsWith('/api/v1/health')) {
      return jsonResp({
        status: 'ok',
        service: 'ai-soc-analyst',
        app_name: 'AI Security Operations & SOC Analyst',
        version: '0.1.0',
        environment: 'test',
        llm_provider: 'mock',
      });
    }
    if (url.endsWith('/api/v1/dashboard/summary')) {
      return jsonResp({
        total_alerts: 4,
        new_alerts: 2,
        suppressed_alerts: 0,
        open_incidents: 1,
        malicious_iocs: 2,
        pending_playbooks: 1,
        executed_playbooks: 0,
      });
    }
    if (url.endsWith('/api/v1/incidents')) {
      return jsonResp([
        {
          id: 'inc-1',
          title: 'Correlated Case: IdP Impossible Travel & Encoded PowerShell C2 (+1)',
          severity: 'critical',
          status: 'open',
          primary_host: 'ws-fin-042',
          primary_user: 'j.miller@acme.example',
          primary_ip: '185.220.101.45',
          alert_count: 2,
          triage_summary: 'Outbound C2 beacon detected.',
          confidence: 0.92,
        },
      ]);
    }
    if (url.endsWith('/api/v1/incidents/inc-1/timeline')) {
      return jsonResp({
        incident_id: 'inc-1',
        title: 'Correlated Case: IdP Impossible Travel & Encoded PowerShell C2 (+1)',
        severity: 'critical',
        executive_summary: 'Verified multi-stage attack.',
        entity_pivots: ['host:ws-fin-042'],
        mitre_techniques: [],
        events: [
          {
            step: 1,
            event_time: '2026-12-05T14:02:00Z',
            source: 'okta-idp',
            alert_id: 'a-1',
            title: 'Impossible travel & MFA fatigue alert',
            severity: 'high',
            entities: ['host:ws-fin-042'],
            evidence_snippet: 'IdP login from 185.220.101.45',
          },
        ],
      });
    }
    if (url.endsWith('/api/v1/playbooks')) {
      return jsonResp([
        {
          id: 'pb-1',
          incident_id: 'inc-1',
          action_type: 'isolate_host',
          target: 'ws-fin-042',
          status: 'pending',
          blast_radius: 'Single endpoint containment',
          dry_run_diff: { before: { isolation: false }, after: { isolation: true } },
          rationale: 'Active C2',
          decided_by: null,
        },
      ]);
    }
    if (url.endsWith('/api/v1/audit/verify')) {
      return jsonResp({ valid: true, total_entries: 1, latest_hash: 'abc', broken_at_sequence: null });
    }
    return jsonResp([]);
  });
}

describe('AI Security Operations & SOC Analyst workbench', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders live API health, SOC metrics, containment playbooks, and audit verify', async () => {
    const mockFetch = createMockFetch();
    vi.stubGlobal('fetch', mockFetch);
    const user = userEvent.setup();

    render(<App />);

    expect(
      screen.getByRole('heading', { name: 'AI Security Operations & SOC Analyst' })
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText(/API Healthy \(mock\)/i)).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /Containment Playbooks/i }));
    expect(await screen.findByText('ws-fin-042')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Audit Trail/i }));
    await user.click(screen.getByRole('button', { name: /Verify Hash Chain/i }));
    expect(await screen.findByText(/SHA-256 audit chain verified/i)).toBeInTheDocument();
  });
});
