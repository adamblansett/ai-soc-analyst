import { expect, test, type Page } from '@playwright/test';

interface MockPlaybook {
  id: string;
  incident_id: string;
  action_type: string;
  target: string;
  status: 'pending' | 'approved' | 'rejected' | 'executed';
  blast_radius: string;
  dry_run_diff: Record<string, unknown>;
  rationale: string;
  decided_by: string | null;
}

async function installSocApiMocks(page: Page) {
  let playbook: MockPlaybook = {
    id: 'pb-e2e-1',
    incident_id: 'inc-e2e-1',
    action_type: 'isolate_host',
    target: 'ws-fin-042',
    status: 'pending',
    blast_radius: 'Single endpoint network containment (management & EDR channel preserved)',
    dry_run_diff: {
      control_plane: 'EDR Network Containment',
      target: 'ws-fin-042',
      before: { network_isolation: 'disabled', egress_policy: 'allow_all' },
      after: { network_isolation: 'enabled', egress_policy: 'edr_control_only' },
      dry_run_verified: true,
    },
    rationale: 'Contain ws-fin-042 due to active PowerShell C2 beacon.',
    decided_by: null,
  };

  let auditEntries = [
    {
      id: 'aud-1',
      sequence_num: 1,
      actor: 'system-seed',
      action: 'demo_seeded',
      entity_type: 'workspace',
      entity_id: 'ai-soc-analyst',
      summary: 'Initialized sample SIEM/EDR alerts, suppression rules, IOCs, and playbooks.',
      entry_hash: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    },
    {
      id: 'aud-2',
      sequence_num: 2,
      actor: 'celery-beat',
      action: 'stix_feed_synced',
      entity_type: 'ioc_batch',
      entity_id: 'ioc-batch-1',
      summary: "Synced 3 STIX 2.1 indicators from 'Scheduled TAXII 2.1 Feed'.",
      entry_hash: 'b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1',
    },
  ];

  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();

    if (path === '/api/v1/health') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'ok',
          service: 'ai-soc-analyst',
          app_name: 'AI Security Operations & SOC Analyst',
          version: '1.2.0',
          environment: 'e2e',
          llm_provider: 'mock',
        }),
      });
    }

    if (path === '/api/v1/dashboard/summary') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_alerts: 4,
          new_alerts: 2,
          suppressed_alerts: 1,
          open_incidents: 1,
          malicious_iocs: 3,
          pending_playbooks: playbook.status === 'pending' ? 1 : 0,
          executed_playbooks: playbook.status === 'executed' ? 1 : 0,
        }),
      });
    }

    if (path === '/api/v1/alerts') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'alert-e2e-1',
            source: 'crowdstrike-edr',
            event_time: '2026-12-27T14:09:30Z',
            title: 'Encoded PowerShell C2 beacon to external domain',
            severity: 'critical',
            host: 'ws-fin-042',
            username: 'j.miller@acme.example',
            src_ip: '185.220.101.45',
            raw_log:
              'powershell.exe -EncodedCommand SQBFAFgA c2-drop.evil-infra.xyz [SIGMA:SIGMA-001 T1059.001] [SIGMA:SIGMA-004 T1041]',
            status: 'correlated',
            suppressed_by: null,
            incident_id: 'inc-e2e-1',
          },
          {
            id: 'alert-e2e-2',
            source: 'cloudtrail',
            event_time: '2026-12-27T14:22:00Z',
            title: 'Brute force IAM console login spike',
            severity: 'high',
            host: 'aws-prod-iam',
            username: 'svc-deploy',
            src_ip: '45.155.205.91',
            raw_log: '42 failed login attempts against IAM role svc-deploy [SIGMA:SIGMA-002 T1110]',
            status: 'new',
            suppressed_by: null,
            incident_id: null,
          },
        ]),
      });
    }

    if (path === '/api/v1/incidents') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'inc-e2e-1',
            title: 'Correlated Case: IdP Impossible Travel & Encoded PowerShell C2 (+1)',
            severity: 'critical',
            status: 'open',
            primary_host: 'ws-fin-042',
            primary_user: 'j.miller@acme.example',
            primary_ip: '185.220.101.45',
            alert_count: 2,
            triage_summary: 'Active C2 beacon; host isolation proposed pending analyst approval.',
            confidence: 0.94,
          },
        ]),
      });
    }

    if (path === '/api/v1/incidents/inc-e2e-1/timeline') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          incident_id: 'inc-e2e-1',
          title: 'Correlated Case: IdP Impossible Travel & Encoded PowerShell C2 (+1)',
          severity: 'critical',
          executive_summary: 'Verified multi-stage IdP + PowerShell C2 attack chain.',
          entity_pivots: ['host:ws-fin-042', 'ip:185.220.101.45'],
          mitre_techniques: [],
          events: [
            {
              step: 1,
              event_time: '2026-12-27T14:02:00Z',
              source: 'okta-idp',
              alert_id: 'alert-e2e-0',
              title: 'Impossible travel & MFA fatigue alert',
              severity: 'high',
              entities: ['host:ws-fin-042'],
              evidence_snippet: 'IdP login from 185.220.101.45',
            },
          ],
        }),
      });
    }

    if (path === '/api/v1/correlation/run' && method === 'POST') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          suppressed_count: 1,
          correlated_alerts: 2,
          incidents_created: 1,
          incidents: [],
        }),
      });
    }

    if (path === '/api/v1/enrichment/iocs') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'ioc-e2e-1',
            incident_id: 'inc-e2e-1',
            ioc_type: 'ip',
            value: '185.220.101.45',
            reputation: 'malicious',
            confidence: 0.96,
            intel_source: 'Tor/C2 Exit Feed',
            mitre_tactic: 'Exfiltration',
            mitre_technique: 'T1041',
            notes: 'Observed in IdP login and EDR C2 beacon.',
          },
          {
            id: 'ioc-e2e-2',
            incident_id: 'inc-e2e-1',
            ioc_type: 'domain',
            value: 'c2-drop.evil-infra.xyz',
            reputation: 'malicious',
            confidence: 0.98,
            intel_source: 'ThreatFox C2 Cache',
            mitre_tactic: 'Execution',
            mitre_technique: 'T1059',
            notes: 'Outbound PowerShell stage-2 beacon host.',
          },
        ]),
      });
    }

    if (path === '/api/v1/playbooks' && method === 'GET') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([playbook]),
      });
    }

    if (path === `/api/v1/playbooks/${playbook.id}/approve` && method === 'POST') {
      playbook = { ...playbook, status: 'approved', decided_by: 'SOC Lead' };
      auditEntries = [
        {
          id: 'aud-3',
          sequence_num: auditEntries.length + 1,
          actor: 'SOC Lead',
          action: 'playbook_approved',
          entity_type: 'containment_playbook',
          entity_id: playbook.id,
          summary: "Analyst approved isolate_host on 'ws-fin-042'.",
          entry_hash: 'c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2',
        },
        ...auditEntries,
      ];
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(playbook),
      });
    }

    if (path === `/api/v1/playbooks/${playbook.id}/execute` && method === 'POST') {
      if (playbook.status !== 'approved') {
        return route.fulfill({
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({
            detail: `HITL approval required before executing playbook (current status: '${playbook.status}').`,
          }),
        });
      }
      playbook = { ...playbook, status: 'executed' };
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(playbook),
      });
    }

    if (path === '/api/v1/audit') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(auditEntries),
      });
    }

    if (path === '/api/v1/audit/verify') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          valid: true,
          total_entries: auditEntries.length,
          latest_hash: auditEntries[0].entry_hash,
          broken_at_sequence: null,
        }),
      });
    }

    return route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify([]),
    });
  });
}

test.describe('AI SOC Analyst E2E Workbench', () => {
  test('renders SOC dashboard KPIs and healthy API status', async ({ page }) => {
    await installSocApiMocks(page);
    await page.goto('/');

    await expect(
      page.getByRole('heading', { name: 'AI Security Operations & SOC Analyst' })
    ).toBeVisible();
    await expect(page.getByText('API Healthy (mock)')).toBeVisible();
    await expect(page.getByText('Open Incidents')).toBeVisible();
    await expect(page.getByText('4 (2 new)')).toBeVisible();
    await expect(page.getByText('Malicious IOCs')).toBeVisible();
    await expect(page.getByText('Pending Playbooks')).toBeVisible();
  });

  test('triages SIEM/Sigma alerts, runs correlation, and inspects IOC & MITRE enrichment', async ({
    page,
  }) => {
    await installSocApiMocks(page);
    await page.goto('/');

    await page.getByRole('button', { name: /Alerts & Correlation/i }).click();
    await expect(page.getByText('[SIGMA:SIGMA-001 T1059.001]')).toBeVisible();
    await expect(page.getByText('[SIGMA:SIGMA-002 T1110]')).toBeVisible();

    await page.getByRole('button', { name: 'Run Correlation' }).click();
    await expect(
      page.getByText('Correlation complete: 1 suppressed, 1 incidents created.')
    ).toBeVisible();

    await page.getByRole('button', { name: /IOC & MITRE Enrichment/i }).click();
    await expect(page.getByText('185.220.101.45')).toBeVisible();
    await expect(page.getByText('c2-drop.evil-infra.xyz')).toBeVisible();
    await expect(page.getByText(/T1041 \(Exfiltration\)/)).toBeVisible();
  });

  test('enforces HTTP 409 HITL containment approval gate before execution', async ({ page }) => {
    await installSocApiMocks(page);
    await page.goto('/');

    await page.getByRole('button', { name: /Containment Playbooks/i }).click();
    await expect(page.getByText('ws-fin-042', { exact: true })).toBeVisible();

    // Attempt to execute before HITL approval -> blocked with HTTP 409
    await page.getByRole('button', { name: 'Execute' }).click();
    await expect(
      page.getByText(
        "HITL approval required before executing playbook (current status: 'pending')."
      )
    ).toBeVisible();

    // Approve first, then execute succeeds
    await page.getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByText('Playbook approve succeeded.')).toBeVisible();
    await expect(page.getByText('approved', { exact: true })).toBeVisible();

    await page.getByRole('button', { name: 'Execute' }).click();
    await expect(page.getByText('Playbook execute succeeded.')).toBeVisible();
    await expect(page.getByText('executed', { exact: true })).toBeVisible();
  });

  test('verifies immutable SHA-256 audit chain integrity', async ({ page }) => {
    await installSocApiMocks(page);
    await page.goto('/');

    await page.getByRole('button', { name: /Audit Trail/i }).click();
    await expect(page.getByText(/stix_feed_synced \(celery-beat\)/)).toBeVisible();

    await page.getByRole('button', { name: 'Verify Hash Chain' }).click();
    await expect(
      page.getByText('SHA-256 audit chain verified across 2 entries.')
    ).toBeVisible();
    await expect(page.getByText(/Chain Valid:\s*true/)).toBeVisible();
  });
});
