import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { switchLocale } from '@/locales';
import { clearAuthSession, setAuthSession } from '@/shared';
import { RightHarnessPanel } from './RightHarnessPanel';

const SAMPLE_INTERRUPT = {
  txn_id: 'tnr_01_inc2041',
  action: 'k8s.rollout_rollback',
  target: 'checkout-api:rev41',
  idempotency_key: 'idem_inc2041_rollback_v41',
  snapshot_id: 'snap_deploy_rev42_0439z',
  observation_window_sec: 180,
};

describe('RightHarnessPanel two-step TNR proposal -> approval -> execute flow (H3-08)', () => {
  beforeEach(async () => {
    clearAuthSession();
    await switchLocale('en', { persist: false });
  });

  afterEach(() => {
    cleanup();
    clearAuthSession();
    vi.restoreAllMocks();
  });

  it('calls /tnr/proposals BEFORE /tnr/approvals and passes proposalId + approvalToken in live mode', async () => {
    setAuthSession({ token: 'proposer-operator-tok', actorRole: 'operator' });

    const callOrder: string[] = [];
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const headers = (init?.headers ?? {}) as Record<string, string>;
        const body = init?.body ? JSON.parse(String(init.body)) : {};

        if (url.endsWith('/api/v1/incidents/INC-2041/tnr/proposals')) {
          callOrder.push('/tnr/proposals');
          expect(headers.Authorization).toBe('Bearer proposer-operator-tok');
          expect(body).toEqual(
            expect.objectContaining({
              txnId: 'tnr_01_inc2041',
              capability: 'k8s.rollout_rollback',
              targetVersion: 'checkout-api:rev41',
            }),
          );
          return new Response(
            JSON.stringify({
              incidentId: 'INC-2041',
              proposalId: 'prop_srv_8842',
              txnId: 'tnr_01_inc2041',
              capability: 'k8s.rollout_rollback',
              targetVersion: 'checkout-api:rev41',
              status: 'pending_approval',
              simulated: false,
            }),
            { status: 201, headers: { 'content-type': 'application/json' } },
          );
        }

        if (url.endsWith('/api/v1/incidents/INC-2041/tnr/approvals')) {
          callOrder.push('/tnr/approvals');
          expect(headers.Authorization).toBe('Bearer independent-reviewer-tok');
          expect(body).toEqual(
            expect.objectContaining({
              proposalId: 'prop_srv_8842',
              txnId: 'tnr_01_inc2041',
              capability: 'k8s.rollout_rollback',
              targetVersion: 'checkout-api:rev41',
            }),
          );
          return new Response(
            JSON.stringify({
              incidentId: 'INC-2041',
              proposalId: 'prop_srv_8842',
              txnId: 'tnr_01_inc2041',
              approvedBy: 'sre-peer',
              approvalToken: 'single-use-approval-token-42',
              simulated: false,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }

        if (url.endsWith('/api/v1/investigations/INC-2041/tnr')) {
          callOrder.push('/tnr');
          expect(headers.Authorization).toBe('Bearer proposer-operator-tok');
          expect(body).toEqual(
            expect.objectContaining({
              dryRun: false,
              txnId: 'tnr_01_inc2041',
              capability: 'k8s.rollout_rollback',
              targetVersion: 'checkout-api:rev41',
              approvalToken: 'single-use-approval-token-42',
            }),
          );
          return new Response(
            JSON.stringify({
              txn_id: 'tnr_01_inc2041',
              state: 'succeeded',
              pre_snapshot_id: 'snap_deploy_rev42_0439z',
              simulated: false,
              incidentMitigated: true,
              approvedBy: 'sre-peer',
              invariant_results: [
                { metric: 'http_5xx_rate', op: '<', threshold: 0.01, observed: 0.001, passed: true },
              ],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }

        return new Response('{}', { status: 404 });
      });

    const user = userEvent.setup();
    render(
      <RightHarnessPanel
        incidentId="INC-2041"
        verdict={{
          summary: 'Pool exhaustion caused 502 spike',
          rootCauseUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
          confidence: 0.94,
          degradedMode: false,
          paveScore: 0.92,
        }}
        toolTrace={[]}
        eventCount={8}
        interrupt={SAMPLE_INTERRUPT}
        dataMode="live"
        onSelectEvidence={vi.fn()}
      />,
    );

    // Step 1: Create proposal via POST /tnr/proposals
    await user.click(screen.getByTestId('tnr-propose-btn'));

    expect(await screen.findByTestId('tnr-proposal-pending')).toBeInTheDocument();
    expect(screen.getByTestId('tnr-proposal-id')).toHaveTextContent('prop_srv_8842');
    expect(callOrder).toEqual(['/tnr/proposals']);

    // Step 2: Provide independent approver token and click Approve & Execute
    await user.type(screen.getByTestId('tnr-approver-token-input'), 'independent-reviewer-tok');
    await user.click(screen.getByTestId('tnr-approve-execute-btn'));

    const feedback = await screen.findByTestId('tnr-decision-feedback');
    expect(feedback).toHaveTextContent('Approved · Watching TNR invariants');
    expect(screen.queryByTestId('tnr-proposal-pending')).not.toBeInTheDocument();
    expect(callOrder).toEqual(['/tnr/proposals', '/tnr/approvals', '/tnr']);
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it('keeps proposal open when approval fails with 403 self-approval forbidden', async () => {
    setAuthSession({ token: 'same-operator-tok', actorRole: 'operator' });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/incidents/INC-2041/tnr/proposals')) {
        return new Response(
          JSON.stringify({
            incidentId: 'INC-2041',
            proposalId: 'prop_self_99',
            txnId: 'tnr_01_inc2041',
            capability: 'k8s.rollout_rollback',
            targetVersion: 'checkout-api:rev41',
            status: 'pending_approval',
            simulated: false,
          }),
          { status: 201, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/incidents/INC-2041/tnr/approvals')) {
        return new Response(
          JSON.stringify({
            detail: { message: 'IM_TNR_SELF_APPROVAL_FORBIDDEN: cannot approve own proposal' },
          }),
          { status: 403, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const user = userEvent.setup();
    render(
      <RightHarnessPanel
        incidentId="INC-2041"
        verdict={null}
        toolTrace={[]}
        eventCount={2}
        interrupt={SAMPLE_INTERRUPT}
        dataMode="live"
        onSelectEvidence={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId('tnr-propose-btn'));
    expect(await screen.findByTestId('tnr-proposal-id')).toHaveTextContent('prop_self_99');

    await user.click(screen.getByTestId('tnr-approve-execute-btn'));
    const errBanner = await screen.findByTestId('tnr-error-banner');
    expect(errBanner).toHaveTextContent('IM_TNR_SELF_APPROVAL_FORBIDDEN');
    // Proposal stays visible so an independent approver can approve without re-proposing
    expect(screen.getByTestId('tnr-proposal-pending')).toBeInTheDocument();
  });

  it('renders reconciliation_required panel and resolves via confirmed_applied', async () => {
    setAuthSession({ token: 'admin-tok', actorRole: 'admin' });

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const body = init?.body ? JSON.parse(String(init.body)) : {};

        if (url.endsWith('/api/v1/incidents/INC-2041/tnr/proposals')) {
          return new Response(
            JSON.stringify({
              incidentId: 'INC-2041',
              proposalId: 'prop_recon_1',
              txnId: 'tnr_01_inc2041',
              capability: 'k8s.rollout_rollback',
              targetVersion: 'checkout-api:rev41',
              status: 'pending_approval',
              simulated: false,
            }),
            { status: 201, headers: { 'content-type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/v1/incidents/INC-2041/tnr/approvals')) {
          return new Response(
            JSON.stringify({
              incidentId: 'INC-2041',
              proposalId: 'prop_recon_1',
              txnId: 'tnr_01_inc2041',
              approvalToken: 'app-tok-recon',
              simulated: false,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/v1/investigations/INC-2041/tnr')) {
          return new Response(
            JSON.stringify({
              txn_id: 'tnr_01_inc2041',
              idempotency_key: 'idem_inc2041_rollback_v41',
              state: 'reconciliation_required',
              simulated: false,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/v1/remediation/tnr/idem_inc2041_rollback_v41/reconcile')) {
          expect(body).toEqual({
            resolution: 'confirmed_applied',
            note: 'Verified checkout-api rev41 healthy in cluster',
          });
          return new Response(
            JSON.stringify({
              txn_id: 'tnr_01_inc2041',
              idempotency_key: 'idem_inc2041_rollback_v41',
              state: 'succeeded',
              reconciledBy: 'admin-alice',
              reconciliationResolution: 'confirmed_applied',
              reconciliationNote: 'Verified checkout-api rev41 healthy in cluster',
              simulated: false,
              incidentMitigated: true,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response('{}', { status: 404 });
      });

    const user = userEvent.setup();
    render(
      <RightHarnessPanel
        incidentId="INC-2041"
        verdict={null}
        toolTrace={[]}
        eventCount={4}
        interrupt={SAMPLE_INTERRUPT}
        dataMode="live"
        onSelectEvidence={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId('tnr-propose-btn'));
    await user.click(await screen.findByTestId('tnr-approve-execute-btn'));

    const panel = await screen.findByTestId('tnr-reconciliation-panel');
    expect(panel).toBeInTheDocument();
    expect(panel).toHaveTextContent('at-most-once guard');
    expect(screen.getByTestId('tnr-reconciliation-key')).toHaveTextContent(
      'idem_inc2041_rollback_v41',
    );
    expect(screen.queryByTestId('tnr-approve-execute-btn')).not.toBeInTheDocument();

    await user.type(
      screen.getByTestId('tnr-reconciliation-note-input'),
      'Verified checkout-api rev41 healthy in cluster',
    );
    await user.click(screen.getByTestId('tnr-reconcile-applied-btn'));

    const feedback = await screen.findByTestId('tnr-decision-feedback');
    expect(feedback).toHaveTextContent('Reconciled · Confirmed applied (succeeded)');
    expect(screen.queryByTestId('tnr-reconciliation-panel')).not.toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });

  it('shows inline 403 error on non-admin reconcile attempt and resolves via confirmed_not_applied', async () => {
    setAuthSession({ token: 'operator-tok', actorRole: 'operator' });

    let reconcileAttempts = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = init?.body ? JSON.parse(String(init.body)) : {};

      if (url.endsWith('/api/v1/incidents/INC-2041/tnr/proposals')) {
        return new Response(
          JSON.stringify({
            incidentId: 'INC-2041',
            proposalId: 'prop_recon_2',
            txnId: 'tnr_01_inc2041',
            capability: 'k8s.rollout_rollback',
            targetVersion: 'checkout-api:rev41',
            status: 'pending_approval',
            simulated: false,
          }),
          { status: 201, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/incidents/INC-2041/tnr/approvals')) {
        return new Response(
          JSON.stringify({
            incidentId: 'INC-2041',
            proposalId: 'prop_recon_2',
            txnId: 'tnr_01_inc2041',
            approvalToken: 'app-tok-recon-2',
            simulated: false,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/investigations/INC-2041/tnr')) {
        return new Response(
          JSON.stringify({
            txn_id: 'tnr_01_inc2041',
            idempotency_key: 'idem_inc2041_rollback_v41',
            state: 'reconciliation_required',
            simulated: false,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/remediation/tnr/idem_inc2041_rollback_v41/reconcile')) {
        reconcileAttempts += 1;
        if (reconcileAttempts === 1) {
          return new Response(
            JSON.stringify({ detail: { message: 'admin role required' } }),
            { status: 403, headers: { 'content-type': 'application/json' } },
          );
        }
        expect(body).toEqual({
          resolution: 'confirmed_not_applied',
          note: 'Still on rev42',
        });
        return new Response(
          JSON.stringify({
            txn_id: 'tnr_01_inc2041',
            idempotency_key: 'idem_inc2041_rollback_v41',
            state: 'rolled_back',
            reconciliationResolution: 'confirmed_not_applied',
            reconciliationNote: 'Still on rev42',
            simulated: false,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const user = userEvent.setup();
    render(
      <RightHarnessPanel
        incidentId="INC-2041"
        verdict={null}
        toolTrace={[]}
        eventCount={4}
        interrupt={SAMPLE_INTERRUPT}
        dataMode="live"
        onSelectEvidence={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId('tnr-propose-btn'));
    await user.click(await screen.findByTestId('tnr-approve-execute-btn'));
    expect(await screen.findByTestId('tnr-reconciliation-panel')).toBeInTheDocument();

    await user.type(screen.getByTestId('tnr-reconciliation-note-input'), 'Still on rev42');
    await user.click(screen.getByTestId('tnr-reconcile-not-applied-btn'));

    const errBanner = await screen.findByTestId('tnr-error-banner');
    expect(errBanner).toHaveTextContent('Admin role required (HTTP 403)');
    expect(screen.getByTestId('tnr-reconciliation-panel')).toBeInTheDocument();

    // Admin retries and resolves as rolled_back
    await user.click(screen.getByTestId('tnr-reconcile-not-applied-btn'));
    const feedback = await screen.findByTestId('tnr-decision-feedback');
    expect(feedback).toHaveTextContent('Reconciled · Confirmed not applied (rolled back)');
    expect(screen.queryByTestId('tnr-reconciliation-panel')).not.toBeInTheDocument();
  });
});
