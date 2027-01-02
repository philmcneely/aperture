import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { ReactNode } from 'react';
import axe from 'axe-core';
import { Cases, Indicators, Rules } from './pages.js';
import { Findings } from './App.js';
import { api } from './api.js';
import { previewCrossAgent } from './caseLineage.js';
import type {
  CaseDetail, CaseEvent, CaseRow, IndicatorRow, RuleBundleMeta, RuleCatalogResponse, RuleDryRunResult,
} from './api.js';

const viewer = { email: 'viewer@example.com', role: 'viewer' };
const analyst = { email: 'analyst@example.com', role: 'analyst' };
const admin = { email: 'admin@example.com', role: 'admin' };

const caseRow: CaseRow = {
  id: 'case-20261220-a11y',
  title: 'Suspicious shell chain',
  description: 'Review redacted command trail',
  status: 'open',
  ownerEmail: 'viewer@example.com',
  createdBy: 'analyst@example.com',
  scope: { sessionIds: ['sess_a', 'sess_b'] },
  sessionCount: 2,
  eventCount: 2,
  findingCount: 1,
  indicatorCount: 1,
  source: 'server',
  exportCount: 0,
  lastExportedAt: null,
  createdAt: '2026-12-20T10:00:00.000Z',
  updatedAt: '2026-12-20T10:05:00.000Z',
};

const indicatorRow: IndicatorRow = {
  id: 'ind-a11y-1',
  type: 'domain',
  value: 'example[.]com',
  machineId: 'm_a11y',
  ownerEmail: 'viewer@example.com',
  count: 2,
  firstSeenAt: '2026-12-20T10:00:01.000Z',
  lastSeenAt: '2026-12-20T10:00:02.000Z',
  samplePivots: [{ eventId: 'evt_1', sessionId: 'sess_a', agentId: 'claude-code:main', machineId: 'm_a11y' }],
};

const caseEvents: CaseEvent[] = [
  {
    id: 'evt_1', sessionId: 'sess_a', ts: '2026-12-20T10:00:01.000Z', toolName: 'Bash', kind: 'bash',
    toolClass: 'write', input: 'curl https://example.com/path', targetHost: 'example.com', targetPath: null,
    eventType: 'command.exec', toolCallId: 'call_1', subAgentId: null, decision: null, exitCode: 0,
    durationMs: 120, sourcePath: '/tmp/session.jsonl', sourceRecordIndex: 1, sourceRecordSha256: null,
    userEmail: 'viewer@example.com', machineId: 'm_a11y', agentId: 'claude-code:main',
  },
  {
    id: 'evt_2', sessionId: 'sess_b', ts: '2026-12-20T10:00:02.000Z', toolName: 'Bash', kind: 'bash',
    toolClass: 'write', input: '8.8.8.8 status', targetHost: null, targetPath: null,
    eventType: 'permission.denied', toolCallId: 'call_2', subAgentId: 'worker', decision: 'deny', exitCode: null,
    durationMs: null, sourcePath: null, sourceRecordIndex: null, sourceRecordSha256: null,
    userEmail: 'viewer@example.com', machineId: 'm_a11y', agentId: 'claude-code:main',
  },
];

const caseDetail: CaseDetail = {
  case: caseRow,
  sessionTree: [
    {
      sessionId: 'sess_a', externalSessionId: 'main-session', toolSlug: 'claude-code',
      agentId: 'claude-code:main', userEmail: 'viewer@example.com', machineId: 'm_a11y',
      hostname: 'host-a11y', startedAt: '2026-12-20T10:00:00.000Z', endedAt: '2026-12-20T10:00:10.000Z',
      repoRemote: null, gitBranch: 'main', parentSessionId: null, sessionTreeId: 'tree_1',
      subAgentId: 'main', tags: [], actionCount: 1,
    },
    {
      sessionId: 'sess_b', externalSessionId: 'child-session', toolSlug: 'claude-code',
      agentId: 'claude-code:main', userEmail: 'viewer@example.com', machineId: 'm_a11y',
      hostname: 'host-a11y', startedAt: '2026-12-20T10:00:03.000Z', endedAt: '2026-12-20T10:00:08.000Z',
      repoRemote: null, gitBranch: 'main', parentSessionId: 'sess_a', sessionTreeId: 'tree_1',
      subAgentId: 'worker', tags: [], actionCount: 1,
    },
  ],
  findings: [{
    id: 'finding_1', rule: 'rule_fixture', severity: 'high', status: 'open',
    title: 'Suspicious command', machineId: 'm_a11y', agentId: 'claude-code:main',
    ownerEmail: 'viewer@example.com', occurrenceCount: 1,
    firstSeenAt: '2026-12-20T10:00:01.000Z', lastSeenAt: '2026-12-20T10:00:01.000Z',
    evidence: { redacted: true },
  }],
  indicators: [indicatorRow],
};

function bundle(overrides: Partial<RuleBundleMeta> & Pick<RuleBundleMeta, 'id' | 'generation' | 'status'>): RuleBundleMeta {
  return {
    format: 'aperture-rule-bundle-v1',
    createdAt: '2026-12-20T10:00:00.000Z',
    uploadedAt: '2026-12-20T10:01:00.000Z',
    uploadedBy: 'admin@example.com',
    ruleCount: 2,
    enabledCount: 2,
    enforceCount: 1,
    digest: 'a'.repeat(64),
    signature: 'sig',
    note: '',
    rollbackOf: null,
    activatedAt: null,
    activatedBy: null,
    ...overrides,
  };
}

const activeBundle = bundle({
  id: 'bundle_active', generation: 2, status: 'active', note: 'wave 2',
  activatedAt: '2026-12-20T10:02:00.000Z', activatedBy: 'admin@example.com',
});
const stagedBundle = bundle({ id: 'bundle_staged', generation: 3, status: 'staged', note: 'pending rollout' });
const supersededBundle = bundle({ id: 'bundle_old', generation: 1, status: 'superseded', note: 'wave 1' });

const catalog: RuleCatalogResponse = {
  active: activeBundle,
  activeRules: [],
  bundles: [stagedBundle, activeBundle, supersededBundle],
  summary: { totalBundles: 3, staged: 1, activeGeneration: 2, signingConfigured: true },
};

const dryRunResult: RuleDryRunResult = {
  valid: true,
  bundleId: activeBundle.id,
  sample: {
    eventsScanned: 2, sessionsScanned: 1, windowStart: '2026-12-20T10:00:01.000Z',
    windowEnd: '2026-12-20T10:00:02.000Z', sampleLimit: 2000, matchesTruncated: false, filters: {},
  },
  summary: {
    ruleCount: 2, enabledCount: 2, evaluatedCount: 2, enforceCount: 1,
    totalMatches: 1, falsePositive: 0, truePositive: 0, unreviewed: 1,
  },
  rules: [{
    ruleId: 'acme.test', ruleVersion: '1.0', severity: 'high', enforce: false,
    matches: 1, sessions: 1, falsePositive: 0, truePositive: 0, unreviewed: 1,
  }],
  matches: [{
    ruleId: 'acme.test', ruleVersion: '1.0', severity: 'high', enforce: false,
    eventId: 'evt_1', eventIds: ['evt_1'], sessionId: 'sess_a', machineId: 'm_a11y',
    agentId: 'claude-code:main', userEmail: 'viewer@example.com', ts: '2026-12-20T10:00:01.000Z',
    toolName: 'Bash', toolClass: 'write', eventType: 'command.exec', targetHost: 'example.com',
    targetPath: null, inputPreview: 'curl https://example.com/path', sourcePath: null,
    sourceRecordIndex: null, label: null, note: null, reviewedBy: null, reviewedAt: null,
  }],
  enforcementProjection: {
    mode: 'observe-dry-run', enforceEnabledRules: 1, enforceRuleMatches: 0,
    note: 'Observe-only dry-run; nothing is enforced or persisted.',
  },
};

function renderPage(ui: ReactNode) {
  return render(<main id="main-content">{ui}</main>);
}

async function expectNoAxeViolations(): Promise<void> {
  const results = await axe.run(document);
  const violations = results.violations.map(
    (v) => `${v.id} (${v.impact ?? 'unknown'}): ${v.help} — ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`,
  );
  expect(violations).toEqual([]);
}

describe('dashboard pages', () => {
  it('explains the matched events and keeps older evidence readable', async () => {
    const read = 'evt_' + 'a'.repeat(32);
    const fetch = 'evt_' + 'b'.repeat(32);
    const write = 'evt_' + 'c'.repeat(32);
    const base = {
      severity: 'high' as const, status: 'open', machineId: null, agentId: null, ownerEmail: null,
      occurrenceCount: 1, firstSeenAt: caseRow.createdAt, lastSeenAt: caseRow.updatedAt,
    };
    vi.spyOn(api, 'findings').mockResolvedValue({ findings: [
      { ...base, id: 'f1', title: 'Three signals', rule: 'trifecta_session', evidence: {
        matchedEvents: { private_data_reach: read, untrusted_content: fetch, egress_path: fetch },
      } },
      { ...base, id: 'f2', title: 'Sequence', rule: 'injection_sequence', evidence: {
        matchedEvents: { untrusted_content: fetch, followup: write }, input: 'redacted input',
      } },
      { ...base, id: 'f3', title: 'Legacy', rule: 'injection_sequence', evidence: { followupTool: 'Bash' } },
      { ...base, id: 'f4', title: 'Incomplete', rule: 'injection_sequence', evidence: {
        matchedEvents: { untrusted_content: fetch, followup: 'invalid' },
      } },
    ] });
    renderPage(<Findings />);
    fireEvent.click(await screen.findByRole('button', { name: 'Three signals' }));
    expect(screen.getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      `Possible access to private data · ${read}`, `Potential exposure to untrusted content · ${fetch}`,
      `Possible outbound connection · ${fetch}`,
    ]);
    await expectNoAxeViolations();
    fireEvent.click(screen.getByText('close'));
    fireEvent.click(screen.getByRole('button', { name: 'Sequence' }));
    expect(screen.getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      `Potential exposure to untrusted content · ${fetch}`, `Follow-up action · ${write}`,
    ]);
    fireEvent.click(screen.getByText('close'));
    fireEvent.click(screen.getByRole('button', { name: 'Legacy' }));
    expect(screen.queryByText('Why this matched')).toBeNull();
    expect(screen.getByText(/Bash/)).toBeTruthy();
    fireEvent.click(screen.getByText('close'));
    fireEvent.click(screen.getByRole('button', { name: 'Incomplete' }));
    expect(screen.queryByText('Why this matched')).toBeNull();
  });

  it('cases page: viewer sees the scoped list without create controls and passes axe', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(viewer);
    vi.spyOn(api, 'cases').mockResolvedValue({ cases: [caseRow] });
    renderPage(<Cases />);
    await screen.findByRole('button', { name: 'Suspicious shell chain' });
    expect(screen.getByText('viewer@example.com')).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'New case' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'create case' })).toBeNull();
    await expectNoAxeViolations();
  });

  it('cases page: analyst gets the create form and investigation view, both axe-clean', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(analyst);
    vi.spyOn(api, 'cases').mockResolvedValue({ cases: [caseRow] });
    vi.spyOn(api, 'caseDetail').mockResolvedValue(caseDetail);
    vi.spyOn(api, 'caseEvents').mockResolvedValue({ events: caseEvents });
    renderPage(<Cases />);
    const titleButton = await screen.findByRole('button', { name: 'Suspicious shell chain' });
    expect(screen.getByRole('heading', { name: 'New case' })).toBeTruthy();
    expect(screen.getByLabelText(/title/)).toBeTruthy();
    await expectNoAxeViolations();
    fireEvent.click(titleButton);
    await screen.findByRole('heading', { level: 1, name: /Suspicious shell chain/ });
    const child = within(await screen.findByRole('row', { name: /permission.denied/ }));
    expect(child.getByText('claude-code:main · worker')).toBeTruthy();
    expect(child.getByText('evt_2')).toBeTruthy();
    expect(child.getByRole('link', { name: 'child-session' }).getAttribute('href')).toBe('#case-sess_b');
    const parent = child.getByRole('link', { name: 'main-session' });
    expect(document.querySelector(parent.getAttribute('href')!)?.textContent).toContain('main-session');
    const root = within(screen.getByRole('row', { name: /command.exec/ }));
    expect(root.getByText('claude-code:main')).toBeTruthy();
    expect(root.getAllByRole('link')).toHaveLength(1);
    await expectNoAxeViolations();
  });

  it('keeps cyclic and missing parents visible without inferring links from a shared tree', async () => {
    const [root, child] = caseDetail.sessionTree;
    const orphan = { ...child!, sessionId: 'sess_c', externalSessionId: 'orphan', parentSessionId: 'outside-case' };
    vi.spyOn(api, 'me').mockResolvedValue(viewer);
    vi.spyOn(api, 'cases').mockResolvedValue({ cases: [caseRow] });
    vi.spyOn(api, 'caseDetail').mockResolvedValue({
      ...caseDetail, sessionTree: [{ ...root!, parentSessionId: 'sess_b' }, child!, orphan],
    });
    const events = vi.spyOn(api, 'caseEvents').mockResolvedValue({
      events: [{ ...caseEvents[0]!, machineId: 'other' }, caseEvents[1]!],
    });
    renderPage(<Cases />);
    fireEvent.click(await screen.findByRole('button', { name: caseRow.title }));
    const tree = within(await screen.findByRole('table', { name: 'Session tree' }));
    expect(tree.getAllByRole('row')).toHaveLength(4);
    expect(tree.getAllByText('Parent cycle')).toHaveLength(2);
    expect(tree.getByText('Parent unavailable')).toBeTruthy();
    const event = within(await screen.findByRole('row', { name: /permission.denied/ }));
    expect(event.getByText('Parent cycle')).toBeTruthy();
    expect(event.getAllByRole('link')).toHaveLength(1);
    const unmatched = within(screen.getByRole('row', { name: /command.exec/ }));
    expect(unmatched.queryByRole('link')).toBeNull();
    expect(unmatched.getByText(/Session unavailable · sess_a/)).toBeTruthy();
    expect(screen.queryByText(/outside-case/)).toBeNull();
    expect(events).toHaveBeenCalledTimes(1);
  });

  it('opens the exact case event without losing the timeline or duplicating a later page', async () => {
    const fetch = { ...caseEvents[0]!, id: 'evt_' + 'a'.repeat(32) };
    const write = { ...fetch, id: 'evt_' + 'b'.repeat(32), eventType: 'file.write' };
    const matchedEvents = { untrusted_content: fetch.id, followup: write.id };
    const finding = { ...caseDetail.findings[0]!, rule: 'injection_sequence' };
    vi.spyOn(api, 'me').mockResolvedValue(viewer);
    vi.spyOn(api, 'cases').mockResolvedValue({ cases: [caseRow] });
    vi.spyOn(api, 'caseDetail').mockResolvedValue({ ...caseDetail, findings: [
      { ...finding, evidence: { sessionId: fetch.sessionId, matchedEvents } },
      { ...finding, id: 'other', title: 'Other session', evidence: { sessionId: 'outside', matchedEvents } },
    ] });
    const events = vi.spyOn(api, 'caseEvents')
      .mockResolvedValueOnce({ events: [write], nextCursor: 'next' })
      .mockResolvedValueOnce({ events: [{ ...fetch, sessionId: 'sess_b' }] })
      .mockResolvedValueOnce({ events: [fetch] })
      .mockResolvedValueOnce({ events: [fetch] });
    renderPage(<Cases />);
    fireEvent.click(await screen.findByRole('button', { name: caseRow.title }));
    await screen.findByText(write.id);
    const outside = within(screen.getByRole('row', { name: /Other session/ }));
    expect(outside.queryByRole('button')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Follow-up action/ }));
    expect(document.activeElement).toBe(screen.getByText(write.id).closest('tr'));
    expect(events).toHaveBeenCalledTimes(1);
    const openFetch = screen.getByRole('button', { name: /untrusted content/ });
    openFetch.focus();
    fireEvent.click(openFetch);
    expect(events).toHaveBeenLastCalledWith(caseRow.id, 1, undefined, fetch.sessionId, fetch.id);
    await screen.findByText('Cited event unavailable.');
    expect(document.activeElement).toBe(openFetch);
    expect(screen.queryByText(fetch.id)).toBeNull();
    fireEvent.click(openFetch);
    const cited = await screen.findByText(fetch.id);
    expect(document.activeElement).toBe(cited.closest('tr'));
    fireEvent.click(screen.getByRole('button', { name: 'Load more events' }));
    await waitFor(() => expect(screen.queryByText('Load more events')).toBeNull());
    expect(events).toHaveBeenLastCalledWith(caseRow.id, 200, 'next');
    expect(screen.getAllByText(fetch.id)).toHaveLength(1);
    await expectNoAxeViolations();
  });

  it('indicators page: renders indicators and pivots with labeled filters and passes axe', async () => {
    const indicatorsSpy = vi.spyOn(api, 'indicators').mockResolvedValue({ indicators: [indicatorRow] });
    renderPage(<Indicators />);
    await screen.findByText('example[.]com');
    expect(screen.getByLabelText('type')).toBeTruthy();
    expect(screen.getByLabelText('value contains')).toBeTruthy();
    expect(indicatorsSpy).toHaveBeenCalledWith(200, undefined, {});
    await expectNoAxeViolations();
  });

  it('rules page: viewer gets an access-required state, no catalog fetch or controls, and passes axe', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(viewer);
    const catalogSpy = vi.spyOn(api, 'rulesCatalog').mockRejectedValue(new Error('viewer must not fetch catalog'));
    renderPage(<Rules />);
    await screen.findByText('Rule catalog management requires analyst or admin access.');
    expect(catalogSpy).not.toHaveBeenCalled();
    expect(screen.queryByRole('textbox', { name: 'Signed rule bundle JSON' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'validate' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'upload & stage' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'rollout' })).toBeNull();
    expect(screen.queryByRole('button', { name: /rollback/ })).toBeNull();
    await expectNoAxeViolations();
  });

  it('rules page: analyst can validate/preview/dry-run but not stage/rollout/rollback, and passes axe', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(analyst);
    vi.spyOn(api, 'rulesCatalog').mockResolvedValue(catalog);
    const dryRunSpy = vi.spyOn(api, 'dryRunRuleCatalog').mockResolvedValue(dryRunResult);
    renderPage(<Rules />);
    await screen.findAllByRole('button', { name: 'preview' });
    expect(screen.getByRole('button', { name: 'validate' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'preview current events' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'run historical dry-run' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'upload & stage' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'rollout' })).toBeNull();
    expect(screen.queryByRole('button', { name: /rollback/ })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'run historical dry-run' }));
    await screen.findByRole('heading', { name: /Matches for review/ });
    expect(dryRunSpy).toHaveBeenCalledWith(expect.objectContaining({ bundleId: activeBundle.id }));
    expect(screen.getByRole('button', { name: 'false positive' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'true positive' })).toBeTruthy();
    await expectNoAxeViolations();
  });

  it('rules page: admin gets stage/rollout/rollback controls and passes axe', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(admin);
    vi.spyOn(api, 'rulesCatalog').mockResolvedValue(catalog);
    vi.spyOn(api, 'dryRunRuleCatalog').mockResolvedValue(dryRunResult);
    renderPage(<Rules />);
    await screen.findByRole('button', { name: 'rollout' });
    expect(screen.getByRole('button', { name: 'upload & stage' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'rollback to previous generation' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'run historical dry-run' }));
    await screen.findByRole('heading', { name: /Matches for review/ });
    await expectNoAxeViolations();
  });
});

describe('cross-agent case preview', () => {
  const [root, worker] = caseDetail.sessionTree;
  const fetch: CaseEvent = {
    ...caseEvents[0]!, eventType: 'network.indicator', toolClass: 'read', riskSignals: ['untrusted_content'],
  };
  const write: CaseEvent = {
    ...caseEvents[1]!, eventType: 'command.exec', ts: '2026-12-20T10:02:01.000Z', decision: null,
  };
  const result = { ...write, id: 'evt_3', eventType: 'command.result', exitCode: 0 };
  const preview = (events: CaseEvent[], tree = caseDetail.sessionTree) => previewCrossAgent(tree, events, 5);

  it('pairs a direct child once by event time and keeps outcomes scoped to the call', () => {
    const matches = preview([result, write, fetch, write, fetch]);
    expect(matches).toMatchObject([{ parent: fetch, child: write, elapsedMs: 120000, outcome: 'Exit 0' }]);
    expect(preview([fetch, write, { ...result, toolCallId: 'other' }])[0]?.outcome).toBe('Outcome unknown');
    expect(preview([fetch, { ...write, decision: 'allow' }])[0]?.outcome).toBe('Outcome unknown');
    expect(preview([fetch, { ...write, exitCode: 1 }])[0]?.outcome).toBe('Exit 1');
    expect(preview([fetch, caseEvents[1]!])[0]?.outcome).toBe('Denied attempt');
    const denied = { ...write, id: 'evt_4', eventType: 'permission.denied' };
    expect(preview([fetch, write, denied, result])).toMatchObject([{ outcome: 'Denied attempt', outcomeId: denied.id }]);
    expect(preview([fetch, result])).toEqual([]);
  });

  it('chooses the nearest distinct actor and skips tied or unsuccessful parent signals', () => {
    const other = { ...fetch, id: 'evt_4', toolCallId: 'other' };
    expect(preview([fetch, other, write])).toEqual([]);
    const later = { ...other, ts: '2026-12-20T10:01:01Z' };
    expect(preview([fetch, later, write])[0]?.parent.id).toBe(later.id);
    expect(preview([fetch, { ...later, subAgentId: write.subAgentId }, write])[0]?.parent.id).toBe(fetch.id);
    const failed = { ...fetch, id: 'evt_5', eventType: 'tool.result', exitCode: 1 };
    expect(preview([fetch, failed, write])).toEqual([]);
    expect(preview([fetch, { ...failed, eventType: 'permission.requested', decision: 'hold', exitCode: null }, write])).toEqual([]);
  });

  it('rejects ambiguous order, unreported workers, missing links, cycles and mismatched attribution', () => {
    for (const change of [
      { ts: fetch.ts }, { ts: caseRow.createdAt }, { ts: '2026-12-20T10:05:02Z' },
      { subAgentId: null }, { machineId: 'other' }, { userEmail: 'other@example.com' },
    ]) expect(preview([fetch, { ...write, ...change }])).toEqual([]);
    expect(preview([{ ...fetch, decision: 'deny' }, write])).toEqual([]);
    expect(preview([fetch, write], [root!, { ...worker!, parentSessionId: null }])).toEqual([]);
    expect(preview([fetch, write], [{ ...root!, parentSessionId: write.sessionId }, worker!])).toEqual([]);
    expect(preview([fetch, write], [worker!])).toEqual([]);
    expect(preview([...Array<CaseEvent>(500).fill(write), fetch])).toEqual([]);
  });

  it('runs only on request, marks incomplete coverage and adjusts the window locally', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(viewer);
    vi.spyOn(api, 'cases').mockResolvedValue({ cases: [caseRow] });
    vi.spyOn(api, 'caseDetail').mockResolvedValue(caseDetail);
    const events = vi.spyOn(api, 'caseEvents').mockResolvedValueOnce({ events: [] })
      .mockResolvedValue({ events: [result, write, fetch], nextCursor: 'more' });
    renderPage(<Cases />);
    fireEvent.click(await screen.findByRole('button', { name: caseRow.title }));
    const start = await screen.findByRole('button', { name: 'Preview cross-agent activity' });
    expect(events).toHaveBeenCalledTimes(1);
    fireEvent.click(start);
    const match = within(await screen.findByRole('row', { name: /Exit 0/ }));
    for (const value of ['sess_a', 'sess_b', 'evt_1', 'evt_2', '120 s']) expect(match.getByText(value)).toBeTruthy();
    expect(events).toHaveBeenLastCalledWith(caseRow.id, 500);
    expect(screen.getByText(/Incomplete coverage/)).toBeTruthy();
    await expectNoAxeViolations();
    fireEvent.change(screen.getByLabelText('Time window'), { target: { value: '1' } });
    expect(screen.getByText('No matches in the sampled events.')).toBeTruthy();
    expect(events).toHaveBeenCalledTimes(2);
    fireEvent.click(screen.getByRole('button', { name: 'Close cross-agent preview' }));
    events.mockResolvedValueOnce({ events: Array<CaseEvent>(500).fill(write) });
    fireEvent.click(start);
    await screen.findByText(/across 500 events/);
    expect(screen.queryByText(/Incomplete coverage/)).toBeNull();
  });
});
