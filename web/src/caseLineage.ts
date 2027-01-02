import type { CaseEvent, CaseSessionTree } from './api.js';

export function caseLineage(tree: CaseSessionTree[]) {
  const sessions = new Map(tree.map((s) => [s.sessionId, s]));
  const lookup = (id: string | null, source: Pick<CaseSessionTree, 'machineId' | 'userEmail'>) => {
    const s = id ? sessions.get(id) : undefined;
    return s && s.machineId === source.machineId && s.userEmail === source.userEmail ? s : undefined;
  };
  const parentOf = (s: CaseSessionTree) => lookup(s.parentSessionId, s);
  const seen = new Set<CaseSessionTree>();
  const cyclic = new Set<CaseSessionTree>();
  for (const start of tree) {
    if (seen.has(start)) continue;
    const path = new Set<CaseSessionTree>();
    let node: CaseSessionTree | undefined = start;
    while (node && !seen.has(node)) {
      seen.add(node);
      path.add(node);
      node = parentOf(node);
    }
    while (node && path.delete(node)) {
      cyclic.add(node);
      node = parentOf(node);
    }
  }
  const children = new Map<CaseSessionTree | undefined, CaseSessionTree[]>();
  for (const node of tree) {
    const parent = cyclic.has(node) ? undefined : parentOf(node);
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent)!.push(node);
  }
  const issue = (s: CaseSessionTree) => cyclic.has(s) ? 'Parent cycle'
    : s.parentSessionId && !parentOf(s) ? 'Parent unavailable' : null;
  return { lookup, parentOf, children, issue };
}

export const previewLimit = 500;

function denied(e: CaseEvent) {
  return e.eventType === 'permission.denied' || e.decision === 'deny' || e.decision === 'block';
}

function attempts(group: CaseEvent[]) {
  const calls = group.filter((e) => !e.eventType?.endsWith('.result') && !e.eventType?.startsWith('permission.'));
  const refusal = group.find((e) => e.eventType === 'permission.denied');
  if (!calls.length && refusal) calls.push(refusal);
  return calls.map((event) => {
    const records = calls.length === 1 ? group.filter((e) => Date.parse(e.ts) >= Date.parse(event.ts)) : [event];
    const denial = records.find(denied);
    const exits = records.filter((e) => e.exitCode != null);
    const exit = exits.every((e) => e.exitCode === exits[0]?.exitCode) ? exits[0] : undefined;
    const held = records.find((e) => e.decision === 'hold' || e.decision === 'ask');
    const outcome = denial ? 'Denied attempt' : exit ? `Exit ${exit.exitCode}` : held ? 'Approval requested' : 'Outcome unknown';
    const signal = event.riskSignals?.includes('untrusted_content') &&
      !denial && !held && exits.every((e) => e.exitCode === 0);
    return { event, time: Date.parse(event.ts), outcome, outcomeId: (denial ?? exit ?? held)?.id, signal };
  });
}

export function previewCrossAgent(tree: CaseSessionTree[], events: CaseEvent[], minutes: number) {
  const { lookup, parentOf, issue } = caseLineage(tree);
  const groups = new Map<string, CaseEvent[]>();
  const seen = new Set<string>();
  for (const e of events.slice(0, previewLimit)) {
    const session = lookup(e.sessionId, e);
    if (!session || !e.agentId.trim() || session.agentId !== e.agentId || !Number.isFinite(Date.parse(e.ts)) || seen.has(e.id)) continue;
    seen.add(e.id);
    const key = e.toolCallId?.trim()
      ? JSON.stringify([e.sessionId, e.agentId, e.subAgentId, e.toolName, e.toolCallId])
      : e.id;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(e);
  }
  const actions = [...groups.values()].flatMap(attempts).sort((a, b) => b.time - a.time);
  const signals = actions.filter((a) => a.signal);

  return actions.flatMap(({ event: child, time, outcome, outcomeId }) => {
    if (child.toolClass !== 'write') return [];
    const session = lookup(child.sessionId, child)!;
    const parentSession = parentOf(session);
    if (!parentSession || issue(session) || issue(parentSession)) return [];
    const worker = child.subAgentId?.trim();
    const candidates = signals.filter(({ event, time: ts }) =>
      event.sessionId === parentSession.sessionId && ts < time && time - ts <= minutes * 60_000 &&
      (child.agentId.trim() !== event.agentId.trim() || (worker && worker !== event.subAgentId?.trim())));
    const first = candidates[0];
    if (!first || first.time === candidates[1]?.time) return [];
    return [{ parent: first.event, child, elapsedMs: time - first.time, outcome, outcomeId }];
  });
}
