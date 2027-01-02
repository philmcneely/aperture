import type { FindingRow } from './api.js';

export function findingCitations({ rule, evidence }: Pick<FindingRow, 'rule' | 'evidence'>) {
  const events = evidence?.matchedEvents;
  if (!events || typeof events !== 'object' || evidence?.truncated) return [];
  if (rule !== 'trifecta_session' && rule !== 'injection_sequence') return [];
  const labels = rule === 'injection_sequence'
    ? { untrusted_content: 'Potential exposure to untrusted content', followup: 'Follow-up action' }
    : {
        private_data_reach: 'Possible access to private data',
        untrusted_content: 'Potential exposure to untrusted content',
        egress_path: 'Possible outbound connection',
      };
  const citations: { label: string; id: string }[] = [];
  for (const [key, label] of Object.entries(labels)) {
    const id = (events as Record<string, unknown>)[key];
    if (typeof id !== 'string' || !/^evt_[0-9a-f]{16,64}$/.test(id)) return [];
    citations.push({ label, id });
  }
  return citations;
}
