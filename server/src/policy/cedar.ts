/**
 * Cedar policy export (plan I) — interop with external L7 enforcement
 * sidecars that evaluate Cedar. Aperture stays the policy BRAIN: this
 * renders the authoritative class/host rules, revocations, and the
 * global halt as a Cedar bundle an external enforcement point can
 * consume. Process-level interop only — no code sharing, no linking.
 *
 * Vocabulary (stable, documented):
 *   principal: Aperture::Agent::"<agentId>"
 *   action:    Aperture::Action::"tool.<class>" | "network.egress"
 *   resource:  Aperture::Resource::"<host>" (egress) / "local"
 *
 * Semantics mirror the sensor engine: forbid overrides permit (Cedar
 * default), unlisted classes are NOT permitted (fail-closed consumer),
 * grants render as scoped permits with an expiry context condition.
 */
import type { SignableBundle, SignableGrant, SignableCapability } from './signing.js';

function cedarStr(s: string): string {
  return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

function agentPrincipal(agentId: string): string {
  return `Aperture::Agent::${cedarStr(agentId)}`;
}

/** Render a policy bundle as a Cedar policy set. Deterministic output
 * (sorted rules) so diffs are reviewable in git. */
export function renderCedarBundle(b: SignableBundle): string {
  const lines: string[] = [
    '// Aperture policy export — Cedar dialect.',
    '// Generated from the signed policy bundle; regenerate on change.',
    '// Consumer contract: default-deny. Only explicitly permitted',
    '// (agent, action, resource) triples may proceed.',
    '',
  ];

  // Global halt: forbid everything, unconditionally.
  if (b.globalHalt) {
    lines.push(
      '// GLOBAL HALT engaged in Aperture.',
      'forbid (principal, action, resource);',
      '',
    );
    return lines.join('\n');
  }

  // Agent revocations: forbid the principal entirely.
  for (const agent of [...b.revokedAgents].sort()) {
    lines.push(
      `// Revoked agent: ${agent}`,
      `forbid (principal == ${agentPrincipal(agent)}, action, resource);`,
      '',
    );
  }

  // Class rules → permits per action. 'hold' renders as forbid with a
  // step-up annotation comment: Cedar has only allow/deny; the consumer
  // should route these denies to human approval (Aperture STEP_UP).
  const classes = Object.keys(b.classDecisions).sort();
  for (const cls of classes) {
    const decision = b.classDecisions[cls]!;
    const action = `Aperture::Action::${cedarStr('tool.' + cls)}`;
    if (decision === 'allow') {
      lines.push(`permit (principal, action == ${action}, resource);`, '');
    } else if (decision === 'block') {
      lines.push(`forbid (principal, action == ${action}, resource);`, '');
    } else {
      lines.push(
        `// hold → human approval required (Aperture STEP_UP).`,
        `forbid (principal, action == ${action}, resource);`,
        '',
      );
    }
  }

  // Host egress rules. Wildcard '*.example.com' renders as a suffix
  // condition on the resource id (Cedar like operator).
  const hosts = Object.keys(b.hostDecisions ?? {}).sort();
  for (const pattern of hosts) {
    const decision = b.hostDecisions![pattern]!;
    const verb = decision === 'allow' ? 'permit' : 'forbid';
    const resource = pattern.startsWith('*.')
      ? `resource like ${cedarStr('*.' + pattern.slice(2))}`
      : `resource == Aperture::Resource::${cedarStr(pattern)}`;
    lines.push(
      `${verb} (principal, action == Aperture::Action::"network.egress", ${resource});`,
      '',
    );
  }
  if (hosts.length > 0) {
    lines.push(
      '// Egress rules configured: unmatched hosts are NOT permitted.',
      '',
    );
  }

  // Time-boxed hold grants → scoped permits with expiry condition.
  for (const g of [...b.grants].sort(grantOrder)) {
    lines.push(
      `// Approved hold grant (granted in Aperture; expires ${g.expiresAt}).`,
      `permit (principal == ${agentPrincipal(g.agentId)},`,
      `        action == Aperture::Action::${cedarStr('tool.' + g.toolClass)},`,
      '        resource)',
      `when { context.now < ${cedarStr(g.expiresAt)} };`,
      '',
    );
  }

  // Signed session capabilities → narrowed permits per session.
  for (const cap of b.capabilities ?? []) {
    lines.push(...renderCapability(cap));
  }

  return lines.join('\n');
}

function grantOrder(a: SignableGrant, b: SignableGrant): number {
  return (a.agentId + '|' + a.toolClass).localeCompare(b.agentId + '|' + b.toolClass);
}

function renderCapability(cap: SignableCapability): string[] {
  const principal = agentPrincipal(cap.agentId);
  const sessionCond = `context.session_id == ${cedarStr(cap.sessionId)}`;
  const liveCond = `${sessionCond} && context.now < ${cedarStr(cap.expiresAt)}`;
  const classList = '[' + [...cap.classes].sort().map((c) => cedarStr('tool.' + c)).join(', ') + ']';
  const exactHosts = [...cap.hosts].filter((h) => !h.startsWith('*.')).sort();
  const wildHosts = [...cap.hosts].filter((h) => h.startsWith('*.')).sort();
  const hostConds: string[] = [];
  if (exactHosts.length > 0) {
    hostConds.push('[' + exactHosts.map(cedarStr).join(', ') + '].contains(resource.id)');
  }
  for (const w of wildHosts) {
    hostConds.push(`resource.id like ${cedarStr('*.' + w.slice(2))}`);
  }
  const hostCond = hostConds.length > 0 ? '(' + hostConds.join(' || ') + ')' : 'false';
  const lines: string[] = [
    `// Session capability ${cap.sessionId} (agent ${cap.agentId}, expires ${cap.expiresAt}).`,
    '// A capability NARROWS authority. Forbid-wins semantics: forbid',
    '// in-session calls NOT covered by the scope (negated conditions),',
    '// so in-scope calls still pass the broader class/host permits.',
    `@id("cap-${cap.sessionId}-classes")`,
    `forbid (principal == ${principal}, action, resource)`,
    `when { ${liveCond} && !(${classList}.contains(action.id)) };`,
    `@id("cap-${cap.sessionId}-egress")`,
    `forbid (principal == ${principal}, action == Aperture::Action::"network.egress", resource)`,
    `when { ${liveCond} && !(${hostCond}) };`,
    // Expired capability: the session loses ALL authority (fail-closed).
    `@id("cap-${cap.sessionId}-expired")`,
    `forbid (principal == ${principal}, action, resource)`,
    `when { ${sessionCond} && context.now >= ${cedarStr(cap.expiresAt)} };`,
    '',
  ];
  return lines;
}
