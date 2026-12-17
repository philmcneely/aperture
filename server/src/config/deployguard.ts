/**
 * Deployment safety preflight. Demo mode is a deliberate escape hatch for
 * the local Compose walkthrough; non-demo runs must supply unique secrets
 * and terminate TLS (or explicitly bind to loopback for development).
 */
import { secretEnvViolations } from './secrets.js';

export interface DeployGuardResult {
  errors: string[];
  warnings: string[];
}

function loopback(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

export function guardDeployment(env: Record<string, string | undefined>, bindHost: string): DeployGuardResult {
  const errors = secretEnvViolations(env);
  const warnings: string[] = [];
  const demo = env['APERTURE_DEMO'] === '1';
  const tokens = (env['APERTURE_TOKENS'] ?? '').split(',').map((t) => t.trim()).filter(Boolean);
  if (tokens.length === 0) errors.push('APERTURE_TOKENS must contain at least one unique bearer token');
  const weakTokens = tokens.filter((t) => t.length < 32 || t === 'dev-token-change-me');
  if (weakTokens.length > 0 && !demo) {
    errors.push('weak/demo APERTURE_TOKENS refused outside APERTURE_DEMO=1 (use unique 32+ character random values)');
  }

  const dbUrl = env['APERTURE_DB_URL'] ?? '';
  if (/postgres(?:ql)?:\/\/aperture:aperture@/i.test(dbUrl) && !demo) {
    errors.push('demo PostgreSQL credentials refused outside APERTURE_DEMO=1 (set a unique POSTGRES_PASSWORD)');
  }

  const tlsTerminated = env['APERTURE_TLS_TERMINATED'] === '1';
  const allowPlaintext = env['APERTURE_ALLOW_PLAINTEXT'] === '1';
  if (!demo && !tlsTerminated && !allowPlaintext && !loopback(bindHost)) {
    errors.push('plaintext non-loopback listener refused; set APERTURE_TLS_TERMINATED=1 behind a TLS proxy, bind loopback, or explicitly set APERTURE_ALLOW_PLAINTEXT=1 for controlled development');
  }

  if (demo) {
    warnings.push('demo mode enabled — bind host ports to loopback and generate unique secrets before sharing this instance');
  }
  if (dbUrl && /aperture:aperture@/i.test(dbUrl)) {
    warnings.push('demo PostgreSQL credentials detected; rotate them before any non-local deployment');
  }
  return { errors, warnings };
}
