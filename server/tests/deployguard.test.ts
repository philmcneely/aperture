import { describe, expect, it } from 'vitest';
import { guardDeployment } from '../src/config/deployguard.js';

const strong = {
  APERTURE_DEMO: '0',
  APERTURE_TOKENS: 'x'.repeat(64),
  APERTURE_DB_URL: 'postgres://aperture:unique-password@postgres:5432/aperture',
  APERTURE_TLS_TERMINATED: '1',
};

describe('deployment guard', () => {
  it('allows demo mode but warns about demo credentials', () => {
    const r = guardDeployment({ APERTURE_DEMO: '1', APERTURE_TOKENS: 'dev-token-change-me', APERTURE_DB_URL: 'postgres://aperture:aperture@db/aperture' }, '0.0.0.0');
    expect(r.errors).toEqual([]);
    expect(r.warnings.join(' ')).toContain('demo');
  });

  it('refuses demo credentials outside demo mode', () => {
    const r = guardDeployment({ ...strong, APERTURE_TOKENS: 'dev-token-change-me', APERTURE_DB_URL: 'postgres://aperture:aperture@db/aperture' }, '0.0.0.0');
    expect(r.errors.join(' ')).toContain('weak/demo APERTURE_TOKENS');
    expect(r.errors.join(' ')).toContain('demo PostgreSQL credentials');
  });

  it('accepts unique credentials behind a terminated-TLS proxy', () => {
    expect(guardDeployment(strong, '0.0.0.0').errors).toEqual([]);
  });

  it('refuses plaintext non-loopback unless explicitly allowed', () => {
    const r = guardDeployment({ ...strong, APERTURE_TLS_TERMINATED: '0' }, '0.0.0.0');
    expect(r.errors.join(' ')).toContain('plaintext non-loopback listener refused');
    expect(guardDeployment({ ...strong, APERTURE_TLS_TERMINATED: '0' }, '127.0.0.1').errors).toEqual([]);
    expect(guardDeployment({ ...strong, APERTURE_TLS_TERMINATED: '0', APERTURE_ALLOW_PLAINTEXT: '1' }, '0.0.0.0').errors).toEqual([]);
  });
});
