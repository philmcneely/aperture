/** Browser-hardening headers for the dashboard and authenticated API. */
import type { Context, Next } from 'hono';

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');

export function securityHeaders(secureTransport = false) {
  return async (c: Context, next: Next): Promise<void> => {
    c.header('Content-Security-Policy', CSP);
    c.header('X-Frame-Options', 'DENY');
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('Referrer-Policy', 'no-referrer');
    c.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    c.header('Cross-Origin-Opener-Policy', 'same-origin');
    c.header('Cross-Origin-Resource-Policy', 'same-origin');
    if (secureTransport) c.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    const path = c.req.path;
    if (path.startsWith('/app/assets/')) {
      c.header('Cache-Control', 'public, max-age=31536000, immutable');
    } else if (path === '/app' || path.startsWith('/api/') || !path.startsWith('/auth/')) {
      c.header('Cache-Control', 'no-store');
    }
    await next();
  };
}
