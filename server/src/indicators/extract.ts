/**
 * Derived indicators — normalized/defanged observables extracted from
 * redacted action events. Matching Go sensor rules stay aligned:
 *   - URL userinfo/query/fragment stripped; http(s) defanged
 *   - domains/emails/IPv4 defanged; hashes lowercased
 *   - loopback, RFC1918/private, link-local, CGNAT, multicast noise suppressed
 *   - per-action values deduplicated; server persistence caps samples
 */

export type IndicatorType = 'domain' | 'url' | 'ipv4' | 'ipv6' | 'email' | 'hash';

export interface IndicatorValue {
  type: IndicatorType;
  value: string;
}

export interface ActionIndicatorInput {
  input?: string | null;
  targetHost?: string | null;
  targetPath?: string | null;
  diffSha256?: string | null;
}

export const MAX_PIVOTS_PER_INDICATOR = 5;
export const MAX_INDICATORS_PER_BATCH = 500;

const URL_RE = /https?:\/\/[^\s<>"'`]+/gi;
const EMAIL_RE = /\b[a-z0-9._%+-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\b/gi;
const HASH_RE = /\b(?:[0-9a-f]{128}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b/gi;
const IPV4_RE = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
const IPV6_RE = /\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b/gi;
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;

const IGNORED_TLDS = new Set([
  'json', 'jsonl', 'txt', 'md', 'ts', 'tsx', 'js', 'jsx', 'py', 'go', 'yaml', 'yml',
  'toml', 'sh', 'log', 'db', 'sqlite', 'png', 'jpg', 'jpeg', 'svg', 'html', 'css',
  'lock', 'zip', 'tar', 'gz', 'pdf', 'map',
]);
const SUPPRESSED_DOMAIN_SUFFIXES = ['.local', '.localhost', '.internal', '.home.arpa', '.lan', '.corp'];

function matches(re: RegExp, text: string): string[] {
  const flags = re.flags.includes('g') ? re.flags : re.flags + 'g';
  const copy = new RegExp(re.source, flags);
  return [...text.matchAll(copy)].map((m) => m[0]);
}

function defangDomain(domain: string): string {
  return domain.replaceAll('.', '[.]');
}

function parseIPv4(raw: string): number[] | null {
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    out.push(n);
  }
  return out;
}

function isPublicIPv4(octets: number[]): boolean {
  const [a, b] = octets as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a >= 224) return false;
  return true;
}

function canonicalIPv6(raw: string): string | null {
  if (!raw.includes(':')) return null;
  try {
    const normal = new URL(`http://[${raw}]/`).hostname;
    if (!normal.startsWith('[') || !normal.endsWith(']')) return null;
    return normal.slice(1, -1).toLowerCase();
  } catch {
    return null;
  }
}

function isPublicIPv6(canonical: string): boolean {
  if (canonical === '::' || canonical === '::1') return false;
  const lowered = canonical.toLowerCase();
  if (lowered.startsWith('::ffff:')) {
    const v4 = lowered.slice('::ffff:'.length);
    if (v4.includes('.')) {
      const octets = parseIPv4(v4);
      return octets ? isPublicIPv4(octets) : false;
    }
  }
  const firstHex = lowered.split(':')[0] ?? '';
  const first = firstHex === '' ? 0 : parseInt(firstHex, 16);
  if (Number.isNaN(first)) return false;
  if ((first & 0xffc0) === 0xfe80) return false; // link-local fe80::/10
  if ((first & 0xffc0) === 0xfec0) return false; // site-local fec0::/10
  if ((first & 0xfe00) === 0xfc00) return false; // unique local fc00::/7
  if ((first & 0xff00) === 0xff00) return false; // multicast ff00::/8
  return true;
}

export function normalizeDomain(raw: string): string | null {
  const d = raw.trim().toLowerCase().replace(/\.$/, '');
  if (d === '' || d.length > 253 || d.startsWith('.') || d.includes('..')) return null;
  for (const suffix of SUPPRESSED_DOMAIN_SUFFIXES) {
    if (d.endsWith(suffix)) return null;
  }
  const labels = d.split('.');
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return null;
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) return null;
  }
  const tld = labels[labels.length - 1]!;
  if (IGNORED_TLDS.has(tld)) return null;
  if (!/^[a-z]+$/.test(tld) && !tld.startsWith('xn--')) return null;
  return d;
}

function trimUrlPunctuation(raw: string): string {
  return raw.trim().replace(/[.,;:!?)}]+$/, '');
}

function sanitizeUrl(raw: string): { url: IndicatorValue; host: IndicatorValue } | null {
  let parsed: URL;
  try {
    parsed = new URL(trimUrlPunctuation(raw));
  } catch {
    return null;
  }
  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') return null;
  let host = parsed.hostname.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host === '') return null;

  let hostIndicator: IndicatorValue;
  let urlHost: string;
  const ipv4 = parseIPv4(host);
  if (ipv4) {
    if (!isPublicIPv4(ipv4)) return null;
    const canonical = ipv4.join('.');
    hostIndicator = { type: 'ipv4', value: canonical.replaceAll('.', '[.]') };
    urlHost = hostIndicator.value;
  } else {
    const canonical = canonicalIPv6(host);
    if (canonical) {
      if (!isPublicIPv6(canonical)) return null;
      hostIndicator = { type: 'ipv6', value: canonical };
      urlHost = `[${canonical}]`;
    } else {
      const domain = normalizeDomain(host);
      if (!domain) return null;
      hostIndicator = { type: 'domain', value: defangDomain(domain) };
      urlHost = hostIndicator.value;
    }
  }
  const port = parsed.port && !((scheme === 'http' && parsed.port === '80') || (scheme === 'https' && parsed.port === '443'))
    ? `:${parsed.port}`
    : '';
  let path = parsed.pathname || '';
  if (path === '/') path = '';
  if (path.length > 512) path = path.slice(0, 512);
  const defangedScheme = scheme === 'https' ? 'hxxps' : 'hxxp';
  const value = `${defangedScheme}://${urlHost}${port}${path}`.slice(0, 1024);
  return { url: { type: 'url', value }, host: hostIndicator };
}

export function extractIndicatorsFromText(text: string): IndicatorValue[] {
  if (!text || text.trim() === '') return [];
  const out: IndicatorValue[] = [];
  const seen = new Set<string>();
  const add = (value: IndicatorValue): void => {
    if (!value.type || !value.value) return;
    const key = `${value.type}|${value.value}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(value);
  };

  const urls = matches(URL_RE, text);
  for (const match of urls) {
    const parsed = sanitizeUrl(match);
    if (parsed) {
      add(parsed.url);
      add(parsed.host);
    }
  }
  // Remove URL spans before scanning other observables so URL userinfo or
  // query secrets cannot leak as emails/hashes/IPs/domains.
  const cleaned = text.replace(new RegExp(URL_RE.source, URL_RE.flags), ' ');

  for (const match of matches(EMAIL_RE, cleaned)) {
    const lower = match.trim().toLowerCase();
    const at = lower.lastIndexOf('@');
    if (at <= 0) continue;
    const local = lower.slice(0, at);
    if (local.length > 64) continue;
    const domain = normalizeDomain(lower.slice(at + 1));
    if (!domain) continue;
    add({ type: 'email', value: `${local.slice(0, 64)}[@]${defangDomain(domain)}` });
  }
  for (const match of matches(HASH_RE, cleaned)) {
    add({ type: 'hash', value: match.toLowerCase() });
  }
  for (const match of matches(IPV4_RE, cleaned)) {
    const octets = parseIPv4(match);
    if (!octets || !isPublicIPv4(octets)) continue;
    add({ type: 'ipv4', value: octets.join('.').replaceAll('.', '[.]') });
  }
  for (const match of matches(IPV6_RE, cleaned)) {
    if (!match.includes(':')) continue;
    const canonical = canonicalIPv6(match);
    if (!canonical || !isPublicIPv6(canonical)) continue;
    add({ type: 'ipv6', value: canonical });
  }
  for (const match of matches(DOMAIN_RE, cleaned)) {
    const domain = normalizeDomain(match);
    if (!domain) continue;
    add({ type: 'domain', value: defangDomain(domain) });
  }
  return out;
}

export function extractActionIndicators(action: ActionIndicatorInput): IndicatorValue[] {
  const out: IndicatorValue[] = [];
  const seen = new Set<string>();
  const add = (value: IndicatorValue): void => {
    const key = `${value.type}|${value.value}`;
    if (!value.type || !value.value || seen.has(key)) return;
    seen.add(key);
    out.push(value);
  };
  for (const text of [action.input, action.targetHost, action.targetPath]) {
    if (typeof text === 'string') {
      for (const value of extractIndicatorsFromText(text)) add(value);
    }
  }
  if (typeof action.diffSha256 === 'string') {
    for (const value of extractIndicatorsFromText(action.diffSha256)) {
      if (value.type === 'hash') add(value);
    }
  }
  return out;
}
