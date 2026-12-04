const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
const CIDR_V4_REGEX = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\/([0-9]|[12][0-9]|3[0-2])$/;
const IPV6_REGEX = /^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^(?:[0-9a-fA-F]{1,4}:){1,7}:$|^(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$|^(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}$|^(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}$|^(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}$|^(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}$|^[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}$|^::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}$|^::$/;
const CIDR_V6_REGEX = /^([0-9a-fA-F:]+)\/([0-9]{1,3})$/;

export function isValidIp(value: string): boolean {
  return IPV4_REGEX.test(value) || IPV6_REGEX.test(value);
}

export function isValidCidr(value: string): boolean {
  if (CIDR_V4_REGEX.test(value)) return true;
  const match = CIDR_V6_REGEX.exec(value);
  if (!match || !match[1].includes(':')) return false;
  const bits = Number.parseInt(match[2], 10);
  return bits >= 0 && bits <= 128;
}

/** Accepts a bare IP or a CIDR range in the same list. */
export function isValidIpOrCidr(value: string): boolean {
  return isValidIp(value) || isValidCidr(value);
}

/** Country codes are exactly two ASCII letters (stored uppercase). */
export function isValidCountry(value: string): boolean {
  return /^[A-Z]{2}$/.test(value.trim().toUpperCase());
}

/**
 * Host scope accepted by the ACL engine:
 * - `*` for every host
 * - `*.example.com` for subdomains only
 * - `example.com` for an exact host
 */
export function isValidHostPattern(value: string): boolean {
  const host = value.trim();
  if (!host || host.length > 253) return false;
  if (host === '*') return true;
  return /^(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$/.test(host);
}

/** URL block patterns are case-insensitive globs that must start with `/` (max 512 chars). */
export function isValidUrlPattern(value: string): boolean {
  const pattern = value.trim();
  if (!pattern || pattern.length > 512) return false;
  if (/\s/.test(pattern)) return false;
  if (!pattern.startsWith('/')) return false;
  return hasBalancedGlob(pattern);
}

/** Rejects the common malformed glob cases (unterminated class or escape). */
function hasBalancedGlob(pattern: string): boolean {
  let inClass = false;
  let escaped = false;
  for (const char of pattern) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (char === '\\') {
      escaped = true;
      continue;
    }
    if (char === '[') {
      inClass = true;
    } else if (char === ']' && inClass) {
      inClass = false;
    }
  }
  return !inClass && !escaped;
}

export function parsePatterns(raw: string): string[] {
  return raw.trim().split(/\s+/).filter(Boolean);
}

export function createRuleId(): string {
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
      return crypto.randomUUID();
    }
  } catch {
    // Fall back to a local identifier when randomUUID is unavailable.
  }
  return `acl-policy-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}
