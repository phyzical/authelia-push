import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Supports the Duo Auth API Basic signature used by Authelia and the
 * original nonce-based shim format.
 */

export interface DuoAuthHeader {
  ikey: string;
  host: string;
  date: string;
  app: string;
  nonce: string;
  signature: string;
}

function rfc3986(str: string): string {
  return encodeURIComponent(str)
    .replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

export function canonicalParams(params: URLSearchParams | Record<string, string>): string {
  const entries: [string, string][] =
    params instanceof URLSearchParams
      ? [...params.entries()]
      : Object.entries(params);
  entries.sort(([ak, av], [bk, bv]) =>
    Buffer.compare(Buffer.from(ak), Buffer.from(bk)) || Buffer.compare(Buffer.from(av), Buffer.from(bv)));
  return entries.map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join('&');
}

export function signDuoRequest(
  secretKey: string,
  method: string,
  host: string,
  path: string,
  date: string,
  params: URLSearchParams,
): string {
  const canonical = [date, method.toUpperCase(), host.toLowerCase(), path, canonicalParams(params)].join('\n');
  return createHmac('sha512', secretKey).update(canonical).digest('hex');
}

export function parseBasicAuth(header: string | undefined): { ikey: string; signature: string } | null {
  const match = header?.match(/^Basic ([A-Za-z0-9+/]+={0,2})$/i);
  if (!match) return null;
  const decoded = Buffer.from(match[1], 'base64').toString('utf8');
  const sep = decoded.indexOf(':');
  if (sep <= 0) return null;
  const signature = decoded.slice(sep + 1);
  if (!/^[a-f0-9]{128}$/.test(signature)) return null;
  return { ikey: decoded.slice(0, sep), signature };
}

export function canonicalString(
  method: string,
  host: string,
  path: string,
  nonce: string,
  params: URLSearchParams | Record<string, string>,
): string {
  return [method.toUpperCase(), host.toLowerCase(), path, nonce, canonicalParams(params)].join('\n');
}

export function signRequest(
  secretKey: string,
  method: string,
  host: string,
  path: string,
  nonce: string,
  params: URLSearchParams | Record<string, string>,
): string {
  const str = canonicalString(method, host, path, nonce, params);
  return createHmac('sha512', secretKey).update(str).digest('base64');
}

export function parseAuthHeader(header: string | undefined): DuoAuthHeader | null {
  if (!header) return null;
  // Strip the optional "Duo " scheme prefix.
  const raw = header.replace(/^\s*Duo\s+/i, '');
  // Split on commas that are followed by " key=" — naive splitting breaks on
  // the comma inside RFC1123 dates ("Wed, 30 Dec ...").
  const pieces = raw.split(/,\s+(?=[A-Za-z0-9_-]+=)/);
  const parts: Record<string, string> = {};
  for (const piece of pieces) {
    const idx = piece.indexOf('=');
    if (idx === -1) continue;
    parts[piece.slice(0, idx).trim()] = piece.slice(idx + 1).trim();
  }
  if (!parts.auth || !parts.host || !parts.date || !parts.nonce) return null;
  const sep = parts.auth.indexOf(':');
  if (sep === -1) return null;
  const ikey = parts.auth.slice(0, sep);
  const signature = parts.auth.slice(sep + 1);
  if (!ikey || !signature) return null;
  return { ikey, host: parts.host, date: parts.date, app: parts.app ?? 'Authelia', nonce: parts.nonce, signature };
}

/** Constant-time compare of two base64 signatures. */
export function safeCompareSig(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'base64');
  const bufB = Buffer.from(b, 'base64');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/** Reject requests whose Date header is more than `windowSec` seconds off. */
export function dateWithinWindow(dateHeader: string, windowSec = 300): boolean {
  const ts = Date.parse(dateHeader);
  if (Number.isNaN(ts)) return false;
  return Math.abs(Date.now() - ts) <= windowSec * 1000;
}