import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Duo Admin API request signing, compatible with duo_api_golang (the client
 * Authelia uses) and the official Duo security SDKs.
 *
 * Canonical string: METHOD\nHOST\nPATH\nNONCE\nPARAMS
 * where PARAMS is the canonicalized query string (sorted key=value pairs
 * joined with '&', RFC3986-encoded).
 *
 * Signature = base64( HMAC-SHA512( secretKey, canonicalString ) )
 * Authorization header:
 *   Duo auth=<integrationKey>:<signature>, host=<host>, date=<date>,
 *       app=<app>, nonce=<nonce>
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
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return entries.map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join('&');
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