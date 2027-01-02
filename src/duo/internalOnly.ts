import type { Request, Response, NextFunction } from 'express';
import { isTrusted } from './trust.js';

/**
 * Guard that keeps the Duo API reachable only from internal callers.
 *
 * This must be mounted *before* the Duo router: the router matches and
 * answers `/auth/v2/*` itself, so a guard registered after it never runs.
 */
export const DUO_API_PREFIXES = ['/auth/v2/', '/tokens/v2/'];

export function isDuoApiPath(path: string): boolean {
  return DUO_API_PREFIXES.some((p) => path.startsWith(p));
}

/**
 * Build the internal-only middleware for a list of trusted CIDRs/IPs.
 *
 * When behind a trusted reverse proxy the original client is the first
 * X-Forwarded-For entry and the proxy itself is the socket peer. When
 * Authelia connects directly, the socket peer is the only source.
 */
export function internalOnlyGuard(trusted: string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!isDuoApiPath(req.path)) {
      next();
      return;
    }
    const fwd = req.header('x-forwarded-for');
    const candidates = [
      req.socket.remoteAddress ?? '',
      ...(fwd ? fwd.split(',').map((s) => s.trim()) : []),
    ];
    if (!candidates.some((c) => isTrusted(c, trusted))) {
      res.status(403).json({ stat: 'FAIL', code: 40300, message: 'Duo API is internal-only', response: {} });
      return;
    }
    next();
  };
}