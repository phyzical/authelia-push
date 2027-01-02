import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
// dist/portal/assets.js -> <root>/public
const publicDir = join(__dirname, '..', '..', 'public');

/**
 * Cache-busting token for the portal's static assets.
 *
 * Mobile browsers hold onto portal.js and sw.js aggressively, and a stale
 * copy breaks enrollment or approve/deny in ways that are hard for a user to
 * recover from. Deriving the token from the file contents means every deploy
 * that changes an asset produces a new URL, so the browser must refetch it,
 * while an unchanged asset keeps its URL and stays cacheable.
 *
 * Falls back to a per-process random token if the files cannot be read, so a
 * missing asset can never serve a stale cached copy under a stable URL.
 */
function computeAssetVersion(): string {
  const hash = createHash('sha256');
  for (const file of ['portal.js', 'sw.js']) {
    try {
      hash.update(readFileSync(join(publicDir, file)));
    } catch {
      // Unreadable asset: fall through to the random fallback below.
      return randomBytes(8).toString('base64url');
    }
  }
  return hash.digest('base64url').slice(0, 16);
}

export const ASSET_VERSION = computeAssetVersion();

/** `/portal.js?v=<token>` — the URL form used in the portal HTML. */
export function assetUrl(file: string): string {
  return `/${file}?v=${ASSET_VERSION}`;
}