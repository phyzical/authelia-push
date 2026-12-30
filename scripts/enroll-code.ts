// Mint a short-lived enrollment code against a running shim.
//
// Usage:
//   npm run enroll-code -- <username> [--base-url https://shim.example.com]
//
// Reads ENROLL_TOKEN and SHIM_BASE_URL from .env (or the environment).

import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

// Minimal .env loader (KEY=VALUE lines, # comments, optional quotes).
const envPath = join(process.cwd(), '.env');
if (existsSync(envPath)) {
  for (const line of readFileSync(envPath, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (!m || line.trim().startsWith('#')) continue;
    const [, key, rawValue] = m;
    if (process.env[key] === undefined) {
      process.env[key] = rawValue.replace(/^(['"])(.*)\1$/, '$2');
    }
  }
}

const args = process.argv.slice(2);
const username = args.find((a) => !a.startsWith('--'));
const baseUrlIdx = args.indexOf('--base-url');
const baseUrl = (baseUrlIdx >= 0 ? args[baseUrlIdx + 1] : process.env.SHIM_BASE_URL) ?? 'http://localhost:8200';
const token = process.env.ENROLL_TOKEN;

if (!username) {
  console.error('Usage: npm run enroll-code -- <username> [--base-url https://shim.example.com]');
  console.error('ENROLL_TOKEN (and optionally SHIM_BASE_URL) are read from .env or the environment.');
  process.exit(1);
}
if (!token) {
  console.error('ENROLL_TOKEN is not set. Add it to .env or export it.');
  process.exit(1);
}

const res = await fetch(`${baseUrl.replace(/\/$/, '')}/api/enroll-code`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username, token }),
});
const data = await res.json();
if (!res.ok) {
  console.error(`Enroll-code request failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
  process.exit(1);
}

const enrollUrl = `${baseUrl.replace(/\/$/, '')}/enroll?username=${encodeURIComponent(data.username)}&code=${encodeURIComponent(data.code)}`;
console.log(`Enrollment code for "${data.username}" (valid ${data.expiresInSeconds}s, single use):\n`);
console.log(`  code: ${data.code}`);
console.log(`\nOpen this on the device to enroll:\n\n  ${enrollUrl}\n`);