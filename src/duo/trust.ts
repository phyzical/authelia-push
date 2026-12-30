/**
 * Minimal IP/CIDR trust check for the Duo API internal-only guard.
 * Supports IPv4 and IPv6 addresses and CIDR ranges (e.g. 172.16.0.0/12).
 */
export function isTrusted(remote: string, trusted: string[]): boolean {
  if (!remote) return false;
  const ip = normalizeIp(remote);
  if (!ip) return false;
  for (const entry of trusted) {
    if (entry.includes('/')) {
      if (inCidr(ip, entry)) return true;
    } else if (normalizeIp(entry) === ip) {
      return true;
      }
  }
  return false;
}

function normalizeIp(ip: string): string | null {
  // Strip IPv4-mapped IPv6 prefix (::ffff:1.2.3.4 -> 1.2.3.4) and zone ids.
  let s = ip.trim().toLowerCase();
  if (s.startsWith('::ffff:')) s = s.slice(7);
  const zone = s.indexOf('%');
  if (zone !== -1) s = s.slice(0, zone);
  return isIp(s) ? s : null;
}

function isIp(s: string): boolean {
  return s.includes('.') || s.includes(':');
}

function inCidr(ip: string, cidr: string): boolean {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  if (Number.isNaN(bits)) return false;
  const isV6 = ip.includes(':');
  if (isV6 !== base.includes(':')) return false;
  const ipBuf = ipToBuffer(ip);
  const baseBuf = ipToBuffer(base);
  if (!ipBuf || !baseBuf || ipBuf.length !== baseBuf.length) return false;
  const totalBits = ipBuf.length * 8;
  if (bits > totalBits) return false;
  // Compare the top `bits` bits.
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (ipBuf[i] !== baseBuf[i]) return false;
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((ipBuf[fullBytes] & mask) !== (baseBuf[fullBytes] & mask)) return false;
  }
  return true;
}

function ipToBuffer(ip: string): Buffer | null {
  const parts = ip.split('.');
  if (parts.length === 4) {
    const nums = parts.map(Number);
    if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    return Buffer.from(nums);
  }
  // IPv6: expand :: notation.
  const [head, tail] = ip.split('::');
  const parseGroup = (g: string): number[] => (g ? g.split(':').map((h) => parseInt(h, 16)) : []);
  const headGroups = parseGroup(head ?? '');
  const tailGroups = parseGroup(tail ?? '');
  if (headGroups.some(Number.isNaN) || tailGroups.some(Number.isNaN)) return null;
  const missing = 8 - headGroups.length - tailGroups.length;
  const middle = ip.includes('::') ? new Array(Math.max(missing, 0)).fill(0) : [];
  const groups = [...headGroups, ...middle, ...tailGroups];
  if (groups.length !== 8) return null;
  const buf = Buffer.alloc(16);
  groups.forEach((g, i) => buf.writeUInt16BE(g, i * 2));
  return buf;
}