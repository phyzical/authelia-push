import { randomUUID, createHash } from 'node:crypto';
import type { DuoAuthHeader } from './signing.js';

/**
 * In-memory store of recently-seen Duo request nonces (replay protection)
 * and of pending auth transactions.
 */

const NONCE_TTL_MS = 10 * 60 * 1000;
const seenNonces = new Map<string, number>();

export function noteNonce(nonce: string): boolean {
  const now = Date.now();
  for (const [n, exp] of seenNonces) {
    if (exp < now) seenNonces.delete(n);
  }
  if (seenNonces.has(nonce)) return false; // replay
  seenNonces.set(nonce, now + NONCE_TTL_MS);
  return true;
}

export interface PendingTransaction {
  txid: string;
  username: string;
  device: string;
  // Display name of the target device, so the portal can show which device
  // a pending approval belongs to.
  deviceName: string;
  ipaddr: string;
  createdAt: number;
  expiresAt: number;
  // Filled in when the user approves/denies on their device.
  status: 'pushed' | 'allowed' | 'denied';
  statusMsg: string;
}

export const TX_TTL_MS = 2 * 60 * 1000; // Duo pushes expire after ~2 minutes
const transactions = new Map<string, PendingTransaction>();

export function createTransaction(username: string, device: string, deviceName: string, ipaddr: string): PendingTransaction {
  const now = Date.now();
  const tx: PendingTransaction = {
    txid: randomUUID().replace(/-/g, ''),
    username,
    device,
    deviceName,
    ipaddr,
    createdAt: now,
    expiresAt: now + TX_TTL_MS,
    status: 'pushed',
    statusMsg: 'Pushed',
  };
  transactions.set(tx.txid, tx);
  return tx;
}

export function getTransaction(txid: string): PendingTransaction | undefined {
  const tx = transactions.get(txid);
  if (!tx) return undefined;
  if (tx.expiresAt < Date.now()) {
    transactions.delete(txid);
    return undefined;
  }
  return tx;
}

export function resolveTransaction(txid: string, approve: boolean): PendingTransaction | undefined {
  const tx = getTransaction(txid);
  if (!tx || tx.status !== 'pushed') return undefined;
  tx.status = approve ? 'allowed' : 'denied';
  tx.statusMsg = approve ? 'User approved' : 'User denied';
  return tx;
}

/** Transactions currently awaiting a user decision (for the portal UI). */
export function listPendingTransactions(): PendingTransaction[] {
  const now = Date.now();
  return [...transactions.values()].filter((t) => t.status === 'pushed' && t.expiresAt > now);
}

export function removeTransaction(txid: string): void {
  transactions.delete(txid);
}

// ---- Enrollment codes ------------------------------------------------------
//
// A short-lived code proves the enroller controls the Authelia username.
// Codes are issued by an operator (or Authelia) out-of-band and consumed
// once at enrollment. Only the hash is stored.

export interface EnrollmentCodeRecord {
  hash: string;
  username: string;
  createdAt: number;
  expiresAt: number;
  used: boolean;
}

const CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const codes = new Map<string, EnrollmentCodeRecord>();

export function hashEnrollmentCode(code: string): string {
  return createHash('sha256').update(code).digest('hex');
}

export function issueEnrollmentCode(username: string, code: string): EnrollmentCodeRecord {
  const now = Date.now();
  const rec: EnrollmentCodeRecord = {
    hash: hashEnrollmentCode(code),
    username,
    createdAt: now,
    expiresAt: now + CODE_TTL_MS,
    used: false,
  };
  codes.set(rec.hash, rec);
  return rec;
}

/**
 * Look up an enrollment code without consuming it. Returns the username it
 * was issued for, or null if unknown, expired, or already used.
 */
export function peekEnrollmentCode(code: string): string | null {
  const rec = codes.get(hashEnrollmentCode(code));
  if (!rec || rec.used) return null;
  if (rec.expiresAt < Date.now()) {
    codes.delete(hashEnrollmentCode(code));
    return null;
  }
  return rec.username;
}

/**
 * Consume an enrollment code (mark it used). Returns the username it was
 * issued for, or null if unknown, expired, or already used.
 */
export function consumeEnrollmentCode(code: string): string | null {
  const hash = hashEnrollmentCode(code);
  const rec = codes.get(hash);
  if (!rec || rec.used) return null;
  if (rec.expiresAt < Date.now()) {
    codes.delete(hash);
    return null;
  }
  rec.used = true;
  return rec.username;
}

/** Test hook: clear all issued codes. */
export function resetEnrollmentCodes(): void {
  codes.clear();
}