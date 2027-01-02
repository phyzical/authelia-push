import { randomUUID, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { dirname } from 'node:path';

export interface DeviceRecord {
  device: string; // Duo-style device id, e.g. "DP1234ABCD"
  username: string;
  name: string; // display name shown in Authelia portal
  platform: string; // e.g. "webpush"
  createdAt: string;
  lastUsedAt?: string;
  // Hash of the per-device secret. The plaintext secret is shown to the user
  // once at enrollment and never stored; only this hash is kept.
  secretHash?: string;
}

export const DEFAULT_DEVICE_MAX_AGE_DAYS = 30;

/**
 * Whether a device record has outlived DEVICE_MAX_AGE_DAYS since enrollment.
 * Devices with an unparseable createdAt are treated as expired so a corrupt
 * record cannot linger forever.
 */
export function isDeviceExpired(rec: Pick<DeviceRecord, 'createdAt'>, maxAgeDays: number, now = Date.now()): boolean {
  const created = Date.parse(rec.createdAt);
  if (Number.isNaN(created)) return true;
  return now - created > maxAgeDays * 24 * 60 * 60 * 1000;
}

/** Millisecond timestamp at which a device expires, or null if it never does. */
export function deviceExpiresAt(rec: Pick<DeviceRecord, 'createdAt'>, maxAgeDays: number): number | null {
  if (maxAgeDays <= 0) return null;
  const created = Date.parse(rec.createdAt);
  if (Number.isNaN(created)) return null;
  return created + maxAgeDays * 24 * 60 * 60 * 1000;
}

export interface PushSubscriptionRecord {
  username: string;
  device: string;
  subscription: { endpoint: string; keys: { p256dh: string; auth: string } };
  createdAt: string;
}

interface StoreShape {
  devices: DeviceRecord[];
  subscriptions: PushSubscriptionRecord[];
}

/**
 * Tiny JSON-file backed store. Swap for SQLite/Postgres if you scale this up;
 * the interface is deliberately small.
 */
export class Store {
  private data: StoreShape = { devices: [], subscriptions: [] };
  private readonly file: string;
  private saveTimer: NodeJS.Timeout | null = null;

  constructor(file: string) {
    this.file = file;
    if (existsSync(file)) {
      this.data = JSON.parse(readFileSync(file, 'utf8'));
    } else {
      mkdirSync(dirname(file), { recursive: true });
      this.persist();
    }
  }

  private persist(): void {
    if (this.saveTimer) return;
    // Debounce writes slightly; enrollment is rare.
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      try {
        writeFileSync(this.file, JSON.stringify(this.data, null, 2), 'utf8');
      } catch {
        // The store may have been torn down (e.g. tests); never crash on write.
      }
    }, 50).unref();
  }

  listDevices(username: string): DeviceRecord[] {
    return this.data.devices.filter((d) => d.username === username);
  }

  allDevices(): DeviceRecord[] {
    return this.data.devices;
  }

  findDevice(deviceId: string): DeviceRecord | undefined {
    return this.data.devices.find((d) => d.device === deviceId);
  }

  /**
   * Remove every device older than maxAgeDays (0 disables expiry). Returns
   * the removed device ids so callers can log them.
   */
  purgeExpired(maxAgeDays: number, now = Date.now()): string[] {
    if (maxAgeDays <= 0) return [];
    const expired = this.data.devices
      .filter((d) => isDeviceExpired(d, maxAgeDays, now))
      .map((d) => d.device);
    if (expired.length === 0) return [];
    const expiredSet = new Set(expired);
    this.data.devices = this.data.devices.filter((d) => !expiredSet.has(d.device));
    this.data.subscriptions = this.data.subscriptions.filter((s) => !expiredSet.has(s.device));
    this.persist();
    return expired;
  }

  /**
   * Enroll a device. Generates a per-device secret; returns the record plus
   * the plaintext secret (shown to the user once, never stored).
   */
  addDevice(
    username: string,
    name: string,
    platform: string,
    subscription: PushSubscriptionRecord['subscription'],
  ): { record: DeviceRecord; secret: string } {
    const device = 'DP' + randomUUID().replace(/-/g, '').slice(0, 10).toUpperCase();
    const secret = randomBytes(32).toString('base64url');
    const rec: DeviceRecord = {
      device,
      username,
      name,
      platform,
      createdAt: new Date().toISOString(),
      secretHash: hashSecret(secret),
    };
    this.data.devices.push(rec);
    this.data.subscriptions = this.data.subscriptions.filter((s) => s.device !== device);
    this.data.subscriptions.push({ username, device, subscription, createdAt: rec.createdAt });
    this.persist();
    return { record: rec, secret };
  }

  /** Constant-time check of a plaintext secret against the stored hash. */
  verifyDeviceSecret(deviceId: string, secret: string): boolean {
    const rec = this.findDevice(deviceId);
    if (!rec?.secretHash) return false;
    const a = Buffer.from(rec.secretHash, 'hex');
    const b = Buffer.from(hashSecret(secret), 'hex');
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  }

  removeDevice(deviceId: string): boolean {
    const before = this.data.devices.length;
    this.data.devices = this.data.devices.filter((d) => d.device !== deviceId);
    this.data.subscriptions = this.data.subscriptions.filter((s) => s.device !== deviceId);
    this.persist();
    return this.data.devices.length < before;
  }

  renameDevice(deviceId: string, name: string): boolean {
    const d = this.findDevice(deviceId);
    if (!d) return false;
    d.name = name;
    this.persist();
    return true;
  }

  touchDevice(deviceId: string): void {
    const d = this.findDevice(deviceId);
    if (d) {
      d.lastUsedAt = new Date().toISOString();
      this.persist();
    }
  }

  getSubscription(deviceId: string): PushSubscriptionRecord | undefined {
    return this.data.subscriptions.find((s) => s.device === deviceId);
  }
}

function hashSecret(secret: string): string {
  return createHash('sha256').update(secret).digest('hex');
}