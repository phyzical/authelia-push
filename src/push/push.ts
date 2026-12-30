import webpush from 'web-push';
import type { PushSubscriptionRecord } from '../duo/store.js';

export interface PushConfig {
  vapidPublicKey: string;
  vapidPrivateKey: string;
  subject: string; // mailto: or https: URL identifying the push service operator
}

let configured = false;

export function initPush(cfg: PushConfig): void {
  webpush.setVapidDetails(cfg.subject, cfg.vapidPublicKey, cfg.vapidPrivateKey);
  configured = true;
}

/** Test hook: replace the delivery transport (e.g. to avoid network in tests). */
export function setSender(sender: ((sub: PushSubscriptionRecord, payload: PushPayload) => Promise<boolean>) | null): void {
  senderOverride = sender;
}

let senderOverride: ((sub: PushSubscriptionRecord, payload: PushPayload) => Promise<boolean>) | null = null;

function assertConfigured(): void {
  if (!configured && !senderOverride) throw new Error('web-push not initialized');
}

export interface PushPayload {
  txid: string;
  username: string;
  ipaddr: string;
  // Display name of the target device, so the notification can say which
  // device is being asked to approve.
  deviceName?: string;
}

/**
 * Send a login-approval push to one enrolled device.
 * Returns true if delivered, false if the subscription is dead (404/410)
 * and should be re-enrolled.
 */
export async function sendApprovalPush(
  sub: PushSubscriptionRecord,
  payload: PushPayload,
): Promise<boolean> {
  assertConfigured();
  if (senderOverride) return senderOverride(sub, payload);
  try {
    await webpush.sendNotification(
      {
        endpoint: sub.subscription.endpoint,
        keys: { p256dh: sub.subscription.keys.p256dh, auth: sub.subscription.keys.auth },
      },
      JSON.stringify(payload),
      { TTL: 120 }, // match Duo's ~2 minute push expiry
    );
    return true;
  } catch (err: unknown) {
    const status = (err as { statusCode?: number }).statusCode;
    if (status === 404 || status === 410) return false; // subscription gone
    throw err;
  }
}