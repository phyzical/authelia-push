// Service worker: receives Authelia login-approval pushes and lets the user
// approve or deny without opening the portal.
self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting());
});
self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

// Cache Storage is private to this origin; this entry is never fetched from
// the network. Unlike worker globals, it survives service worker restarts.
const credentialsCache = 'authelia-push-credentials-v1';
const credentialsKey = '/__authelia-push-device';

self.addEventListener('push', (event) => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch (_) {}

  const title = 'Authelia login request';
  const device = payload.deviceName ? ` on ${payload.deviceName}` : '';
  const options = {
    body: `${payload.username || 'A user'} is trying to sign in from ${payload.ipaddr || 'an unknown IP'}${device}.`,
    data: {
      txid: payload.txid,
      username: payload.username,
      ipaddr: payload.ipaddr,
      deviceName: payload.deviceName,
    },
    actions: [
      { action: 'approve', title: 'Approve' },
      { action: 'deny', title: 'Deny' },
    ],
    requireInteraction: true,
    tag: payload.txid || 'authelia-push',
  };

  event.waitUntil(self.registration.showNotification(title, options));
});

// The enrollment page hands the SW its per-device credentials so it can
// authenticate approve/deny decisions from notification actions.
self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'authelia-push-credentials') {
    self.__autheliaPushDevice = event.data.device;
    self.__autheliaPushSecret = event.data.secret;
    event.waitUntil(
      caches.open(credentialsCache).then((cache) =>
        cache.put(credentialsKey, new Response(JSON.stringify({
          device: event.data.device,
          secret: event.data.secret,
        }), { headers: { 'Content-Type': 'application/json' } })),
      ),
    );
  }
});

async function restoreCredentials() {
  if (self.__autheliaPushDevice && self.__autheliaPushSecret) return true;
  const cache = await caches.open(credentialsCache);
  const response = await cache.match(credentialsKey);
  if (!response) return false;
  const { device, secret } = await response.json();
  if (!device || !secret) return false;
  self.__autheliaPushDevice = device;
  self.__autheliaPushSecret = secret;
  return true;
}

// The SW can be restarted at any time (losing in-memory credentials), so ask
// any open portal page for them before giving up on a decision.
function requestCredentialsFromClient(timeoutMs = 2000) {
  return self.clients.matchAll({ includeUncontrolled: true }).then((clients) => {
    if (!clients.length) return false;
    for (const client of clients) {
      client.postMessage({ type: 'authelia-push-credentials-request' });
    }
    return new Promise((resolve) => {
      const deadline = Date.now() + timeoutMs;
      const timer = setInterval(() => {
        if (self.__autheliaPushDevice && self.__autheliaPushSecret) {
          clearInterval(timer);
          resolve(true);
        } else if (Date.now() > deadline) {
          clearInterval(timer);
          resolve(false);
        }
      }, 100);
    });
  });
}

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const { txid } = event.notification.data || {};
  if (!txid || !['approve', 'deny'].includes(event.action)) {
    event.waitUntil(self.clients.openWindow('/'));
    return;
  }

  const approve = event.action === 'approve';
  event.waitUntil(
    (async () => {
      if (!await restoreCredentials() && !await requestCredentialsFromClient()) {
        throw new Error('Open the portal on this device to restore your credentials, then retry.');
      }
      const response = await fetch('/api/decide', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        redirect: 'error',
        body: JSON.stringify({
          txid,
          approve,
          device: self.__autheliaPushDevice,
          secret: self.__autheliaPushSecret,
        }),
      });
      if (!response.ok) throw new Error(`Decision failed (HTTP ${response.status}). Open the portal and retry.`);
      const data = await response.json();
      if (!data.resolved) throw new Error('The login request could not be resolved. Start a new login.');
    })().catch((err) => {
      console.error('Notification decision failed', err);
      return self.registration.showNotification('Authelia decision failed', {
        body: err.message || String(err),
        tag: txid,
        data: { txid },
      });
    }),
  );
});