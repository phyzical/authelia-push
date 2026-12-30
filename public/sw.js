// Service worker: receives Authelia login-approval pushes and lets the user
// approve or deny without opening the portal.
self.addEventListener('push', (event) => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch (_) {}

  const title = 'Authelia login request';
  const options = {
    body: `${payload.username || 'A user'} is trying to sign in from ${payload.ipaddr || 'an unknown IP'}.`,
    data: {
      txid: payload.txid,
      username: payload.username,
      ipaddr: payload.ipaddr,
    },
    actions: [
      { action: 'approve', title: 'Approve' },
      { action: 'deny', title: 'Deny' },
    ],
    requireInteraction: true,
    tag: payload.txid || 'duo-shim',
  };

  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const { txid } = event.notification.data || {};
  if (!txid) return;

  const approve = event.action === 'approve';
  event.waitUntil(
    fetch('/api/decide', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        txid,
        approve,
        device: self.__duoShimDevice,
        secret: self.__duoShimSecret,
      }),
    }),
  );
});

// The enrollment page hands the SW its per-device credentials so it can
// authenticate approve/deny decisions from notification actions.
self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'duo-shim-credentials') {
    self.__duoShimDevice = event.data.device;
    self.__duoShimSecret = event.data.secret;
  }
});