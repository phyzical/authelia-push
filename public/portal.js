// Enrollment + approval logic for the authelia-push portal.
const $ = (id) => document.getElementById(id);

// The enroll URL may carry ?username= and ?code= (Authelia's enroll link and
// `make enroll-code` both build one). Prefill the form so the user only has
// to grant notification permission.
function prefillFromQuery() {
  const query = new URLSearchParams(window.location.search);
  for (const [param, id] of [['username', 'username'], ['code', 'code']]) {
    const value = query.get(param);
    const field = $(id);
    if (value && field && !field.value) field.value = value;
  }
}

// Mobile browsers keep a registered service worker alive for a long time and
// are slow to pick up a changed sw.js. The portal HTML loads this script with
// a ?v= token derived from the asset contents, so the token changes whenever
// sw.js does; passing it here makes each deploy a distinct SW URL, which
// forces the browser to fetch and activate the new worker.
//
// Captured at load time because document.currentScript is only populated
// during synchronous script evaluation, and registerServiceWorker() also runs
// later from the enroll button's click handler.
const ASSET_VERSION = (() => {
  try {
    const src = document.currentScript?.src
      || [...document.getElementsByTagName('script')].find((s) => s.src.includes('portal.js'))?.src;
    return src ? new URL(src, window.location.origin).searchParams.get('v') : null;
  } catch (_) {
    return null;
  }
})();

function serviceWorkerUrl() {
  return ASSET_VERSION ? `/sw.js?v=${ASSET_VERSION}` : '/sw.js';
}

async function registerServiceWorker() {
  if (!('serviceWorker' in navigator)) throw new Error('This browser does not support service workers / web push.');
  return navigator.serviceWorker.register(serviceWorkerUrl(), { scope: '/' });
}

function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  return Uint8Array.from([...raw].map((c) => c.charCodeAt(0)));
}

async function enroll() {
  const status = $('status');
  try {
    const username = $('username').value.trim();
    const name = $('name').value.trim() || 'Web Push Device';
    const code = $('code').value.trim();
    if (!username) throw new Error('Username is required.');
    if (!code) throw new Error('Enrollment code is required.');

    status.textContent = 'Requesting notification permission…';
    const permission = await Notification.requestPermission();
    if (permission !== 'granted') throw new Error('Notification permission was not granted.');

    status.textContent = 'Registering service worker…';
    await registerServiceWorker();

    status.textContent = 'Subscribing to push service…';
    const reg = await navigator.serviceWorker.ready;
    const { vapidPublicKey } = await fetch('/api/config').then((r) => r.json());
    let subscription = await reg.pushManager.getSubscription();
    if (subscription && subscription.options.applicationServerKey) {
      const currentKey = subscription.options.applicationServerKey;
      const expectedKey = urlBase64ToUint8Array(vapidPublicKey);
      const keysMatch = currentKey.length === expectedKey.length &&
        currentKey.every((byte, i) => byte === expectedKey[i]);
      if (!keysMatch) {
        status.textContent = 'VAPID key changed — re-subscribing…';
        await subscription.unsubscribe();
        subscription = null;
      }
    }
    if (!subscription) {
      subscription = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(vapidPublicKey),
      });
    }

    status.textContent = 'Enrolling device…';
    const res = await fetch('/api/enroll', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        name,
        code,
        subscription: subscription.toJSON(),
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Enrollment failed.');

    status.textContent = `Enrolled as ${data.device}. You can now approve Authelia logins from this device.`;
    localStorage.setItem('authelia-push-device', data.device);
    localStorage.setItem('authelia-push-username', username);
    // The per-device secret replaces the shared enrollment token for all
    // later operations (approve/deny, list, revoke).
    localStorage.setItem('authelia-push-secret', data.secret);

    // Give the service worker the secret so it can authenticate approve/deny.
    if (reg.active) reg.active.postMessage({ type: 'authelia-push-credentials', device: data.device, secret: data.secret });
    loadDevices();
  } catch (err) {
    status.textContent = String(err.message || err);
  }
}

// Mint an enrollment code with the shared enrollment token and fill it into
// the code field. The token is used once and never persisted.
async function generateCode() {
  const status = $('code-status');
  status.textContent = '';
  try {
    const username = $('username').value.trim();
    const token = $('enroll-token').value.trim();
    if (!username) throw new Error('Username is required.');
    if (!token) throw new Error('Enrollment token is required.');
    const res = await fetch('/api/enroll-code', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      redirect: 'error',
      body: JSON.stringify({ username, token }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to generate a code.');
    $('code').value = data.code;
    const minutes = Math.round((data.expiresInSeconds || 600) / 60);
    status.textContent = `Code generated for ${data.username}; it expires in about ${minutes} minute(s).`;
  } catch (err) {
    status.textContent = String(err.message || err);
  }
}
window.generateCode = generateCode;

// The device whose secret authenticates management requests. Normally this
// device's own credentials; on a fresh browser the user can paste any
// enrolled device's secret to manage the whole account.
function currentSecret() {
  return localStorage.getItem('authelia-push-secret') || $('secret')?.value?.trim() || '';
}

async function loadDevices() {
  const username = $('username')?.value?.trim() || localStorage.getItem('authelia-push-username');
  const device = localStorage.getItem('authelia-push-device');
  const secret = currentSecret();
  const el = $('devices');
  if (!el) return;
  if (!username || !secret) {
    el.textContent = 'Enter your username and a device secret (this device\'s, or paste one from another enrolled device) to manage devices.';
    return;
  }
  try {
    const params = new URLSearchParams({ username, secret });
    if (device) params.set('device', device);
    const res = await fetch(`/api/devices?${params}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load devices.');
    if (!data.devices.length) {
      el.textContent = 'No devices enrolled.';
      return;
    }
    el.innerHTML = data.devices
      .map((d) => {
        const expires = d.expiresAt ? new Date(d.expiresAt) : null;
        const daysLeft = expires ? Math.ceil((expires.getTime() - Date.now()) / 86400000) : null;
        let expiryNote = '';
        if (d.expired) {
          expiryNote = '<br><span class="muted">Expired — re-enroll to use this device.</span>';
        } else if (daysLeft !== null && daysLeft <= 7) {
          expiryNote = `<br><span class="muted">Expires in ${daysLeft} day(s).</span>`;
        }
        return `<div class="card"><strong>${escapeHtml(d.name)}</strong>${d.device === device ? ' (this device)' : ''}<br>
          <span class="muted">${escapeHtml(d.device)} · enrolled ${new Date(d.createdAt).toLocaleString()}</span>${expiryNote}<br>
          <input class="rename-input" id="rename-${escapeHtml(d.device)}" value="${escapeHtml(d.name)}" maxlength="64">
          <button onclick="renameDevice('${escapeHtml(d.device)}')">Rename</button>
          ${d.device === device ? '' : `<button class="deny" onclick="deleteDevice('${escapeHtml(d.device)}')">Remove</button>`}</div>`;
      })
      .join('');
  } catch (err) {
    el.textContent = String(err.message || err);
  }
}

async function renameDevice(targetDevice) {
  const secret = currentSecret();
  const status = $('device-status');
  status.textContent = '';
  try {
    if (!secret) throw new Error('Provide a device secret to manage devices.');
    const name = $(`rename-${targetDevice}`).value.trim();
    if (!name) throw new Error('Device name is required.');
    const res = await fetch(`/api/devices/${encodeURIComponent(targetDevice)}/name`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      redirect: 'error',
      body: JSON.stringify({ name, secret }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to rename device.');
    await loadDevices();
  } catch (err) {
    status.textContent = String(err.message || err);
  }
}
window.renameDevice = renameDevice;

async function deleteDevice(targetDevice) {
  const device = localStorage.getItem('authelia-push-device');
  const secret = currentSecret();
  const status = $('device-status');
  status.textContent = '';
  try {
    if (!secret) throw new Error('Provide a device secret to manage devices.');
    const res = await fetch(`/api/devices/${encodeURIComponent(targetDevice)}/delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      redirect: 'error',
      // Older clients only send `device` when revoking their own device.
      body: JSON.stringify(device ? { device, secret } : { secret }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to remove device.');
    if (!data.deleted) throw new Error('The device was not removed. Refresh the device list and retry.');
    await loadDevices();
  } catch (err) {
    status.textContent = String(err.message || err);
  }
}
window.deleteDevice = deleteDevice;

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

// If we're on the root page (not /enroll), show pending approvals when the
// portal is open in a tab. This is a convenience; the service worker also
// shows notifications even when the portal is closed.
async function pollPending() {
  const el = $('pending');
  if (!el) return;
  try {
    const res = await fetch('/api/pending');
    if (!res.ok) throw new Error(`Failed to load approvals (HTTP ${res.status}).`);
    const data = await res.json();
    if (!data.pending.length) {
      el.innerHTML = '<span class="muted">No pending approvals.</span>';
      return;
    }
    el.innerHTML = data.pending
      .map(
        (t) => `<div class="card">
          <strong>${escapeHtml(t.username)}</strong> wants to sign in<br>
          <span class="muted">from ${escapeHtml(t.ipaddr)} · ${escapeHtml(t.deviceName || t.device)}</span><br>
          <button onclick="decide('${escapeHtml(t.txid)}', true)">Approve</button>
          <button class="deny" onclick="decide('${escapeHtml(t.txid)}', false)">Deny</button>
        </div>`,
      )
      .join('');
  } catch (err) {
    el.textContent = String(err.message || err);
  }
}

async function decide(txid, approve) {
  const device = localStorage.getItem('authelia-push-device');
  const secret = localStorage.getItem('authelia-push-secret');
  try {
    const res = await fetch('/api/decide', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ txid, approve, device, secret }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to send decision.');
    if (!data.resolved) throw new Error('The login request could not be resolved. Start a new login.');
    await pollPending();
  } catch (err) {
    $('pending').textContent = String(err.message || err);
  }
}
window.decide = decide;

// The service worker may be restarted at any time and loses its in-memory
// credentials; hand them back whenever it asks (e.g. before posting a
// notification approve/deny decision).
if ('serviceWorker' in navigator) {
  const syncCredentials = (worker) => {
    const device = localStorage.getItem('authelia-push-device');
    const secret = localStorage.getItem('authelia-push-secret');
    if (device && secret && worker) {
      worker.postMessage({ type: 'authelia-push-credentials', device, secret });
    }
  };
  navigator.serviceWorker.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'authelia-push-credentials-request') {
      syncCredentials(event.source);
    }
  });
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    syncCredentials(navigator.serviceWorker.controller);
  });
  registerServiceWorker()
    .then(() => navigator.serviceWorker.ready)
    .then((reg) => syncCredentials(reg.active))
    .catch((err) => {
      console.error('Service worker registration failed', err);
      const status = $('status') || $('pending');
      if (status) status.textContent = String(err.message || err);
    });
}

if ($('username') || $('code')) prefillFromQuery();

const enrollBtn = $('enroll');
if (enrollBtn) enrollBtn.addEventListener('click', enroll);
const loadBtn = $('load-devices');
if (loadBtn) loadBtn.addEventListener('click', loadDevices);
const generateBtn = $('generate-code');
if (generateBtn) generateBtn.addEventListener('click', generateCode);
if ($('devices')) loadDevices();
if ($('pending')) {
  pollPending();
  setInterval(pollPending, 3000);
}