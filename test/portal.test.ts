import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../public/portal.js', import.meta.url), 'utf8');

function portalHarness(
  fetch: (url: string, options?: RequestInit) => Promise<Response>,
  opts?: {
    storage?: [string, string][];
    extraElements?: Record<string, { textContent: string; innerHTML: string; value?: string }>;
    search?: string;
  },
) {
  const storage = new Map(opts?.storage ?? [
    ['duoshim-device', 'DP-CURRENT'],
    ['duoshim-secret', 'current-secret'],
    ['duoshim-username', 'alice'],
  ]);
  const elements = new Map<string, { textContent: string; innerHTML: string; value?: string }>(
    Object.entries(opts?.extraElements ?? {}),
  );
  const window = {
    deleteDevice: async (_device: string) => {},
    location: { search: opts?.search ?? '' },
  };
  // Elements that register click handlers (e.g. the Load button).
  const clickHandlers = new Map<string, () => void>();
  const element = (id: string) => {
    let el = elements.get(id);
    if (!el) {
      // Elements the script probes for (e.g. the secret input) may not be
      // pre-seeded; create them on demand so bindings still register.
      el = { textContent: '', innerHTML: '' };
      elements.set(id, el);
    }
    if (!('addEventListener' in el)) {
      el.addEventListener = (type: string, fn: () => void) => {
        if (type === 'click') clickHandlers.set(id, fn);
      };
    }
    return el;
  };
  // The enroll page pre-creates these; the root page does not. They must
  // exist before the script runs so its page-init bindings register.
  const devices = { textContent: '', innerHTML: 'Original device list' };
  const status = { textContent: '', innerHTML: '' };
  elements.set('devices', devices);
  elements.set('device-status', status);
  runInNewContext(source, {
    document: { getElementById: element },
    localStorage: {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
    },
    navigator: {},
    window,
    fetch,
    // The vm context has no globals of its own; provide the ones portal.js
    // uses. The poller's interval is stubbed so no timer outlives the test.
    URLSearchParams,
    URL,
    setInterval: () => 0,
    clearInterval: () => {},
  });
  // The script's page-init auto-load runs asynchronously; let it settle so
  // tests can distinguish init requests from explicit ones.
  const settled = new Promise((resolve) => setTimeout(resolve, 10));
  return {
    settled,
    remove: window.deleteDevice, storage, devices, status, elements,
    clickable: (id: string) => ({
      click: () => {
        const handler = clickHandlers.get(id);
        assert.ok(handler, `No click handler registered for ${id}`);
        handler();
      },
    }),
  };
}

test('portal removal sends the current device credentials and refreshes the list', async () => {
  const requests: { url: string; options?: RequestInit }[] = [];
  const portal = portalHarness(async (url, options) => {
    requests.push({ url, options });
    return Response.json(options?.method === 'POST'
      ? { deleted: true }
      : { devices: [{ device: 'DP-CURRENT', name: 'Current', createdAt: '2026-01-01' }] });
  });
  await portal.settled;
  const initCount = requests.length;
  await portal.remove('DP-OLD');
  // The refresh triggered by removal is async; let it settle.
  await new Promise((r) => setTimeout(r, 50));
  const delIndex = requests.findIndex((r) => r.url === '/api/devices/DP-OLD/delete');
  assert.ok(delIndex >= initCount, 'removal request must come after page-init requests');
  assert.deepEqual(JSON.parse(String(requests[delIndex].options?.body)), {
    device: 'DP-CURRENT', secret: 'current-secret',
  });
  const refresh = requests.slice(delIndex + 1).find((r) => r.url.startsWith('/api/devices?'));
  assert.ok(refresh, `device list must refresh after removal (saw: ${requests.map((r) => r.url).join(', ')})`);
  assert.match(portal.devices.innerHTML, /DP-CURRENT/);
  assert.doesNotMatch(portal.devices.innerHTML, /DP-OLD/);
  assert.equal(portal.status.textContent, '');
  assert.equal(portal.storage.get('duoshim-secret'), 'current-secret');
});

for (const failure of ['rejected', 'unresolved', 'network']) {
  test(`portal preserves credentials and device list when removal is ${failure}`, async () => {
    let requests = 0;
    const portal = portalHarness(async () => {
      requests++;
      if (failure === 'network') throw new Error('Network unavailable');
      if (failure === 'rejected') return Response.json({ error: 'invalid device secret' }, { status: 403 });
      return Response.json({ deleted: false });
    });
    await portal.settled;
    const initCount = requests;
    await portal.remove('DP-OLD');
    assert.equal(requests, initCount + 1);
    assert.equal(portal.storage.get('duoshim-device'), 'DP-CURRENT');
    assert.equal(portal.storage.get('duoshim-secret'), 'current-secret');
    assert.equal(portal.devices.innerHTML, 'Original device list');
    assert.match(portal.status.textContent, /invalid device secret|not removed|Network unavailable/);
  });
}

test('a fresh browser can manage all devices with a pasted secret', async () => {
  const requests: { url: string; options?: RequestInit }[] = [];
  const respond = async (_url: string, options?: RequestInit) => {
    requests.push({ url: _url, options });
    return Response.json({
      devices: [
        { device: 'DP-OTHER', name: 'Tablet', createdAt: '2026-01-01' },
        { device: 'DP-OLD', name: 'Old Phone', createdAt: '2026-01-02' },
      ],
    });
  };
  // No localStorage credentials; the user typed a secret into the form. The
  // Load button element must exist before the script runs so it can bind.
  const portal = portalHarness(respond, {
    storage: [
      ['duoshim-username', 'alice'],
      ['secret-input', 'pasted-secret'],
    ],
    extraElements: {
      secret: { textContent: '', innerHTML: '', value: 'pasted-secret' },
      username: { textContent: '', innerHTML: '', value: 'alice' },
      'load-devices': { textContent: '', innerHTML: '' },
    },
  });

  // The script auto-loads on page init (async); the Load button re-fetches.
  await portal.settled;
  await new Promise((r) => setTimeout(r, 50));
  const listRequests = () => requests.filter((r) => new URL(r.url, 'http://localhost').pathname === '/api/devices');
  assert.ok(listRequests().length >= 1, `page init should auto-load the device list (saw: ${requests.map((r) => r.url).join(', ')})`);
  portal.clickable('load-devices').click();
  await new Promise((r) => setTimeout(r, 50));
  const url = new URL(listRequests().at(-1).url, 'http://localhost');
  assert.equal(url.pathname, '/api/devices');
  assert.equal(url.searchParams.get('username'), 'alice');
  assert.equal(url.searchParams.get('secret'), 'pasted-secret');
  assert.equal(url.searchParams.get('device'), null);
  assert.match(portal.devices.innerHTML, /Tablet/);
  assert.match(portal.devices.innerHTML, /Old Phone/);
  // Nothing is marked "this device" on an unenrolled browser.
  assert.doesNotMatch(portal.devices.innerHTML, /this device/);

  // Removal from this browser sends only the secret (no device id).
  await portal.remove('DP-OLD');
  await new Promise((r) => setTimeout(r, 10));
  const del = requests.find((r) => r.url === '/api/devices/DP-OLD/delete');
  assert.ok(del, 'removal request must be sent');
  assert.deepEqual(JSON.parse(String(del.options?.body)), { secret: 'pasted-secret' });
});

test('the enroll page can mint an enrollment code with the shared token', async () => {
  const requests: { url: string; options?: RequestInit }[] = [];
  const respond = async (url: string, options?: RequestInit) => {
    requests.push({ url, options });
    if (url === '/api/enroll-code') {
      return Response.json({ username: 'alice', code: 'CODE123', expiresInSeconds: 600 });
    }
    return Response.json({ devices: [] });
  };
  const portal = portalHarness(respond, {
    storage: [['duoshim-username', 'alice']],
    extraElements: {
      username: { textContent: '', innerHTML: '', value: 'alice' },
      'enroll-token': { textContent: '', innerHTML: '', value: 'the-token' },
      code: { textContent: '', innerHTML: '', value: '' },
      'generate-code': { textContent: '', innerHTML: '' },
      'code-status': { textContent: '', innerHTML: '' },
    },
  });
  await portal.settled;
  portal.clickable('generate-code').click();
  await new Promise((r) => setTimeout(r, 50));

  const mint = requests.find((r) => r.url === '/api/enroll-code');
  assert.ok(mint, 'an enrollment code request must be sent');
  assert.equal(mint.options?.method, 'POST');
  assert.deepEqual(JSON.parse(String(mint.options?.body)), {
    username: 'alice', token: 'the-token',
  });
  // The generated code lands in the enrollment code field, ready to submit.
  assert.equal(portal.elements.get('code').value, 'CODE123');
  assert.match(portal.elements.get('code-status').textContent, /expires in about 10 minute/);
  // The token is never persisted to storage.
  assert.equal(
    [...portal.storage.keys()].find((k) => portal.storage.get(k) === 'the-token'),
    undefined,
  );
});

test('a rejected enrollment token is reported without filling the code', async () => {
  const portal = portalHarness(async () => Response.json({ error: 'invalid enrollment token' }, { status: 403 }), {
    storage: [['duoshim-username', 'alice']],
    extraElements: {
      username: { textContent: '', innerHTML: '', value: 'alice' },
      'enroll-token': { textContent: '', innerHTML: '', value: 'wrong-token' },
      code: { textContent: '', innerHTML: '', value: 'existing-code' },
      'generate-code': { textContent: '', innerHTML: '' },
      'code-status': { textContent: '', innerHTML: '' },
    },
  });
  await portal.settled;
  portal.clickable('generate-code').click();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(portal.elements.get('code').value, 'existing-code');
  assert.match(portal.elements.get('code-status').textContent, /invalid enrollment token/);
});

test('the enroll page prefills the username and code from the enroll URL', async () => {
  const portal = portalHarness(async () => Response.json({ devices: [] }), {
    storage: [],
    search: '?username=liz&code=CODE%20FROM%20AUTHHELIA',
    extraElements: {
      username: { textContent: '', innerHTML: '', value: '' },
      code: { textContent: '', innerHTML: '', value: '' },
    },
  });
  await portal.settled;
  assert.equal(portal.elements.get('username').value, 'liz');
  assert.equal(portal.elements.get('code').value, 'CODE FROM AUTHHELIA');
});

test('the enroll page does not overwrite a prefilled username', async () => {
  const portal = portalHarness(async () => Response.json({ devices: [] }), {
    storage: [],
    search: '?username=liz',
    extraElements: {
      username: { textContent: '', innerHTML: '', value: 'already-typed' },
    },
  });
  await portal.settled;
  assert.equal(portal.elements.get('username').value, 'already-typed');
});
