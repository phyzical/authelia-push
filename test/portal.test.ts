import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../public/portal.js', import.meta.url), 'utf8');

function portalHarness(fetch: (url: string, options?: RequestInit) => Promise<Response>) {
  const storage = new Map([
    ['duoshim-device', 'DP-CURRENT'],
    ['duoshim-secret', 'current-secret'],
    ['duoshim-username', 'alice'],
  ]);
  const elements = new Map<string, { textContent: string; innerHTML: string }>();
  const window = { deleteDevice: async (_device: string) => {} };
  runInNewContext(source, {
    document: { getElementById: (id: string) => elements.get(id) },
    localStorage: {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
    },
    navigator: {},
    window,
    fetch,
  });
  const devices = { textContent: '', innerHTML: 'Original device list' };
  const status = { textContent: '', innerHTML: '' };
  elements.set('devices', devices);
  elements.set('device-status', status);
  return { remove: window.deleteDevice, storage, devices, status };
}

test('portal removal sends the current device credentials and refreshes the list', async () => {
  const requests: { url: string; options?: RequestInit }[] = [];
  const portal = portalHarness(async (url, options) => {
    requests.push({ url, options });
    return Response.json(options?.method === 'POST'
      ? { deleted: true }
      : { devices: [{ device: 'DP-CURRENT', name: 'Current', createdAt: '2026-01-01' }] });
  });
  await portal.remove('DP-OLD');
  assert.equal(requests[0].url, '/api/devices/DP-OLD/delete');
  assert.deepEqual(JSON.parse(String(requests[0].options?.body)), {
    device: 'DP-CURRENT', secret: 'current-secret',
  });
  assert.equal(requests.length, 2);
  assert.match(requests[1].url, /^\/api\/devices\?/);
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
    await portal.remove('DP-OLD');
    assert.equal(requests, 1);
    assert.equal(portal.storage.get('duoshim-device'), 'DP-CURRENT');
    assert.equal(portal.storage.get('duoshim-secret'), 'current-secret');
    assert.equal(portal.devices.innerHTML, 'Original device list');
    assert.match(portal.status.textContent, /invalid device secret|not removed|Network unavailable/);
  });
}
