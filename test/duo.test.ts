import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import express from 'express';
import { canonicalString, signRequest, parseAuthHeader, safeCompareSig, dateWithinWindow } from '../src/duo/signing.js';
import { Store } from '../src/duo/store.js';
import { duoRouter } from '../src/duo/api.js';
import { internalOnlyGuard } from '../src/duo/internalOnly.js';
import { portalRouter } from '../src/portal/portal.js';
import { initPush, setSender } from '../src/push/push.js';
import { createTransaction, getTransaction, listPendingTransactions, removeTransaction } from '../src/duo/transactions.js';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const IKEY = 'IKEYTEST123456';
const SKEY = 'secretkey1234567890';
const HOST = 'authelia-push.test';

function duoHeaders(method: string, path: string, params: Record<string, string>, nonce: string) {
  const date = new Date().toUTCString();
  const sig = signRequest(SKEY, method, HOST, path, nonce, params);
  return {
    authorization: `Duo auth=${IKEY}:${sig}, host=${HOST}, date=${date}, app=Test, nonce=${nonce}`,
    'content-type': 'application/x-www-form-urlencoded',
  };
}

function makeApp() {
  const dir = mkdtempSync(join(tmpdir(), 'authelia-push-'));
  const store = new Store(join(dir, 'store.json'));
  const app = express();
  app.use(express.json());
  app.use(duoRouter({ integrationKey: IKEY, secretKey: SKEY, hostname: HOST, store, deviceMaxAgeDays: 0 }));
  app.use(portalRouter({ store, enrollToken: 'tok', vapidPublicKey: 'pub', deviceMaxAgeDays: 0 }));
  return { app, store, dir };
}

test('canonical string matches Duo spec ordering', () => {
  const s = canonicalString('POST', HOST, '/auth/v2/auth', 'nonce1', { username: 'bob', device: 'DP1' });
  assert.equal(s, `POST\n${HOST}\n/auth/v2/auth\nnonce1\ndevice=DP1&username=bob`);
});

test('signature verification round-trips and rejects tampering', () => {
  const params = { username: 'bob', ipaddr: '1.2.3.4' };
  const sig = signRequest(SKEY, 'POST', HOST, '/auth/v2/auth', 'n1', params);
  assert.ok(safeCompareSig(sig, signRequest(SKEY, 'POST', HOST, '/auth/v2/auth', 'n1', params)));
  assert.ok(!safeCompareSig(sig, signRequest('wrong', 'POST', HOST, '/auth/v2/auth', 'n1', params)));
});

test('parseAuthHeader extracts fields', () => {
  const hdr = parseAuthHeader(`Duo auth=${IKEY}:abc, host=${HOST}, date=${new Date().toUTCString()}, app=T, nonce=n2`);
  assert.equal(hdr?.ikey, IKEY);
  assert.equal(hdr?.signature, 'abc');
  assert.equal(hdr?.nonce, 'n2');
});

test('date window rejects stale requests', () => {
  assert.ok(dateWithinWindow(new Date().toUTCString()));
  assert.ok(!dateWithinWindow(new Date(Date.now() - 10 * 60 * 1000).toUTCString()));
});

test('ping works unauthenticated; signed endpoints reject bad auth', async () => {
  const { app, dir } = makeApp();
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    let res = await fetch(`http://127.0.0.1:${port}/auth/v2/ping`);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).stat, 'OK');

    res = await fetch(`http://127.0.0.1:${port}/auth/v2/check`);
    assert.equal(res.status, 401);

    res = await fetch(`http://127.0.0.1:${port}/auth/v2/check`, {
      headers: duoHeaders('GET', '/auth/v2/check', {}, 'nonce-a'),
    });
    assert.equal(res.status, 200);

    // Replay same nonce -> rejected.
    res = await fetch(`http://127.0.0.1:${port}/auth/v2/check`, {
      headers: duoHeaders('GET', '/auth/v2/check', {}, 'nonce-a'),
    });
    assert.equal(res.status, 401);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Authelia-style Basic requests authenticate check and form POSTs', async () => {
  const { app, store, dir } = makeApp();
  store.addDevice('alice', 'Phone', 'webpush', {
    endpoint: 'https://push.example/x',
    keys: { p256dh: 'a', auth: 'b' },
  });
  const server = app.listen(0);
  const port = (server.address() as any).port;
  const date = new Date().toUTCString().replace('GMT', '+0000');
  const headers = (method: string, path: string, canonicalParams: string, secret = SKEY, requestDate = date, host = HOST) => {
    const canonical = `${requestDate}\n${method}\n${host}\n${path}\n${canonicalParams}`;
    const signature = createHmac('sha512', secret).update(canonical).digest('hex');
    return {
      authorization: `Basic ${Buffer.from(`${IKEY}:${signature}`).toString('base64')}`,
      date: requestDate,
      'content-type': 'application/x-www-form-urlencoded',
    };
  };
  try {
    const url = `http://127.0.0.1:${port}`;
    const checkHeaders = headers('GET', '/auth/v2/check', '');
    assert.equal((await fetch(`${url}/auth/v2/check`, { headers: checkHeaders })).status, 200);
    // Duo's Basic format does not have a nonce; identical requests can occur in the same second.
    assert.equal((await fetch(`${url}/auth/v2/check`, { headers: checkHeaders })).status, 200);
    assert.equal((await fetch(`${url}/auth/v2/check`, {
      headers: headers('GET', '/auth/v2/check', '', 'wrong'),
    })).status, 401);
    assert.equal((await fetch(`${url}/auth/v2/check`, {
      headers: headers('GET', '/auth/v2/check', '', SKEY, date, 'wrong.example'),
    })).status, 401);
    const stale = new Date(Date.now() - 600_000).toUTCString().replace('GMT', '+0000');
    assert.equal((await fetch(`${url}/auth/v2/check`, {
      headers: headers('GET', '/auth/v2/check', '', SKEY, stale),
    })).status, 401);

    const preauth = await fetch(`${url}/auth/v2/preauth`, {
      method: 'POST',
      headers: headers('POST', '/auth/v2/preauth', 'device=a&device=z&username=alice'),
      body: 'username=alice&device=z&device=a',
    });
    assert.equal(preauth.status, 200);
    assert.equal((await preauth.json()).response.devices.length, 1);
    const tampered = await fetch(`${url}/auth/v2/preauth`, {
      method: 'POST',
      headers: headers('POST', '/auth/v2/preauth', 'username=alice'),
      body: 'username=bob',
    });
    assert.equal(tampered.status, 401);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('invalid legacy signature cannot consume a valid request nonce', async () => {
  const { app, dir } = makeApp();
  const server = app.listen(0);
  const port = (server.address() as any).port;
  const url = `http://127.0.0.1:${port}/auth/v2/check`;
  const headers = duoHeaders('GET', '/auth/v2/check', {}, 'nonce-not-poisoned');
  try {
    const invalidSignature = { ...headers, authorization: headers.authorization.replace(`${IKEY}:`, `${IKEY}:x`) };
    assert.equal((await fetch(url, { headers: invalidSignature })).status, 401);
    assert.equal((await fetch(url, { headers })).status, 200);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('preauth lists enrolled devices with push capability', async () => {
  const { app, store, dir } = makeApp();
  store.addDevice('alice', 'Phone', 'webpush', {
    endpoint: 'https://push.example/x',
    keys: { p256dh: 'a', auth: 'b' },
  });
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    const params = { username: 'alice' };
    const res = await fetch(`http://127.0.0.1:${port}/auth/v2/preauth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/preauth', params, 'nonce-p1'),
      body: new URLSearchParams(params).toString(),
    });
    const body = await res.json();
    assert.equal(body.stat, 'OK', JSON.stringify(body));
    assert.equal(body.response.result, 'auth');
    assert.equal(body.response.devices.length, 1);
    assert.deepEqual(body.response.devices[0].capabilities, ['push']);
    assert.ok(body.response.enroll_portal_url.includes('/enroll'));
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('preauth returns enroll result with portal URL when user has no devices', async () => {
  const { app, dir } = makeApp();
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    const params = { username: 'nobody' };
    const res = await fetch(`http://127.0.0.1:${port}/auth/v2/preauth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/preauth', params, 'nonce-p2'),
      body: new URLSearchParams(params).toString(),
    });
    const body = await res.json();
    assert.equal(body.stat, 'OK', JSON.stringify(body));
    // Authelia only forwards enroll_portal_url on the 'enroll' result path.
    assert.equal(body.response.result, 'enroll');
    assert.ok(body.response.enroll_portal_url.includes('/enroll'));
    assert.ok(body.response.enroll_portal_url.includes('username=nobody'));
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the portal lists pending approvals so an open tab can decide them', async (t) => {
  t.mock.method(console, 'info', () => {});
  const { app, store, dir } = makeApp();
  const { record: dev } = store.addDevice('alice', 'Phone', 'webpush', {
    endpoint: 'https://push.example/x',
    keys: { p256dh: 'a', auth: 'b' },
  });
  setSender(async () => true);
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    const params = { username: 'alice', device: dev.device, ipaddr: '9.9.9.9', factor: 'push' };
    const authPromise = fetch(`http://127.0.0.1:${port}/auth/v2/auth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/auth', params, 'nonce-pending1'),
      body: new URLSearchParams(params).toString(),
    });

    let pending: { pending: { txid: string; username: string; ipaddr: string; deviceName: string }[] } = { pending: [] };
    for (let i = 0; i < 40 && pending.pending.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 50));
      const res = await fetch(`http://127.0.0.1:${port}/api/pending`);
      assert.equal(res.status, 200);
      pending = await res.json();
    }
    assert.equal(pending.pending.length, 1);
    assert.equal(pending.pending[0].username, 'alice');
    assert.equal(pending.pending[0].ipaddr, '9.9.9.9');
    assert.equal(pending.pending[0].deviceName, 'Phone');

    // The listing is read-only: deciding still requires the device secret.
    const res = await fetch(`http://127.0.0.1:${port}/api/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ txid: pending.pending[0].txid, approve: true, device: dev.device, secret: 'wrong' }),
    });
    assert.equal(res.status, 403, 'listing pending approvals must not allow deciding without the secret');

    await authPromise;
  } finally {
    setSender(null);
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('JSON approval reaches the portal after the Duo middleware', async () => {
  const { app, store, dir } = makeApp();
  const { record, secret } = store.addDevice('approval-user', 'Phone', 'webpush', {
    endpoint: 'https://push.example/approval',
    keys: { p256dh: 'a', auth: 'b' },
  });
  const tx = createTransaction(record.username, record.device, record.name, '9.9.9.9');
  const server = app.listen(0);
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  try {
    const res = await fetch(`http://127.0.0.1:${address.port}/api/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ txid: tx.txid, approve: true, device: record.device, secret }),
      signal: AbortSignal.timeout(1000),
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { resolved: true, status: 'allowed' });
    assert.equal(getTransaction(tx.txid)?.status, 'allowed');
  } finally {
    server.closeAllConnections();
    server.close();
    removeTransaction(tx.txid);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('auth blocks until decision and returns allow', async (t) => {
  const info = t.mock.method(console, 'info', () => {});
  const { app, store, dir } = makeApp();
  const { record: dev, secret } = store.addDevice('alice', 'Phone', 'webpush', {
    endpoint: 'https://push.example/x',
    keys: { p256dh: 'a', auth: 'b' },
  });
  // Stub the actual push delivery so the test does not hit the network.
  setSender(async () => true);
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    const params = { username: 'alice', device: dev.device, ipaddr: '9.9.9.9', factor: 'push' };
    const authPromise = fetch(`http://127.0.0.1:${port}/auth/v2/auth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/auth', params, 'nonce-auth1'),
      body: new URLSearchParams(params).toString(),
    });

    // Wait for the transaction to appear, then approve it via the portal API.
    let pending = [];
    for (let i = 0; i < 40 && pending.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 50));
      pending = listPendingTransactions();
    }
    assert.equal(pending.length, 1);
    assert.equal(pending[0].deviceName, 'Phone');
    const res = await fetch(`http://127.0.0.1:${port}/api/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ txid: pending[0].txid, approve: true, device: dev.device, secret }),
    });
    assert.equal(res.status, 200);

    const authRes = await authPromise;
    const body = await authRes.json();
    assert.equal(body.response.result, 'allow');
    for (const message of [
      'Duo push started',
      'Duo push accepted by push service',
      'Push decision processed',
      'Duo push completed',
      'Duo auth response sent',
    ]) {
      const call = info.mock.calls.find((entry) => entry.arguments[0] === message);
      assert.ok(call, `Missing lifecycle log: ${message}`);
      assert.equal(call.arguments[1].txid, pending[0].txid);
      assert.equal(call.arguments[1].device, dev.device);
    }
    assert.ok(!JSON.stringify(info.mock.calls.map((call) => call.arguments)).includes(secret));
  } finally {
    setSender(null);
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('decide requires the target device secret and rejects mismatches', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {});
  const { app, store, dir } = makeApp();
  const { record: dev } = store.addDevice('alice', 'Phone', 'webpush', {
    endpoint: 'https://push.example/x',
    keys: { p256dh: 'a', auth: 'b' },
  });
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    const post = (body: object) =>
      fetch(`http://127.0.0.1:${port}/api/decide`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });

    // Missing credentials.
    assert.equal((await post({ txid: 'nope', approve: true })).status, 400);
    // Unknown transaction.
    assert.equal((await post({ txid: 'nope', approve: true, device: dev.device, secret: 'x' })).status, 404);
    assert.deepEqual(warn.mock.calls.map((call) => call.arguments), [
      ['Push decision rejected', {
        txid: 'nope', device: undefined, status: 400, error: 'device and secret are required',
      }],
      ['Push decision rejected', {
        txid: 'nope', device: dev.device, status: 404, error: 'unknown or expired transaction',
      }],
    ]);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('enroll requires a valid enrollment code and issues a per-device secret', async () => {
  const { app, store, dir } = makeApp();
  const server = app.listen(0);
  const port = (server.address() as any).port;
  const post = (path: string, body: object) =>
    fetch(`http://127.0.0.1:${port}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
  try {
    // Enrollment without a code is rejected.
    assert.equal(
      (await post('/api/enroll', { username: 'alice', subscription: { endpoint: 'https://p/x', keys: { p256dh: 'a', auth: 'b' } } })).status,
      400,
    );

    // Minting a code requires a username.
    assert.equal(
      (await post('/api/enroll-code', { token: 'tok' })).status,
      400,
    );

    // Mint a code (requires the enrollment token).
    const codeRes = await post('/api/enroll-code', { username: 'alice', token: 'tok' });
    assert.equal(codeRes.status, 200);
    const { code } = await codeRes.json();
    assert.ok(code);

    // A code for the wrong username is rejected.
    assert.equal(
      (await post('/api/enroll', { username: 'bob', code, subscription: { endpoint: 'https://p/x', keys: { p256dh: 'a', auth: 'b' } } })).status,
      403,
    );

    // Enroll via the portal API with the correct code.
    const enrollRes = await post('/api/enroll', {
      username: 'alice',
      name: 'Phone',
      code,
      subscription: { endpoint: 'https://push.example/x', keys: { p256dh: 'a', auth: 'b' } },
    });
    const enrolled = await enrollRes.json();
    assert.equal(enrollRes.status, 200);
    assert.ok(enrolled.secret, 'enrollment must return a per-device secret');
    assert.ok(store.verifyDeviceSecret(enrolled.device, enrolled.secret));
    assert.ok(!store.verifyDeviceSecret(enrolled.device, 'wrong'));

    // The same code cannot be reused.
    assert.equal(
      (await post('/api/enroll', { username: 'alice', code, subscription: { endpoint: 'https://p/y', keys: { p256dh: 'a', auth: 'b' } } })).status,
      403,
    );

    // List devices requires the secret.
    const listUrl = `/api/devices?username=alice&device=${enrolled.device}&secret=${enrolled.secret}`;
    assert.equal((await fetch(`http://127.0.0.1:${port}${listUrl}`)).status, 200);
    const badList = `/api/devices?username=alice&device=${enrolled.device}&secret=nope`;
    assert.equal((await fetch(`http://127.0.0.1:${port}${badList}`)).status, 403);

    // Without a device id, any of the user's device secrets authenticates
    // (lets a fresh browser manage the whole account).
    const other = store.addDevice('alice', 'Tablet', 'webpush', {
      endpoint: 'https://push.example/y',
      keys: { p256dh: 'c', auth: 'd' },
    });
    const anyDeviceList = `/api/devices?username=alice&secret=${other.secret}`;
    const anyListRes = await fetch(`http://127.0.0.1:${port}${anyDeviceList}`);
    assert.equal(anyListRes.status, 200);
    assert.equal((await anyListRes.json()).devices.length, 2);
    const wrongUserList = `/api/devices?username=bob&secret=${other.secret}`;
    assert.equal((await fetch(`http://127.0.0.1:${port}${wrongUserList}`)).status, 403);
    const badAnyList = `/api/devices?username=alice&secret=nope`;
    assert.equal((await fetch(`http://127.0.0.1:${port}${badAnyList}`)).status, 403);

    // Revoke requires the secret.
    const del = (secret: string) =>
      fetch(`http://127.0.0.1:${port}/api/devices/${enrolled.device}/delete`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ secret }),
      });
    assert.equal((await del('wrong')).status, 403);
    assert.equal((await del(enrolled.secret)).status, 200);
    assert.equal(store.findDevice(enrolled.device), undefined);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('device rename requires the device secret and updates Duo preauth', async () => {
  const { app, store, dir } = makeApp();
  const subscription = { endpoint: 'https://push.example/device', keys: { p256dh: 'a', auth: 'b' } };
  const dev = store.addDevice('alice', 'Web Push Device', 'webpush', subscription);
  const server = app.listen(0);
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  const rename = (name: string, secret: string) => fetch(`${base}/api/devices/${dev.record.device}/name`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name, secret }),
  });
  try {
    assert.equal((await rename('Pixel 9', 'wrong')).status, 403);
    assert.equal(store.findDevice(dev.record.device)?.name, 'Web Push Device');
    assert.equal((await rename('  ', dev.secret)).status, 400);
    assert.equal((await rename('Pixel 9', dev.secret)).status, 200);
    assert.equal(store.findDevice(dev.record.device)?.name, 'Pixel 9');

    const params = { username: 'alice' };
    const preauth = await fetch(`${base}/auth/v2/preauth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/preauth', params, 'nonce-after-rename'),
      body: new URLSearchParams(params).toString(),
    });
    const body = await preauth.json();
    assert.equal(body.response.devices[0].display_name, 'Pixel 9');
  } finally {
    server.closeAllConnections();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('device removal authenticates the requester and updates Duo preauth', async () => {
  const { app, store, dir } = makeApp();
  const subscription = { endpoint: 'https://push.example/device', keys: { p256dh: 'a', auth: 'b' } };
  const current = store.addDevice('alice', 'Current', 'webpush', subscription);
  const old = store.addDevice('alice', 'Old', 'webpush', subscription);
  const other = store.addDevice('bob', 'Other user', 'webpush', subscription);
  const server = app.listen(0);
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  const remove = (target: string, device: string, secret: string) => fetch(`${base}/api/devices/${target}/delete`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ device, secret }),
  });
  try {
    assert.equal((await remove(old.record.device, current.record.device, 'wrong')).status, 403);
    assert.ok(store.findDevice(old.record.device));
    assert.equal((await remove(other.record.device, current.record.device, current.secret)).status, 403);
    assert.ok(store.findDevice(other.record.device));
    assert.equal((await remove(old.record.device, current.record.device, current.secret)).status, 200);
    assert.equal(store.findDevice(old.record.device), undefined);
    assert.equal(store.getSubscription(old.record.device), undefined);
    assert.ok(store.verifyDeviceSecret(current.record.device, current.secret));
    assert.equal((await remove(old.record.device, current.record.device, current.secret)).status, 404);

    const params = { username: 'alice' };
    const preauth = await fetch(`${base}/auth/v2/preauth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/preauth', params, 'nonce-after-removal'),
      body: new URLSearchParams(params).toString(),
    });
    const body = await preauth.json();
    assert.deepEqual(body.response.devices.map((d: { device: string }) => d.device), [current.record.device]);
    await new Promise((resolve) => setTimeout(resolve, 100));
    const reloaded = new Store(join(dir, 'store.json'));
    assert.equal(reloaded.findDevice(old.record.device), undefined);
    assert.equal(reloaded.getSubscription(old.record.device), undefined);
    assert.ok(reloaded.findDevice(current.record.device));
    assert.ok(reloaded.findDevice(other.record.device));
  } finally {
    server.closeAllConnections();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('decide rejects a valid secret from the wrong device', async () => {
  const { app, store, dir } = makeApp();
  const a = store.addDevice('alice', 'A', 'webpush', { endpoint: 'https://p/a', keys: { p256dh: 'a', auth: 'b' } });
  const b = store.addDevice('alice', 'B', 'webpush', { endpoint: 'https://p/b', keys: { p256dh: 'a', auth: 'b' } });
  setSender(async () => true);
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    // Trigger a push to device A via the Duo API.
    const params = { username: 'alice', device: a.record.device, ipaddr: '9.9.9.9', factor: 'push' };
    const authPromise = fetch(`http://127.0.0.1:${port}/auth/v2/auth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/auth', params, 'nonce-mismatch'),
      body: new URLSearchParams(params).toString(),
    });

    let pending = [];
    for (let i = 0; i < 40 && pending.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 50));
      pending = listPendingTransactions();
    }
    assert.equal(pending.length, 1);

    // Device B's secret must not decide device A's transaction.
    const res = await fetch(`http://127.0.0.1:${port}/api/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ txid: pending[0].txid, approve: true, device: b.record.device, secret: b.secret }),
    });
    assert.equal(res.status, 403);

    // Clean up: approve with the correct device so the auth call resolves.
    await fetch(`http://127.0.0.1:${port}/api/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ txid: pending[0].txid, approve: true, device: a.record.device, secret: a.secret }),
    });
    await authPromise;
  } finally {
    setSender(null);
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('isTrusted matches IPs and CIDRs', async () => {
  const { isTrusted } = await import('../src/duo/trust.js');
  assert.ok(isTrusted('127.0.0.1', ['127.0.0.1']));
  assert.ok(!isTrusted('10.0.0.5', ['127.0.0.1']));
  assert.ok(isTrusted('172.18.0.5', ['172.16.0.0/12']));
  assert.ok(!isTrusted('172.32.0.1', ['172.16.0.0/12']));
  assert.ok(isTrusted('::1', ['::1/128']));
  assert.ok(isTrusted('fd00::5', ['fd00::/64']));
  assert.ok(!isTrusted('fd00:0:0:1::5', ['fd00::/64']));
  assert.ok(!isTrusted('', ['127.0.0.1']));
  assert.ok(!isTrusted('127.0.0.1', []));
});

// The guard must be mounted before duoRouter, which answers /auth/v2/* itself.
// A guard registered after the router never runs, so these tests build the
// middleware stack in the same order server.ts does.
function makeGuardedApp(trusted: string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'authelia-push-guard-'));
  const store = new Store(join(dir, 'store.json'));
  const app = express();
  app.use(express.json());
  if (trusted.length > 0) app.use(internalOnlyGuard(trusted));
  app.use(duoRouter({ integrationKey: IKEY, secretKey: SKEY, hostname: HOST, store, deviceMaxAgeDays: 0 }));
  app.use(portalRouter({ store, enrollToken: 'tok', vapidPublicKey: 'pub', deviceMaxAgeDays: 0 }));
  return { app, dir };
}

test('the internal-only guard blocks the Duo API before the router answers it', async (t) => {
  t.mock.method(console, 'info', () => {});
  const { app, dir } = makeGuardedApp(['172.18.0.1']);
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    // A correctly signed request from an untrusted peer must still be blocked.
    const res = await fetch(`http://127.0.0.1:${port}/auth/v2/check`, {
      headers: duoHeaders('GET', '/auth/v2/check', {}, 'nonce-guard-1'),
    });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).code, 40300);

    // The portal is not part of the Duo API and stays reachable.
    const portal = await fetch(`http://127.0.0.1:${port}/api/pending`);
    assert.equal(portal.status, 200);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the internal-only guard trusts the socket peer and X-Forwarded-For', async (t) => {
  t.mock.method(console, 'info', () => {});
  const { app, dir } = makeGuardedApp(['172.18.0.1']);
  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    // Loopback peer is untrusted, but the proxy reports a trusted client.
    const res = await fetch(`http://127.0.0.1:${port}/auth/v2/check`, {
      headers: {
        ...duoHeaders('GET', '/auth/v2/check', {}, 'nonce-guard-2'),
        'x-forwarded-for': '172.18.0.1',
      },
    });
    assert.equal(res.status, 200);

    // An untrusted X-Forwarded-For entry does not satisfy the guard.
    const blocked = await fetch(`http://127.0.0.1:${port}/auth/v2/check`, {
      headers: {
        ...duoHeaders('GET', '/auth/v2/check', {}, 'nonce-guard-3'),
        'x-forwarded-for': '203.0.113.9',
      },
    });
    assert.equal(blocked.status, 403);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('vapid keys can be generated', async () => {
  // smoke: web-push is importable and key generation works
  const webpush = (await import('web-push')).default;
  const keys = webpush.generateVAPIDKeys();
  assert.ok(keys.publicKey.length > 40);
  assert.ok(keys.privateKey.length > 40);
});
test('expired devices are hidden from preauth and rejected by auth', async (t) => {
  t.mock.method(console, 'info', () => {});
  const dir = mkdtempSync(join(tmpdir(), 'authelia-push-expiry-'));
  const store = new Store(join(dir, 'store.json'));
  const app = express();
  app.use(express.json());
  app.use(duoRouter({ integrationKey: IKEY, secretKey: SKEY, hostname: HOST, store, deviceMaxAgeDays: 30 }));
  app.use(portalRouter({ store, enrollToken: 'tok', vapidPublicKey: 'pub', deviceMaxAgeDays: 30 }));
  const { record: fresh } = store.addDevice('alice', 'Fresh', 'webpush', {
    endpoint: 'https://push.example/fresh',
    keys: { p256dh: 'a', auth: 'b' },
  });
  const { record: stale } = store.addDevice('alice', 'Stale', 'webpush', {
    endpoint: 'https://push.example/stale',
    keys: { p256dh: 'a', auth: 'b' },
  });
  // Backdate the stale device beyond the 30-day window.
  const rec = store.findDevice(stale.device)!;
  rec.createdAt = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000).toISOString();

  const server = app.listen(0);
  const port = (server.address() as any).port;
  try {
    const params = { username: 'alice' };
    const res = await fetch(`http://127.0.0.1:${port}/auth/v2/preauth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/preauth', params, 'nonce-expiry-1'),
      body: new URLSearchParams(params).toString(),
    });
    const body = await res.json();
    assert.equal(body.response.result, 'auth');
    assert.deepEqual(body.response.devices.map((d: { device: string }) => d.device), [fresh.device]);

    setSender(async () => true);
    const authParams = { username: 'alice', device: stale.device, ipaddr: '9.9.9.9' };
    const authRes = await fetch(`http://127.0.0.1:${port}/auth/v2/auth`, {
      method: 'POST',
      headers: duoHeaders('POST', '/auth/v2/auth', authParams, 'nonce-expiry-2'),
      body: new URLSearchParams(authParams).toString(),
    });
    const authBody = await authRes.json();
    assert.equal(authBody.stat, 'FAIL');
    assert.match(authBody.message_detail, /expired/i);
  } finally {
    setSender(null);
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('purgeExpired removes devices and subscriptions older than the max age', () => {
  const dir = mkdtempSync(join(tmpdir(), 'authelia-push-purge-'));
  const store = new Store(join(dir, 'store.json'));
  const { record: fresh } = store.addDevice('alice', 'Fresh', 'webpush', {
    endpoint: 'https://push.example/fresh',
    keys: { p256dh: 'a', auth: 'b' },
  });
  const { record: stale } = store.addDevice('bob', 'Stale', 'webpush', {
    endpoint: 'https://push.example/stale',
    keys: { p256dh: 'a', auth: 'b' },
  });
  store.findDevice(stale.device)!.createdAt = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000).toISOString();

  const purged = store.purgeExpired(30);
  assert.deepEqual(purged, [stale.device]);
  assert.equal(store.findDevice(stale.device), undefined);
  assert.equal(store.getSubscription(stale.device), undefined);
  assert.ok(store.findDevice(fresh.device));

  // 0 disables expiry entirely.
  store.findDevice(fresh.device)!.createdAt = new Date(Date.now() - 400 * 24 * 60 * 60 * 1000).toISOString();
  assert.deepEqual(store.purgeExpired(0), []);
  assert.ok(store.findDevice(fresh.device));
  rmSync(dir, { recursive: true, force: true });
});
