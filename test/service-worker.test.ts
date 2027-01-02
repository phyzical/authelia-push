import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');

interface WorkerEvent {
  data?: object;
  action?: string;
  notification?: { data: { txid: string }; close(): void };
  waitUntil(promise: Promise<unknown>): void;
}

function workerHarness() {
  const entries = new Map<string, Response>();
  const requests: { url: string; options: RequestInit }[] = [];
  const notifications: { title: string; body: string }[] = [];
  const opened: string[] = [];
  let response = new Response(JSON.stringify({ resolved: true, status: 'allowed' }));

  function start() {
    const listeners = new Map<string, (event: WorkerEvent) => void>();
    runInNewContext(source, {
      self: {
        addEventListener: (type: string, handler: (event: WorkerEvent) => void) => listeners.set(type, handler),
        clients: {
          matchAll: async () => [],
          openWindow: async (url: string) => { opened.push(url); },
          claim: async () => {},
        },
        skipWaiting: async () => {},
        registration: {
          showNotification: async (title: string, options: { body: string }) => {
            notifications.push({ title, body: options.body });
          },
        },
      },
      caches: {
        open: async () => ({
          put: async (key: string, value: Response) => { entries.set(key, value.clone()); },
          match: async (key: string) => entries.get(key)?.clone(),
        }),
      },
      Response,
      fetch: async (url: string, options: RequestInit) => {
        requests.push({ url, options });
        return response.clone();
      },
      console: { error() {} },
      setInterval,
      clearInterval,
    });
    return async (type: string, data: Omit<WorkerEvent, 'waitUntil'>) => {
      let work: Promise<unknown> | undefined;
      const handler = listeners.get(type);
      assert.ok(handler, `Missing ${type} listener`);
      handler({ ...data, waitUntil: (promise) => { work = promise; } });
      await work;
    };
  }

  return {
    start, requests, notifications, opened,
    setResponse: (value: Response) => { response = value; },
  };
}

const notification = () => ({ data: { txid: 'login-transaction' }, close() {} });

for (const action of ['approve', 'deny']) {
  test(`notification ${action} works after a worker restart with no portal tabs`, async () => {
    const harness = workerHarness();
    await harness.start()('message', {
      data: { type: 'authelia-push-credentials', device: 'DP1', secret: 'device-secret' },
    });

    await harness.start()('notificationclick', { action, notification: notification() });

    assert.equal(harness.requests.length, 1);
    const { url, options } = harness.requests[0];
    assert.equal(url, '/api/decide');
    assert.equal(options.redirect, 'error');
    assert.deepEqual(JSON.parse(String(options.body)), {
      txid: 'login-transaction', approve: action === 'approve', device: 'DP1', secret: 'device-secret',
    });
    assert.equal(harness.notifications.length, 0);
  });
}

test('push notification names the target device', async () => {
  const harness = workerHarness();
  await harness.start()('push', {
    data: {
      json: () => ({ txid: 'tx1', username: 'alice', ipaddr: '9.9.9.9', deviceName: 'Pixel 9' }),
    },
  });
  assert.equal(harness.notifications.length, 1);
  assert.match(harness.notifications[0].body, /on Pixel 9/);
});

test('clicking the notification body opens the portal without denying the login', async () => {
  const harness = workerHarness();
  await harness.start()('notificationclick', { action: '', notification: notification() });
  assert.deepEqual(harness.opened, ['/']);
  assert.equal(harness.requests.length, 0);
});

test('missing credentials produce a visible decision failure', async () => {
  const harness = workerHarness();
  await harness.start()('notificationclick', { action: 'approve', notification: notification() });
  assert.equal(harness.requests.length, 0);
  assert.equal(harness.notifications[0].title, 'Authelia decision failed');
  assert.match(harness.notifications[0].body, /Open the portal/);
});

test('rejected or unresolved decisions produce a visible failure', async () => {
  const harness = workerHarness();
  const dispatch = harness.start();
  await dispatch('message', {
    data: { type: 'authelia-push-credentials', device: 'DP1', secret: 'device-secret' },
  });
  harness.setResponse(new Response('Forbidden', { status: 403 }));
  await dispatch('notificationclick', { action: 'approve', notification: notification() });
  assert.match(harness.notifications[0].body, /HTTP 403/);

  harness.setResponse(new Response(JSON.stringify({ resolved: false })));
  await dispatch('notificationclick', { action: 'approve', notification: notification() });
  assert.match(harness.notifications[1].body, /could not be resolved/);
});
