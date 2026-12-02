import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const root = await fs.mkdtemp(path.join(os.tmpdir(), 'codebuddy-local-test-'));
process.env.CREDITDADDY_HOME = path.join(root, 'cd');
process.env.APPDATA = path.join(root, 'apps');
process.env.LOCALAPPDATA = path.join(root, 'local');
process.env.XDG_CONFIG_HOME = path.join(root, 'apps');
for (const key of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy']) delete process.env[key];

const sqlite = await import('node:sqlite').catch(() => null);
const { codebuddyIdeLocalState, codebuddyIdeStateDb, readCodebuddyIdeSession } = await import('../src/codebuddyIde.js');
const { codebuddyVscLocalState, codebuddyVscStateDb } = await import('../src/codebuddyVsc.js');
const { _setOscryptKeyForTests, writeSecretJson } = await import('../src/vscdbCrypt.js');
const { getSessionKey, startDaemon } = await import('../src/daemon.js');
const { addAccount } = await import('../src/accounts.js');
const { loadAccounts } = await import('../src/store.js');
const { closeArchiveStream } = await import('../src/logger.js');
const { putCandidate, peekCandidate } = await import('../src/localDetect.js');

const supported = Boolean(sqlite && ['win32', 'linux'].includes(process.platform));
const clients = [
  {
    stateDb: codebuddyIdeStateDb(), localState: codebuddyIdeLocalState(),
    key: 'secret://{"extensionId":"tencent-cloud.coding-copilot","key":"planning-genie.new.accessTokencn"}',
  },
  {
    stateDb: codebuddyVscStateDb(), localState: codebuddyVscLocalState(),
    key: 'secret://{"extensionId":"tencent-cloud.coding-copilot","key":"Tencent-Cloud.coding-copilot.new.accessToken"}',
  },
];
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');

function makeSession(uid, signature, minutes, refreshToken = 'refresh-' + signature) {
  const expiresAt = Date.now() + minutes * 60_000;
  const accessToken = [
    b64({ alg: 'none' }),
    b64({ iss: 'https://www.codebuddy.cn/auth', sub: uid, exp: Math.floor(expiresAt / 1000) }),
    signature,
  ].join('.');
  return { account: { uid, nickname: '测试账号' }, auth: { accessToken, refreshToken, expiresAt } };
}

const realFetch = globalThis.fetch;
const quotaPath = '/v2/billing/meter/get-user-resource';
const refreshPath = '/v2/plugin/auth/token/refresh';
let daemon;
let requests;

function mockUpstream(t, accepted, renewed = null) {
  requests = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const { hostname, pathname } = new URL(url);
    if (hostname !== 'www.codebuddy.cn') return Response.json({}, { status: 503 });
    requests.push(pathname);
    if (pathname === quotaPath) {
      const ok = accepted.includes(init.headers.Authorization?.slice('Bearer '.length));
      return Response.json(ok ? { code: 0, data: { Response: { Data: { Accounts: [] } } } } : {}, { status: ok ? 200 : 401 });
    }
    if (pathname === refreshPath && renewed) {
      return Response.json({
        code: 0, data: { accessToken: renewed.auth.accessToken, refreshToken: renewed.auth.refreshToken, expiresIn: 3600 },
      });
    }
    return Response.json({ code: 12153 }, { status: 401 });
  });
}

function api(pathname, body) {
  return realFetch(`http://127.0.0.1:${daemon.port}${pathname}`, {
    method: body ? 'POST' : 'GET',
    headers: { 'X-QD-Key': getSessionKey(), 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
  });
}

async function scanCodebuddy() {
  const res = await api('/api/local/scan', {});
  assert.equal(res.status, 200);
  return (await res.json()).candidates.filter(candidate => candidate.provider === 'codebuddy');
}

function importCandidate(candidateId) {
  return api('/api/local/import', { candidateId });
}

before(async () => {
  if (!supported) return;
  for (const client of clients) {
    await fs.mkdir(path.dirname(client.stateDb), { recursive: true });
    _setOscryptKeyForTests(client.localState, Buffer.alloc(32, 7));
    const db = new sqlite.DatabaseSync(client.stateDb);
    db.exec('CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)');
    db.close();
  }
  daemon = await startDaemon(0);
});

after(async () => {
  if (daemon) await new Promise(resolve => daemon.server.close(resolve));
  await closeArchiveStream();
  await fs.rm(root, { recursive: true, force: true, maxRetries: 4 });
});

test('本机扫描按账号合并两个客户端，仍显示不同账号', { skip: !supported }, async t => {
  mockUpstream(t, []);
  const ide = makeSession('shared', 'ide', 30);
  const plugin = makeSession('shared', 'plugin', 60);
  await writeSecretJson({ ...clients[0], value: ide });
  await writeSecretJson({ ...clients[1], value: plugin });
  const same = await scanCodebuddy();
  assert.equal(same.length, 1);
  assert.equal(same[0].source, 'CodeBuddy CN IDE + VS Code');
  assert.equal(Date.parse(same[0].expiresAt), plugin.auth.expiresAt);

  await writeSecretJson({ ...clients[1], value: makeSession('another', 'other-plugin', 60) });
  const different = await scanCodebuddy();
  assert.deepEqual(different.map(row => row.uid).sort(), ['another', 'shared']);
});

test('候选缓存隔离共享同一访问凭据的 WorkBuddy 和 CodeBuddy', () => {
  const token = 'shared-access-token';
  const codebuddyId = putCandidate({ token, record: { token, provider: 'codebuddy' } });
  putCandidate({ token, record: { token, provider: 'workbuddy' } });
  assert.equal(peekCandidate(codebuddyId).record.provider, 'codebuddy');
});

test('本机导入回退到可用会话，重复同步成功且不轮换客户端凭据', { skip: !supported }, async t => {
  const ide = makeSession('import', 'good-ide', 2);
  const plugin = makeSession('import', 'bad-plugin', 90);
  await writeSecretJson({ ...clients[0], value: ide });
  await writeSecretJson({ ...clients[1], value: plugin });
  mockUpstream(t, [ide.auth.accessToken]);

  const [candidate] = await scanCodebuddy();
  const first = await importCandidate(candidate.id);
  assert.equal(first.status, 201);
  const firstId = (await first.json()).account.id;
  const [imported] = await scanCodebuddy();
  const again = await importCandidate(imported.id);
  assert.equal(again.status, 200);
  assert.equal((await again.json()).account.id, firstId);
  const saved = (await loadAccounts()).find(account => account.id === firstId);
  assert.equal(saved.token, ide.auth.accessToken);
  assert.deepEqual(requests, [quotaPath, quotaPath, quotaPath, quotaPath]);
});

test('同步时保存同一访问令牌对应的新刷新令牌', { skip: !supported }, async t => {
  const session = makeSession('updated', 'unchanged-access', 60);
  const { account } = await addAccount({
    provider: 'codebuddy', uid: session.account.uid, token: session.auth.accessToken,
    refreshToken: 'old-refresh-token', source: 'CodeBuddy CN IDE 当前登录',
  }, { trusted: true });
  await writeSecretJson({ ...clients[0], value: session });
  mockUpstream(t, [session.auth.accessToken]);
  const [candidate] = await scanCodebuddy();
  const synced = await importCandidate(candidate.id);
  assert.equal(synced.status, 200);
  assert.equal((await synced.json()).updated, true);
  assert.equal((await loadAccounts()).find(saved => saved.id === account.id).refreshToken, session.auth.refreshToken);
});

test('积分查询只读取同账号最新本机会话，无可用凭据时返回 CodeBuddy 登录错误', { skip: !supported }, async t => {
  const old = makeSession('quota', 'old', -10);
  const { account } = await addAccount({
    provider: 'codebuddy', uid: 'quota', token: old.auth.accessToken,
    refreshToken: old.auth.refreshToken, source: 'CodeBuddy CN IDE 当前登录',
  }, { trusted: true });
  const ide = makeSession('quota', 'fresh', 2);
  await writeSecretJson({ ...clients[0], value: ide });
  await writeSecretJson({ ...clients[1], value: ide });
  mockUpstream(t, [ide.auth.accessToken]);
  const res = await api(`/api/accounts/${account.id}/quota`);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).quota.credentialMode, 'client');
  assert.deepEqual(requests, [quotaPath]);

  const denied = makeSession('quota', 'revoked', 60);
  await writeSecretJson({ ...clients[0], value: denied });
  await writeSecretJson({ ...clients[1], value: denied });
  const failed = await api(`/api/accounts/${account.id}/quota`);
  assert.equal(failed.status, 502);
  assert.equal((await failed.json()).code, 'CODEBUDDY_AUTH_INVALID');
  const [candidate] = await scanCodebuddy();
  const rejected = await importCandidate(candidate.id);
  assert.equal(rejected.status, 409);
  assert.equal((await rejected.json()).code, 'CODEBUDDY_AUTH_INVALID');
  assert.equal((await loadAccounts()).find(saved => saved.id === account.id).token, old.auth.accessToken);
  assert.deepEqual(requests, [quotaPath, quotaPath, quotaPath]);
});

test('独立浏览器凭据仍可自动续期', { skip: !supported }, async t => {
  const expired = makeSession('browser', 'expired', -10);
  const fresh = makeSession('browser', 'renewed', 60);
  const client = makeSession('browser', 'client', 60);
  await writeSecretJson({ ...clients[0], value: client });
  const { account } = await addAccount({
    provider: 'codebuddy', uid: 'browser', token: expired.auth.accessToken,
    refreshToken: expired.auth.refreshToken, source: 'browser',
    meta: { session: { account: expired.account } },
  }, { trusted: true });
  mockUpstream(t, [fresh.auth.accessToken], fresh);
  const res = await api(`/api/accounts/${account.id}/quota`);
  assert.equal(res.status, 200);
  assert.deepEqual(requests, [refreshPath, quotaPath]);
  assert.equal((await loadAccounts()).find(saved => saved.id === account.id).token, fresh.auth.accessToken);
  assert.equal((await readCodebuddyIdeSession()).session.auth.accessToken, client.auth.accessToken);
});
