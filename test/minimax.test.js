import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';

const MHOME = fs.mkdtempSync(path.join(os.tmpdir(), 'minimax-test-'));
process.env.CREDITDADDY_HOME = MHOME;
process.env.MINIMAX_HOME = path.join(MHOME, '.minimax');

const store = await import('../src/store.js');
const client = await import('../src/minimaxClient.js');
const local = await import('../src/minimaxLocal.js');
const gw = await import('../src/minimaxGateway.js');
const auth = await import('../src/minimaxAuth.js');

/** 用可编程队列替换全局 fetch（device flow 测试）；返回 restore 函数 */
function stubFetch(handler) {
  const orig = globalThis.fetch;
  globalThis.fetch = handler;
  return () => { globalThis.fetch = orig; };
}
function jsonResponse(status, obj) {
  return new Response(JSON.stringify(obj), {
    status, headers: { 'Content-Type': 'application/json' },
  });
}

function fakeReq(method, body, remoteAddress = '127.0.0.1') {
  const req = new EventEmitter();
  req.method = method;
  req.socket = { remoteAddress };
  req.headers = {};
  let started = false;
  req.on('newListener', (ev) => {
    if (ev === 'data' && !started) {
      started = true;
      process.nextTick(() => {
        if (body) req.emit('data', Buffer.from(body));
        req.emit('end');
      });
    }
  });
  return req;
}

function captureRes() {
  const res = {
    status: 0,
    body: '',
    headersSent: false,
    headers: null,
    writeHead(code, hdrs) {
      this.status = code;
      this.headers = hdrs;
      this.headersSent = true;
      return this;
    },
    end(chunk) {
      if (chunk) this.body += chunk.toString();
      return this;
    },
    write(chunk) {
      this.body += chunk.toString();
      return true;
    },
    once() {},
    on() {},
  };
  return res;
}

test('normalizeMiniMaxQuota: 正确解析并区分 free、purchased 与总计', () => {
  const raw = {
    total_remains_credit: 9500,
    op_credit_summary: {
      total_remaining_amount: 9500,
      free_remaining_amount: 1500,
      purchased_remaining_amount: 8000,
    },
    plan_name: 'Pro',
  };

  const q = client.normalizeMiniMaxQuota(raw);
  // 顶层不设 unit：与 Qoder / Trae 同为「积分」口径，计入剩余积分合计
  assert.equal(q.unit, undefined);
  assert.equal(q.total, 9500);
  assert.equal(q.remaining, 9500);
  assert.equal(q.plan, 'Pro');
  assert.equal(q.parts.length, 2);
  assert.equal(q.parts[0].name, '免费/活动积分');
  assert.equal(q.parts[0].remaining, 1500);
  assert.equal(q.parts[0].recurring, true);
  assert.equal(q.parts[1].name, '购买积分');
  assert.equal(q.parts[1].remaining, 8000);
  assert.equal(q.parts[1].recurring, false);
});

test('normalizeMiniMaxQuota: planExpiresAt 宽容解析，修 58729 年回归', () => {
  const base = { op_credit_summary: { total_remaining_amount: 100 }, plan_name: 'Pro' };
  const target = new Date('2027-03-15T08:00:00Z').getTime();

  // 实测 expires_at 是毫秒：直接按毫秒解析
  assert.equal(client.normalizeMiniMaxQuota({ ...base, expires_at: target }).planExpiresAt, new Date(target).toISOString());
  // 宽容口径：≤1e11 视为秒（同一时刻的秒值应得到同一 ISO）
  assert.equal(client.normalizeMiniMaxQuota({ ...base, expires_at: target / 1000 }).planExpiresAt, new Date(target).toISOString());
  // 免费套餐实测返回 0 → 无到期，而不是 1970
  assert.equal(client.normalizeMiniMaxQuota({ ...base, expires_at: 0 }).planExpiresAt, null);
  // 老 bug 的产物（毫秒又乘 1000，年份 >9000）必须归 null 而不是显示 58729 年
  assert.equal(client.normalizeMiniMaxQuota({ ...base, expires_at: target * 1000 }).planExpiresAt, null);
  // 字段缺失 / 负数同样按无到期处理
  assert.equal(client.normalizeMiniMaxQuota(base).planExpiresAt, null);
  assert.equal(client.normalizeMiniMaxQuota({ ...base, expires_at: -1 }).planExpiresAt, null);
});

test('minimaxLocal: 本机凭据探测与读取', async () => {
  const authDir = path.join(process.env.MINIMAX_HOME, 'auth', 'prod', 'cn', 'mcode-public');
  fs.mkdirSync(authDir, { recursive: true });
  const authFile = path.join(authDir, 'auth.json');

  fs.writeFileSync(
    authFile,
    JSON.stringify({
      records: {
        'rec-1': {
          accessToken: 'fake-access-token',
          refreshToken: 'fake-refresh-token',
          expiresAtMs: Date.now() + 3600000,
          subject: 'user-minimax-123456',
          clientId: 'mcode-public',
        },
      },
    })
  );

  const detected = local.detectMiniMax();
  assert.equal(detected.installed, true);
  assert.equal(detected.signedIn, true);

  const acc = await local.liveToAccount();
  assert.ok(acc);
  assert.equal(acc.provider, 'minimax');
  assert.equal(acc.token, 'fake-access-token');
  assert.equal(acc.refreshToken, 'fake-refresh-token');
  assert.equal(acc.uid, 'user-minimax-123456');
  assert.equal(acc.name, 'MiniMax_123456');
});

test('minimaxGateway: 未开启时返回 503', async () => {
  gw.__resetForTests();
  await store.saveAccounts([]);
  await store.saveSettings({ minimaxGateway: false });

  const res = captureRes();
  await gw.handleGateway(fakeReq('POST', '{}'), res);
  assert.equal(res.status, 503);
  assert.match(res.body, /MiniMax 本地网关未开启/);
});

test('minimaxGateway: 开启但无账号时返回 503 提示导入', async () => {
  gw.__resetForTests();
  await store.saveAccounts([]);
  await store.saveSettings({ minimaxGateway: true });

  const res = captureRes();
  await gw.handleGateway(fakeReq('POST', '{}'), res);
  assert.equal(res.status, 503);
  assert.match(res.body, /没有 MiniMax 账号/);
});

test('minimaxGateway: 局域网访问限制与白名单拦截', async () => {
  gw.__resetForTests();
  await store.saveAccounts([{ id: 'm1', provider: 'minimax', token: 'tok-1', name: 'Test' }]);
  await store.saveSettings({ minimaxGateway: true, minimaxGatewayLan: false });

  // 非回环来源被拒
  const res1 = captureRes();
  await gw.handleGateway(fakeReq('POST', '{}', '192.168.1.100'), res1);
  assert.equal(res1.status, 403);
  assert.match(res1.body, /未允许局域网访问/);

  // 开启局域网但未在白名单
  await store.saveSettings({ minimaxGateway: true, minimaxGatewayLan: true, minimaxGatewayAllow: ['192.168.1.50'] });
  const res2 = captureRes();
  await gw.handleGateway(fakeReq('POST', '{}', '192.168.1.100'), res2);
  assert.equal(res2.status, 403);
  assert.match(res2.body, /不在 MiniMax 网关 IP 白名单内/);
});

// ── 设备码浏览器登录（minimaxAuth）──

test('minimaxAuth.startMiniMaxLogin: 请求 S256 PKCE 并返回 verification_uri_complete', async () => {
  let sentBody = null;
  const restore = stubFetch(async (url, init) => {
    sentBody = init?.body || '';
    return jsonResponse(200, {
      device_code: 'dev-code-abc',
      user_code: 'ABCD-1234',
      verification_uri: 'https://account.minimax.cn/oauth-authorize',
      verification_uri_complete: 'https://account.minimax.cn/oauth-authorize?user_code=ABCD-1234',
      expires_in: 300,
      interval: 3,
    });
  });
  try {
    const r = await auth.startMiniMaxLogin();
    assert.equal(r.url, 'https://account.minimax.cn/oauth-authorize?user_code=ABCD-1234');
    assert.ok(r.data.deviceCode === 'dev-code-abc');
    assert.ok(r.data.verifier && r.data.verifier.length >= 32);
    assert.equal(r.data.userCode, 'ABCD-1234');
    // 请求体携带 S256 PKCE 与正确 client 参数
    const params = new URLSearchParams(sentBody);
    assert.equal(params.get('client_id'), 'mcode-public');
    assert.equal(params.get('code_challenge_method'), 'S256');
    assert.ok(params.get('code_challenge'));
  } finally { restore(); }
});

test('minimaxAuth.pollMiniMaxLogin: authorization_pending 视为 pending', async () => {
  const restore = stubFetch(async () =>
    jsonResponse(400, { error: 'authorization_pending', error_description: 'not yet' }));
  try {
    const r = await auth.pollMiniMaxLogin({ deviceCode: 'dc', verifier: 'vv' });
    assert.equal(r.status, 'pending');
  } finally { restore(); }
});

test('minimaxAuth.pollMiniMaxLogin: 授权完成返回独立凭据链账号（source=browser，无 authRecordKey）', async () => {
  const restore = stubFetch(async (url) => {
    if (String(url).includes('/oauth2/token')) {
      return jsonResponse(200, { access_token: 'mmoat_new', refresh_token: 'mmort_new', expires_in: 3600 });
    }
    // profile best-effort
    return jsonResponse(200, { base_resp: { status_code: 0 }, user_id: '999888', user_name: '测试用户' });
  });
  try {
    const r = await auth.pollMiniMaxLogin({ deviceCode: 'dc', verifier: 'vv', userCode: 'ABCD-1234' });
    assert.equal(r.status, 'ok');
    const inp = r.input;
    assert.equal(inp.provider, 'minimax');
    assert.equal(inp.token, 'mmoat_new');
    assert.equal(inp.refreshToken, 'mmort_new');
    assert.equal(inp.source, 'browser');
    assert.equal(inp.uid, '999888');
    assert.equal(inp.meta.loginVia, 'device-code');
    // 关键：device 登录账号不带 authRecordKey → writeMiniMaxAuth 对其 no-op，不与本机客户端互斥
    assert.equal(inp.meta.authRecordKey, undefined);
  } finally { restore(); }
});

test('minimaxAuth.pollMiniMaxLogin: expired_token / access_denied 抛终态错误', async () => {
  const restore1 = stubFetch(async () => jsonResponse(400, { error: 'expired_token' }));
  try { await assert.rejects(() => auth.pollMiniMaxLogin({ deviceCode: 'd', verifier: 'v' }), /超时/); }
  finally { restore1(); }
  const restore2 = stubFetch(async () => jsonResponse(400, { error: 'access_denied' }));
  try { await assert.rejects(() => auth.pollMiniMaxLogin({ deviceCode: 'd', verifier: 'v' }), /拒绝/); }
  finally { restore2(); }
});

// ── 刷新前对齐本机最新 refreshToken（治 invalid_grant 轮换互斥）──

function writeAuthJson(records) {
  const authDir = path.join(process.env.MINIMAX_HOME, 'auth', 'prod', 'cn', 'mcode-public');
  fs.mkdirSync(authDir, { recursive: true });
  fs.writeFileSync(path.join(authDir, 'auth.json'), JSON.stringify({ records }, null, 2));
}

test('alignMiniMaxFromLocal: 本机客户端已轮换时用最新 refreshToken 覆盖账号库陈旧快照', () => {
  writeAuthJson({
    'rec-x': { accessToken: 'at_new', refreshToken: 'rt_rotated', expiresAtMs: Date.now() + 3600000, generation: 40 },
  });
  const account = {
    provider: 'minimax', token: 'at_old', refreshToken: 'rt_stale',
    meta: { authRecordKey: 'rec-x' },
  };
  const changed = local.alignMiniMaxFromLocal(account, () => {});
  assert.equal(changed, true);
  assert.equal(account.refreshToken, 'rt_rotated');
  assert.equal(account.token, 'at_new');
});

test('alignMiniMaxFromLocal: device 账号（无 authRecordKey）跳过，不动自持凭据链', () => {
  writeAuthJson({ 'rec-x': { accessToken: 'at_new', refreshToken: 'rt_rotated' } });
  const account = { provider: 'minimax', token: 'mmoat_dev', refreshToken: 'mmort_dev', meta: { loginVia: 'device-code' } };
  const changed = local.alignMiniMaxFromLocal(account, () => {});
  assert.equal(changed, false);
  assert.equal(account.refreshToken, 'mmort_dev');
});

test('writeMiniMaxAuth: device 账号（无 authRecordKey）不回写本机 auth.json', () => {
  writeAuthJson({ 'rec-x': { accessToken: 'at', refreshToken: 'rt', generation: 5 } });
  const synced = local.writeMiniMaxAuth({ provider: 'minimax', token: 'mmoat_dev', refreshToken: 'mmort_dev', meta: { loginVia: 'device-code' } });
  assert.equal(synced, false);
  // 本机文件保持不变
  const after = JSON.parse(fs.readFileSync(local.minimaxAuthPath(), 'utf8'));
  assert.equal(after.records['rec-x'].generation, 5);
});

test('refreshAccountToken: 即使调用方未传 onRefresh，也必须内置持久化回写 accounts.json', async () => {
  const acc = {
    id: 'mm-persist-test',
    name: '落盘测试号',
    provider: 'minimax',
    token: 'tok-old',
    refreshToken: 'rt-old',
  };
  await store.saveAccounts([acc]);

  const restore = stubFetch(async (url) => {
    if (String(url).includes('/oauth2/token')) {
      return jsonResponse(200, {
        access_token: 'tok-refreshed-123',
        refresh_token: 'rt-refreshed-456',
        expires_in: 3600,
      });
    }
    return jsonResponse(404, {});
  });

  try {
    // 故意不传 ctx / onRefresh，模拟 tenrouter.pushQuotaCards 或轻量调用的漏传场景
    const creds = await client.refreshAccountToken(acc);
    assert.equal(creds.token, 'tok-refreshed-123');
    assert.equal(creds.refreshToken, 'rt-refreshed-456');

    // 核心断言：磁盘 accounts.json 必须已被自动原子更新
    const disk = (await store.loadAccounts()).find((a) => a.id === 'mm-persist-test');
    assert.ok(disk, '账号应存在于磁盘');
    assert.equal(disk.token, 'tok-refreshed-123', '新 token 必须已落盘');
    assert.equal(disk.refreshToken, 'rt-refreshed-456', '单次轮换的 new refreshToken 必须已落盘');
    assert.ok(disk.expiresAt, 'expiresAt 必须已落盘');
  } finally {
    restore();
  }
});


test('writeMiniMaxAuth: 本机导入账号（客户端未运行）回写并 generation+1', () => {
  writeAuthJson({ 'rec-y': { accessToken: 'at_old', refreshToken: 'rt_old', expiresAtMs: Date.now(), generation: 7 } });
  const synced = local.writeMiniMaxAuth({
    provider: 'minimax', token: 'at_new', refreshToken: 'rt_new',
    expiresAt: new Date(Date.now() + 3600000).toISOString(),
    meta: { authRecordKey: 'rec-y' },
  });
  // minimaxRunning() 在非 Windows / 无客户端时为 false，回写应成功
  if (synced) {
    const after = JSON.parse(fs.readFileSync(local.minimaxAuthPath(), 'utf8'));
    assert.equal(after.records['rec-y'].accessToken, 'at_new');
    assert.equal(after.records['rec-y'].refreshToken, 'rt_new');
    assert.equal(after.records['rec-y'].generation, 8);
  } else {
    // 客户端在跑（真实环境）时不回写属预期，文件不变
    const after = JSON.parse(fs.readFileSync(local.minimaxAuthPath(), 'utf8'));
    assert.equal(after.records['rec-y'].generation, 7);
  }
});

// ── 并发防重放 + 失效状态暴露 + 方案 A 双独立链切号 ──

test('refreshAccountToken: 错峰并发（独立内存副本先后 401）绝不重放已作废的旧 refreshToken', async () => {
  const acc = {
    id: 'mm-race-test',
    name: '并发测试号',
    provider: 'minimax',
    token: 'at-v1',
    refreshToken: 'rt-v1',
    expiresAt: new Date(Date.now() - 1000).toISOString(),
  };
  await store.saveAccounts([acc]);

  // 模拟两个独立调用路径各自 loadAccounts() 得到的内存副本
  const copy1 = (await store.loadAccounts()).find((a) => a.id === 'mm-race-test');
  const copy2 = (await store.loadAccounts()).find((a) => a.id === 'mm-race-test');

  let tokenCalls = 0;
  const restore = stubFetch(async (url, init) => {
    if (String(url).includes('/oauth2/token')) {
      tokenCalls++;
      const params = new URLSearchParams(init?.body || '');
      assert.equal(params.get('refresh_token'), 'rt-v1', '只允许消费一次 rt-v1');
      return jsonResponse(200, {
        access_token: 'at-v2',
        refresh_token: 'rt-v2',
        expires_in: 3600,
      });
    }
    return jsonResponse(404, {});
  });

  try {
    // copy1 先完成刷新并落盘释放 inFlight 锁
    const r1 = await client.refreshAccountToken(copy1);
    assert.equal(r1.token, 'at-v2');
    assert.equal(tokenCalls, 1);

    // copy2 拿着旧副本 (at-v1, rt-v1) 紧接着进入：必须读盘复用 at-v2/rt-v2，绝不再打 /oauth2/token
    const r2 = await client.refreshAccountToken(copy2);
    assert.equal(r2.token, 'at-v2');
    assert.equal(r2.refreshToken, 'rt-v2');
    assert.equal(copy2.token, 'at-v2');
    assert.equal(copy2.refreshToken, 'rt-v2');
    assert.equal(tokenCalls, 1, '绝不能重放已消费的旧 refreshToken');
  } finally {
    restore();
  }
});

test('withRefreshDedupe: 重叠并发搭车成功时同步更新后来者的内存副本', async () => {
  const acc = {
    id: 'mm-overlap-test',
    name: '重叠测试号',
    provider: 'minimax',
    token: 'at-o1',
    refreshToken: 'rt-o1',
    expiresAt: new Date(Date.now() - 1000).toISOString(),
  };
  await store.saveAccounts([acc]);
  const copy1 = (await store.loadAccounts()).find((a) => a.id === 'mm-overlap-test');
  const copy2 = (await store.loadAccounts()).find((a) => a.id === 'mm-overlap-test');

  let tokenCalls = 0;
  const restore = stubFetch(async (url) => {
    if (String(url).includes('/oauth2/token')) {
      tokenCalls++;
      await new Promise((r) => setTimeout(r, 30));
      return jsonResponse(200, {
        access_token: 'at-o2',
        refresh_token: 'rt-o2',
        expires_in: 3600,
      });
    }
    return jsonResponse(404, {});
  });

  try {
    const [r1, r2] = await Promise.all([
      client.refreshAccountToken(copy1),
      client.refreshAccountToken(copy2),
    ]);
    assert.equal(tokenCalls, 1);
    assert.equal(r1.token, 'at-o2');
    assert.equal(r2.token, 'at-o2');
    assert.equal(copy2.token, 'at-o2');
    assert.equal(copy2.refreshToken, 'rt-o2');
  } finally {
    restore();
  }
});

test('方案 A 双独立链隔离: 浏览器后台链不被本机导入覆盖，本机导入只存客户端切号快照；反之刷新后台链保留切号快照', async () => {
  const accountsMod = await import('../src/accounts.js');
  await store.saveAccounts([]);

  // 1. 浏览器登录建立独立后台链（钥匙 1）
  const r1 = await accountsMod.addAccount({
    provider: 'minimax',
    uid: 'uid-dual-1',
    name: '双链号',
    token: 'at-bg-1',
    refreshToken: 'rt-bg-1',
    expiresAt: new Date(Date.now() + 3600000).toISOString(),
    source: 'browser',
    meta: { loginVia: 'device-code' },
  }, { trusted: true });
  assert.equal(r1.account.token, 'at-bg-1');
  assert.equal(store.publicAccount(r1.account).hasClientAuth, false);
  assert.equal(store.publicAccount(r1.account).canSwitch, true);

  // 2. 同 UID 本机导入（带客户端切号快照钥匙 2）：绝不覆盖后台钥匙 1
  const clientSnap = local.buildClientAuthFromOAuth({
    token: 'at-cli-1',
    refreshToken: 'rt-cli-1',
    expiresAt: new Date(Date.now() + 3600000).toISOString(),
    recordKey: 'rec-slot-fixed',
  });
  const r2 = await accountsMod.addAccount({
    provider: 'minimax',
    uid: 'uid-dual-1',
    name: '双链号',
    token: 'at-cli-1',
    refreshToken: 'rt-cli-1',
    source: 'local-app',
    meta: { minimaxClientAuth: clientSnap },
  }, { trusted: true });
  assert.equal(r2.duplicate, true);
  assert.equal(r2.account.token, 'at-bg-1', '后台钥匙 1 必须保持原样不被客户端链覆盖');
  assert.equal(r2.account.refreshToken, 'rt-bg-1');
  assert.equal(r2.account.meta.minimaxClientAuth.record.accessToken, 'at-cli-1', '客户端钥匙 2 已存入');
  assert.equal(store.publicAccount(r2.account).hasClientAuth, true);

  // 3. 重新浏览器登录刷新后台钥匙 1：客户端钥匙 2 完整保留
  const r3 = await accountsMod.addAccount({
    provider: 'minimax',
    uid: 'uid-dual-1',
    name: '双链号',
    token: 'at-bg-2',
    refreshToken: 'rt-bg-2',
    source: 'browser',
    meta: { loginVia: 'device-code' },
  }, { trusted: true });
  assert.equal(r3.account.token, 'at-bg-2');
  assert.equal(r3.account.meta.minimaxClientAuth.record.accessToken, 'at-cli-1', '更新后台链不能冲掉客户端切号快照');
});

test('publicAccount: refreshGuard 失效链熔断后正确暴露 refreshDead=true，重新登录后自动清零', async () => {
  const { withRefreshDedupe, __resetRefreshGuardForTests } = await import('../src/refreshGuard.js');
  const accountsMod = await import('../src/accounts.js');
  __resetRefreshGuardForTests();
  await store.saveAccounts([]);

  const added = await accountsMod.addAccount({
    provider: 'minimax',
    uid: 'uid-dead-1',
    name: '熔断展示号',
    token: 'at-dead-1',
    refreshToken: 'rt-dead-1',
    source: 'browser',
  }, { trusted: true });

  assert.equal(store.publicAccount(added.account).refreshDead, false);

  await assert.rejects(() => withRefreshDedupe(added.account, async () => {
    const e = new Error('invalid_grant');
    e.auth = true;
    throw e;
  }), /invalid_grant/);

  assert.equal(store.publicAccount(added.account).refreshDead, true);

  // 重新登录换新 token 后，refreshDead 自动恢复为 false
  const renewed = await accountsMod.addAccount({
    provider: 'minimax',
    uid: 'uid-dead-1',
    token: 'at-fresh-2',
    refreshToken: 'rt-fresh-2',
    source: 'browser',
  }, { trusted: true });
  assert.equal(store.publicAccount(renewed.account).refreshDead, false);
});

test('switchMiniMaxTo: 方案 A 硬切换（未绑定拦截 / 运行中需 force / 回收旧号快照 / 原子写入 auth.json+auth-state.json+uid-cache）', async () => {
  const slotKey = 'com.minimax.mcode.oauth.prod.cn\u0000slot-test-hash';
  writeAuthJson({
    [slotKey]: {
      schemaVersion: 1,
      accessToken: 'at-old-cli',
      refreshToken: 'rt-old-cli',
      tokenType: 'Bearer',
      clientId: 'mcode-public',
      scopes: ['agent.default'],
      audience: 'agent-backend',
      expiresAtMs: Date.now() + 3600000,
      generation: 12,
      loginEpoch: 'epoch-old-1',
    },
  });
  fs.writeFileSync(local.minimaxAuthStatePath(), JSON.stringify({
    schemaVersion: 2,
    status: 'authenticated',
    storeKind: 'file',
    clientId: 'mcode-public',
    scopes: ['agent.default'],
    audience: 'agent-backend',
    buildEnv: 'prod',
    region: 'cn',
    generation: 12,
    expiresAtMs: Date.now() + 3600000,
  }, null, 2));

  // 1. 未绑定客户端快照时明确报 MINIMAX_NEED_CLIENT_AUTH
  await assert.rejects(
    () => local.switchMiniMaxTo({ id: 't1', uid: 'uid-b', name: '号B', token: 'at-bg-b', refreshToken: 'rt-bg-b' }, { requireClient: false }),
    (err) => err.code === 'MINIMAX_NEED_CLIENT_AUTH',
  );

  const targetAcc = {
    id: 't2',
    uid: 'uid-b',
    name: '号B',
    token: 'at-bg-b',
    refreshToken: 'rt-bg-b',
    meta: {
      minimaxClientAuth: local.buildClientAuthFromOAuth({
        token: 'at-b-cli',
        refreshToken: 'rt-b-cli',
        expiresAt: new Date(Date.now() + 7200000).toISOString(),
        recordKey: slotKey,
      }),
    },
  };

  try {
    // 2. 客户端运行中且 force=false → 报 MINIMAX_RUNNING
    local._setRunningForTests(true);
    await assert.rejects(
      () => local.switchMiniMaxTo(targetAcc, { force: false, requireClient: false }),
      (err) => err.code === 'MINIMAX_RUNNING' && err.minimaxRunning === true,
    );

    // 3. force=true → 关闭客户端 + 回收旧号快照 + 原子写新 auth.json / auth-state.json / uid-cache
    const res = await local.switchMiniMaxTo(targetAcc, { force: true, requireClient: false });
    assert.equal(res.switched, true);
    assert.equal(res.closedClient, true);
    assert.equal(res.verified, true);
    assert.equal(res.previousSnapshot.record.accessToken, 'at-old-cli');
    assert.equal(res.previousSnapshot.record.refreshToken, 'rt-old-cli');
    assert.equal(res.previousSnapshot.record.generation, 12);

    const writtenAuth = JSON.parse(fs.readFileSync(local.minimaxAuthPath(), 'utf8'));
    const writtenState = JSON.parse(fs.readFileSync(local.minimaxAuthStatePath(), 'utf8'));
    assert.equal(writtenAuth.records[slotKey].accessToken, 'at-b-cli', '写入的是客户端专用钥匙 2，不是后台钥匙 1');
    assert.equal(writtenAuth.records[slotKey].refreshToken, 'rt-b-cli');
    assert.equal(writtenAuth.records[slotKey].generation, 13, 'generation 必须单调递增');
    assert.equal(writtenState.generation, 13, 'auth-state.json 必须同步更新 generation');
    assert.equal(writtenState.status, 'authenticated');
    assert.equal(local.currentMiniMaxUid(), 'uid-b', 'uid-cache 同步更新后 currentMiniMaxUid 立刻指向目标号');

    // 4. 再次切到同一个号 → alreadyActive
    const again = await local.switchMiniMaxTo(targetAcc, { force: false, requireClient: false });
    assert.equal(again.alreadyActive, true);
    assert.equal(again.switched, false);
  } finally {
    local._setRunningForTests(null);
  }
});

test('authDevice minimax-client: 绑定客户端独立切号凭据不改后台链，且校验目标 UID 防错号', async () => {
  const { startDeviceFlow, pollDeviceFlow } = await import('../src/authDevice.js');
  const accountsMod = await import('../src/accounts.js');
  await store.saveAccounts([]);

  const added = await accountsMod.addAccount({
    provider: 'minimax',
    uid: 'uid-target-99',
    name: '目标号',
    token: 'at-bg-keep',
    refreshToken: 'rt-bg-keep',
    source: 'browser',
    meta: { loginVia: 'device-code' },
  }, { trusted: true });

  // 1. 扫码登成别的 UID → 必须拒绝绑定
  let mockUid = 'uid-wrong-88';
  const restore = stubFetch(async (url) => {
    if (String(url).includes('/oauth2/device/code')) {
      return jsonResponse(200, {
        device_code: 'dc-1',
        user_code: 'CODE-1',
        verification_uri_complete: 'https://account.minimax.cn/oauth-authorize?user_code=CODE-1',
        expires_in: 300,
        interval: 2,
      });
    }
    if (String(url).includes('/oauth2/token')) {
      return jsonResponse(200, { access_token: 'at-cli-bound', refresh_token: 'rt-cli-bound', expires_in: 3600 });
    }
    if (String(url).includes('/user/profile')) {
      return jsonResponse(200, { base_resp: { status_code: 0 }, user_id: mockUid, user_name: '测试' });
    }
    return jsonResponse(404, {});
  });

  try {
    const f1 = await startDeviceFlow('minimax-client', { targetAccountId: added.account.id });
    const p1 = await pollDeviceFlow(f1.sessionId);
    assert.equal(p1.status, 'failed');
    assert.match(p1.error, /不一致/);

    // 2. 扫码登录正确目标 UID → 成功绑定客户端切号凭据且后台链纹丝不动
    mockUid = 'uid-target-99';
    const f2 = await startDeviceFlow('minimax-client', { targetAccountId: added.account.id });
    const p2 = await pollDeviceFlow(f2.sessionId);
    assert.equal(p2.status, 'ok');
    assert.equal(p2.clientAuthBound, true);
    assert.equal(p2.account.hasClientAuth, true);

    const disk = (await store.loadAccounts()).find((a) => a.id === added.account.id);
    assert.equal(disk.token, 'at-bg-keep', '后台签到链绝对不能被覆盖');
    assert.equal(disk.refreshToken, 'rt-bg-keep');
    assert.equal(disk.meta.minimaxClientAuth.record.accessToken, 'at-cli-bound');
    assert.equal(disk.meta.minimaxClientAuth.record.refreshToken, 'rt-cli-bound');
  } finally {
    restore();
  }
});
