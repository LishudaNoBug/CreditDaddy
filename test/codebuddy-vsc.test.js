import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  codebuddyVscSessionToAccount,
  buildCodebuddyVscSession,
  codebuddyVscStateDb,
  codebuddyVscUserDataDir,
} from '../src/codebuddyVsc.js';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

function makeFakeJwt({ sub = 'u-vsc-1', iss = 'https://www.codebuddy.cn/auth', exp = Math.floor(Date.now() / 1000) + 86400, phone = '13800138000' } = {}) {
  return [
    b64({ alg: 'none', typ: 'JWT' }),
    b64({ sub, iss, exp, preferred_username: phone, name: '测试账号' }),
    'sig',
  ].join('.');
}

function makeRawSession() {
  const token = makeFakeJwt();
  const exp = Date.now() + 3600_000;
  return {
    account: { uid: 'acc-vsc', nickname: '过', phoneNumber: '138****0000' },
    auth: { accessToken: token, refreshToken: 'rt-vsc', expiresAt: exp, domain: 'www.codebuddy.cn', sessionState: 'state-vsc' },
    accounts: [{ uid: 'acc-vsc', nickname: '过' }],
    // 插件特有的顶层扁平字段
    id: 'acc-vsc',
    token,
    accessToken: token,
    refreshToken: 'rt-vsc',
    expiresAt: exp,
    domain: 'www.codebuddy.cn',
    converted: true,
  };
}

test('codebuddyVscSessionToAccount：保留插件顶层扁平字段，剔除 token 类字段', () => {
  const raw = makeRawSession();
  const rec = codebuddyVscSessionToAccount(raw);

  // IDE 与 VS Code 插件共用 codebuddy 产品线（切换时一次写两边）
  assert.equal(rec.provider, 'codebuddy');
  assert.equal(rec.uid, 'acc-vsc');
  assert.equal(rec.name, '过');
  assert.equal(rec.refreshToken, 'rt-vsc');
  assert.equal(rec.meta.domain, 'www.codebuddy.cn');

  // 顶层 id / converted 必须保留（写入时原样还原）
  assert.equal(rec.meta.session.id, 'acc-vsc');
  assert.equal(rec.meta.session.converted, true);
  // token 类字段一律不进模板
  assert.equal(rec.meta.session.token, undefined);
  assert.equal(rec.meta.session.accessToken, undefined);
  assert.equal(rec.meta.session.refreshToken, undefined);
  assert.equal(rec.meta.session.auth.accessToken, undefined);
  assert.equal(rec.meta.session.auth.refreshToken, undefined);
  // 其余 auth 字段保留
  assert.equal(rec.meta.session.auth.sessionState, 'state-vsc');
  assert.equal(rec.meta.session.accounts.length, 1);
});

test('codebuddyVscSessionToAccount：无 token / 非 CodeBuddy token 返回 null', () => {
  assert.equal(codebuddyVscSessionToAccount({ account: {}, auth: {} }), null);
  assert.equal(codebuddyVscSessionToAccount(null), null);
  const other = makeFakeJwt({ iss: 'https://example.com/auth' });
  assert.equal(codebuddyVscSessionToAccount({ account: {}, auth: { accessToken: other } }), null);
});

test('buildCodebuddyVscSession：auth 与顶层扁平字段保持同步，其余字段原样保留', () => {
  const raw = makeRawSession();
  const rec = codebuddyVscSessionToAccount(raw);
  const session = buildCodebuddyVscSession(rec, raw, 1234567890);

  assert.equal(session.id, 'acc-vsc');
  assert.equal(session.converted, true);
  assert.equal(session.account.uid, 'acc-vsc');
  assert.equal(session.accounts.length, 1);

  // 插件读的是顶层扁平字段，必须与 auth 一致
  assert.equal(session.token, rec.token);
  assert.equal(session.accessToken, rec.token);
  assert.equal(session.auth.accessToken, rec.token);
  assert.equal(session.refreshToken, 'rt-vsc');
  assert.equal(session.auth.refreshToken, 'rt-vsc');
  assert.equal(session.expiresAt, session.auth.expiresAt);
  assert.equal(session.domain, 'www.codebuddy.cn');
  assert.equal(session.auth.lastRefreshTime, 1234567890);
});

test('buildCodebuddyVscSession：缺会话模板时抛明确错误', () => {
  assert.throws(() => buildCodebuddyVscSession({ token: 'x', meta: {} }), /缺少 CodeBuddy 会话信息/);
});

test('路径：state.vscdb 位于 VS Code 用户数据目录下', () => {
  const db = codebuddyVscStateDb();
  assert.ok(db.startsWith(codebuddyVscUserDataDir()));
  assert.ok(db.endsWith('globalStorage\\state.vscdb') || db.endsWith('globalStorage/state.vscdb'));
});
