import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  decryptV10,
  encryptV10,
  codebuddySessionToAccount,
  codebuddyIdeExeCandidates,
  codebuddyIdeStateDb,
  codebuddyIdeUserDataDir,
} from '../src/codebuddyIde.js';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

function makeFakeJwt({ sub = 'u-cb-1', iss = 'https://www.codebuddy.cn/auth', exp = Math.floor(Date.now() / 1000) + 3600, phone = '13800138000' } = {}) {
  return [
    b64({ alg: 'none', typ: 'JWT' }),
    b64({ sub, iss, exp, preferred_username: phone, name: '测试账号' }),
    'sig',
  ].join('.');
}

test('encryptV10 / decryptV10：OSCrypt 往返保持内容一致', () => {
  const key = crypto.randomBytes(32);
  const plaintext = JSON.stringify({ account: { uid: 'acc-1' }, auth: { accessToken: 'jwt' } });

  const sealed = encryptV10(key, plaintext);
  assert.equal(sealed.subarray(0, 3).toString(), 'v10');
  // v10 + nonce(12) + 密文 + tag(16)
  assert.equal(sealed.length, 3 + 12 + Buffer.byteLength(plaintext) + 16);
  assert.equal(decryptV10(key, sealed), plaintext);

  // 每次加密 nonce 不同 → 密文不同
  assert.notEqual(encryptV10(key, plaintext).toString('hex'), sealed.toString('hex'));
});

test('decryptV10：错误密钥 / 非 v10 数据抛错而不是返回垃圾', () => {
  const key = crypto.randomBytes(32);
  const sealed = encryptV10(key, 'hello');
  assert.throws(() => decryptV10(crypto.randomBytes(32), sealed));
  assert.throws(() => decryptV10(key, Buffer.from('plain text')));
});

test('codebuddySessionToAccount：IDE 会话 → 账号记录（复用 meta.session 模板）', () => {
  const token = makeFakeJwt();
  const session = {
    account: { uid: 'acc-cb', nickname: '过', phoneNumber: '138****0000' },
    auth: {
      accessToken: token,
      refreshToken: 'refresh-token-cb',
      expiresAt: Date.now() + 3600_000,
      domain: 'www.codebuddy.cn',
      sessionState: 'state-1',
      lastRefreshTime: 123,
    },
    accounts: [{ uid: 'acc-cb', nickname: '过' }],
  };

  const rec = codebuddySessionToAccount(session);
  assert.equal(rec.provider, 'codebuddy');
  assert.equal(rec.uid, 'acc-cb');
  assert.equal(rec.name, '过');
  assert.equal(rec.refreshToken, 'refresh-token-cb');
  assert.equal(rec.meta.domain, 'www.codebuddy.cn');
  // 切换模板：account 原样保留，auth 去掉 token（写入时按账号当前 token 重组）
  assert.deepEqual(rec.meta.session.account, session.account);
  assert.equal(rec.meta.session.auth.accessToken, undefined);
  assert.equal(rec.meta.session.auth.refreshToken, undefined);
  assert.equal(rec.meta.session.auth.sessionState, 'state-1');
  assert.equal(rec.meta.session.accounts.length, 1);
});

test('codebuddySessionToAccount：无 token / 非 CodeBuddy token 返回 null', () => {
  assert.equal(codebuddySessionToAccount({ account: {}, auth: {} }), null);
  assert.equal(codebuddySessionToAccount(null), null);
  // 伪造一个非 codebuddy 域的 JWT
  const other = makeFakeJwt({ iss: 'https://example.com/auth' });
  assert.equal(codebuddySessionToAccount({ account: {}, auth: { accessToken: other } }), null);
});

test('路径：数据目录与 state.vscdb 位置按平台推导，exe 候选覆盖自定义安装盘', () => {
  const db = codebuddyIdeStateDb();
  assert.ok(db.endsWith('globalStorage\\state.vscdb') || db.endsWith('globalStorage/state.vscdb'));
  assert.ok(db.startsWith(codebuddyIdeUserDataDir()));

  const cands = codebuddyIdeExeCandidates();
  if (process.platform === 'win32') {
    // 安装包允许自定义目录：D 盘 / E 盘必须覆盖（否则「已安装」会被误判成未安装）
    assert.ok(cands.some((p) => /^D:\\CodeBuddy CN\\CodeBuddy CN\.exe$/i.test(p)));
    assert.ok(cands.some((p) => /^C:\\CodeBuddy CN\\CodeBuddy CN\.exe$/i.test(p)));
  }
});
