/**
 * 豆包本机凭据：v10 + host 哈希前缀的解析口径（2026-11-13 实测形状）+ cookie 头拼装。
 * 只测纯函数，不碰真实客户端目录（CI 上没有豆包客户端）。
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

const dl = await import('../src/doubaoLocal.js');

const HOST = '.doubao.com';

/** 按 Chromium DB v24+ 的实际形状造一段 v10 密文 */
function makeV10(key, host, plain, { withHash = true } = {}) {
  const prefix = withHash ? crypto.createHash('sha256').update(host).digest() : Buffer.alloc(0);
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(Buffer.concat([prefix, Buffer.from(plain, 'utf8')])), c.final()]);
  return Buffer.concat([Buffer.from('v10', 'ascii'), nonce, ct, c.getAuthTag()]);
}

test('decryptCookieValue：v10 密文剥掉 32 字节 host 哈希前缀后还原明文', () => {
  const key = crypto.randomBytes(32);
  const blob = makeV10(key, HOST, '7e4dd690f31c4797f0011e84f917c9ac');
  assert.equal(dl.decryptCookieValue(key, blob, HOST), '7e4dd690f31c4797f0011e84f917c9ac');
});

test('decryptCookieValue：前缀与 host_key 不匹配时不剥（老库/跨域值保持原样）', () => {
  const key = crypto.randomBytes(32);
  const blob = makeV10(key, 'www.doubao.com', 'v', { withHash: false });
  assert.equal(dl.decryptCookieValue(key, blob, HOST), 'v');
});

test('decryptCookieValue：空值 / 非 v10 格式返回 null 而不是抛', () => {
  const key = crypto.randomBytes(32);
  assert.equal(dl.decryptCookieValue(key, null, HOST), null);
  assert.equal(dl.decryptCookieValue(key, Buffer.from('plain-text', 'utf8'), HOST), null);
});

test('decryptCookieValue：错误主密钥抛 GCM 校验失败（不静默出错值）', () => {
  const key = crypto.randomBytes(32);
  const wrong = crypto.randomBytes(32);
  const blob = makeV10(key, HOST, 'sid');
  assert.throws(() => dl.decryptCookieValue(wrong, blob, HOST));
});

test('cookieExpiryMs：0（会话 cookie）→ 0；Chromium 微秒 → 毫秒时间戳', () => {
  assert.equal(dl.cookieExpiryMs(0), 0);
  // Chromium 时间 = 自 1601 起的微秒；换算到毫秒级（1.3e16 已超 Number 安全整数，容 1ms 误差）
  const want = Date.UTC(2026, 10, 13);
  const chromeUs = (want + 11644473600000) * 1000;
  assert.ok(Math.abs(dl.cookieExpiryMs(chromeUs) - want) <= 1, `got ${dl.cookieExpiryMs(chromeUs)} want ${want}`);
});

test('buildCookieHeader：name=value 用「; 」拼，不丢顺序', () => {
  assert.equal(
    dl.buildCookieHeader([{ name: 'sessionid', value: 'a' }, { name: 'uid_tt', value: 'b' }]),
    'sessionid=a; uid_tt=b',
  );
});

test('doubaoProfiles：只认带 Network\\Cookies 的目录（Local State 在数据目录根上）', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-doubao-profiles-'));
  try {
    for (const name of ['Default', 'Profile 1']) {
      fs.mkdirSync(path.join(root, name, 'Network'), { recursive: true });
      fs.writeFileSync(path.join(root, name, 'Network', 'Cookies'), '');
    }
    fs.mkdirSync(path.join(root, 'Crashpad'), { recursive: true });
    fs.writeFileSync(path.join(root, 'Local State'), '{}');
    assert.deepEqual(dl.doubaoProfiles(root).map((p) => path.basename(p)).sort(), ['Default', 'Profile 1']);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
