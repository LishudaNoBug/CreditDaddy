/**
 * Electron / Chromium 系应用的本地凭据读写底座 — 供 CodeBuddy CN IDE 与
 * VS Code CodeBuddy 插件共用（两者都是 VS Code 分支，SecretStorage 实现一致）。
 *
 * 存储模型：
 *   <userData>/Local State 的 os_crypt.encrypted_key（base64，前 5 字节 "DPAPI"）
 *     → Windows DPAPI（CurrentUser）解出 32 字节主密钥
 *   <userData>/User/globalStorage/state.vscdb（SQLite ItemTable）
 *     key   = secret://{"extensionId":"…","key":"…"}
 *     value = {"type":"Buffer","data":[...]}
 *     data  = "v10" + nonce(12) + AES-256-GCM 密文 + tag(16)
 *
 * 主密钥按 Local State 路径分别缓存（不同应用是不同的密钥）。
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import cp from 'node:child_process';

export const V10 = Buffer.from('v10', 'ascii');

// ─────────────────────────── DPAPI（Windows） ───────────────────────────

/**
 * PowerShell 可执行文件的绝对路径。
 * 直接 spawn 裸名 'powershell.exe' 依赖调用方进程的 PATH：Electron 被非标准启动器/裁剪过
 * PATH 的环境拉起时会 ENOENT（本机实测：从受限 PATH 的终端启动桌面壳，豆包扫描报
 * 「spawn powershell.exe ENOENT」）。所以先扫 PATH（尊重用户自装 PowerShell 7 的覆盖），
 * 再按 Windows 固定安装位兜底，都没有才退回裸名让错误原样抛出。
 */
let psExeCache = null;
function powershellExe() {
  if (psExeCache) return psExeCache;
  const sys = process.env.SystemRoot || process.env.windir || 'C:\\Windows';
  const dirs = String(process.env.Path || process.env.PATH || '').split(';').filter(Boolean);
  const names = ['powershell.exe', 'pwsh.exe'];
  for (const d of dirs) {
    for (const n of names) {
      const p = path.join(d.trim(), n);
      try { if (fs.existsSync(p)) { psExeCache = p; return p; } } catch { /* 目录不可读，跳过 */ }
    }
  }
  for (const p of [path.join(sys, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    path.join(sys, 'SysWOW64', 'WindowsPowerShell', 'v1.0', 'powershell.exe')]) {
    try { if (fs.existsSync(p)) { psExeCache = p; return p; } } catch { /* 忽略 */ }
  }
  psExeCache = 'powershell.exe';
  return psExeCache;
}

/** Windows DPAPI 解密（异步子进程，绝不 spawnSync 卡住 Electron 主进程） */
function dpapiUnprotect(blob) {
  const tmpIn = path.join(os.tmpdir(), `cd-dpapi-${process.pid}-${crypto.randomBytes(4).toString('hex')}.in`);
  const tmpOut = `${tmpIn}.out`;
  fs.writeFileSync(tmpIn, blob, { mode: 0o600 });
  const q = (p) => String(p).replace(/'/g, "''");
  const script = [
    'Add-Type -AssemblyName System.Security',
    `$b = [IO.File]::ReadAllBytes('${q(tmpIn)}')`,
    '$p = [Security.Cryptography.ProtectedData]::Unprotect($b, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)',
    `[IO.File]::WriteAllBytes('${q(tmpOut)}', $p)`,
  ].join('; ');
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const cleanup = () => {
    try { fs.unlinkSync(tmpIn); } catch { /* 已删 */ }
    try { fs.unlinkSync(tmpOut); } catch { /* 已删 */ }
  };
  return new Promise((resolve, reject) => {
    const child = cp.spawn(powershellExe(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded], {
      windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'],
    });
    let err = '';
    const timer = setTimeout(() => { try { child.kill(); } catch { /* 已退出 */ } }, 15_000);
    child.stderr.on('data', (c) => { err += c; });
    child.on('error', (e) => { clearTimeout(timer); cleanup(); reject(new Error('无法调用 PowerShell 做 DPAPI 解密：' + e.message)); });
    child.on('close', (code) => {
      clearTimeout(timer);
      try {
        if (code !== 0) throw new Error((err || '').trim() || `DPAPI 解密进程退出码 ${code}`);
        let out;
        try { out = fs.readFileSync(tmpOut); } catch { throw new Error('DPAPI 解密未产生输出'); }
        cleanup();
        resolve(out);
      } catch (e) {
        cleanup();
        reject(e);
      }
    });
  });
}

// 主密钥按 Local State 路径缓存：不同应用（CodeBuddy CN IDE / VS Code）密钥不同
const keyCache = new Map();

/**
 * 解出某个应用的 OSCrypt 主密钥（32 字节）。
 * @param {string} localStatePath <userData>/Local State
 */
export async function getOscryptMasterKey(localStatePath) {
  const cached = keyCache.get(localStatePath);
  if (cached) return cached;
  if (process.platform !== 'win32') {
    throw new Error('当前平台暂不支持读取该应用的登录凭据（仅支持 Windows；macOS 走 Keychain，需单独适配）');
  }
  let raw;
  try {
    raw = JSON.parse(await fsp.readFile(localStatePath, 'utf8'));
  } catch (e) {
    throw new Error(`读取 Local State 失败：${e.message}`);
  }
  const b64 = raw?.os_crypt?.encrypted_key;
  if (typeof b64 !== 'string' || !b64) {
    throw new Error('Local State 中没有 os_crypt.encrypted_key（客户端可能尚未登录过）');
  }
  const buf = Buffer.from(b64, 'base64');
  const blob = buf.subarray(0, 5).toString('ascii') === 'DPAPI' ? buf.subarray(5) : buf;
  const key = await dpapiUnprotect(blob);
  if (key.length !== 32) throw new Error(`OSCrypt 主密钥长度异常（${key.length} 字节，期望 32）`);
  keyCache.set(localStatePath, key);
  return key;
}

/** 测试钩子：注入 / 清除某个 Local State 的主密钥 */
export function _setOscryptKeyForTests(localStatePath, key) {
  if (key) keyCache.set(localStatePath, key);
  else keyCache.delete(localStatePath);
}

// ─────────────────────── OSCrypt v10 ───────────────────────

/** v10 密文 → 明文（UTF-8） */
export function decryptV10(masterKey, buf) {
  if (!buf || buf.length < 31 || !buf.subarray(0, 3).equals(V10)) {
    throw new Error('凭据不是 v10 加密格式（可能客户端版本已变更）');
  }
  const nonce = buf.subarray(3, 15);
  const tag = buf.subarray(buf.length - 16);
  const ct = buf.subarray(15, buf.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', masterKey, nonce);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
}

/** 明文（UTF-8） → v10 密文 */
export function encryptV10(masterKey, plaintext) {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', masterKey, nonce);
  const ct = Buffer.concat([c.update(String(plaintext), 'utf8'), c.final()]);
  return Buffer.concat([V10, nonce, ct, c.getAuthTag()]);
}

// ─────────────────────── SQLite（state.vscdb） ───────────────────────

/**
 * state.vscdb 读写。daemon 可能跑在 Electron 主进程（Node 22，node:sqlite 需
 * --experimental-sqlite）或纯 Node（Node 24 内置可用）：先试进程内模块，
 * 不可用时用自身二进制以 ELECTRON_RUN_AS_NODE 子进程执行同一段 SQL，
 * 避免为 SQLite 引入原生依赖。
 */
let sqliteDriver = null;
async function builtinSqlite() {
  if (sqliteDriver !== null) return sqliteDriver;
  try {
    sqliteDriver = await import('node:sqlite');
  } catch {
    sqliteDriver = false;
  }
  return sqliteDriver;
}

const SQLITE_CHILD = `
const { DatabaseSync } = require('node:sqlite');
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { input += c; });
process.stdin.on('end', () => {
  let out;
  try {
    const req = JSON.parse(input);
    const db = new DatabaseSync(req.file, { timeout: 5000 });
    try {
      if (req.op === 'get') {
        const row = db.prepare('SELECT value FROM ItemTable WHERE key = ?').get(req.key);
        out = { ok: true, value: row ? String(row.value) : null };
      } else if (req.op === 'set') {
        db.exec('BEGIN IMMEDIATE');
        try {
          const cur = db.prepare('SELECT key FROM ItemTable WHERE key = ?').get(req.key);
          if (cur) db.prepare('UPDATE ItemTable SET value = ? WHERE key = ?').run(req.value, req.key);
          else db.prepare('INSERT INTO ItemTable (key, value) VALUES (?, ?)').run(req.key, req.value);
          db.exec('COMMIT');
        } catch (e) { try { db.exec('ROLLBACK'); } catch {} throw e; }
        out = { ok: true };
      } else if (req.op === 'keys') {
        const rows = db.prepare('SELECT key FROM ItemTable WHERE key LIKE ?').all(req.pattern || '%');
        out = { ok: true, keys: rows.map((r) => r.key) };
      } else {
        out = { ok: false, error: 'unknown op' };
      }
    } finally {
      try { db.close(); } catch {}
    }
  } catch (e) { out = { ok: false, error: e.message }; }
  process.stdout.write(JSON.stringify(out));
});
`;

function sqliteChild(req) {
  const major = Number(String(process.versions.node || '0').split('.')[0]) || 0;
  const args = major < 23 ? ['--experimental-sqlite'] : [];
  const env = { ...process.env };
  if (process.versions.electron) env.ELECTRON_RUN_AS_NODE = '1';
  return new Promise((resolve, reject) => {
    const child = cp.spawn(process.execPath, args, { env, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    const timer = setTimeout(() => { try { child.kill(); } catch { /* 已退出 */ } }, 20_000);
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('error', (e) => { clearTimeout(timer); reject(new Error('无法启动 SQLite 子进程：' + e.message)); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) return reject(new Error((err || '').trim() || `SQLite 子进程退出码 ${code}`));
      try {
        const j = JSON.parse(out.trim());
        if (!j.ok) return reject(new Error(j.error || 'SQLite 操作失败'));
        resolve(j);
      } catch (e) {
        reject(new Error('SQLite 子进程输出无法解析：' + e.message));
      }
    });
    child.stdin.end(JSON.stringify(req));
  });
}

// node:sqlite 自 Node 22.5 引入（22/23 需 --experimental-sqlite，23+ 默认可用）；
// 桌面版 Electron 37 内置 Node 22，命令行版 Node 20 则完全没有该模块，给明确提示而不是崩在子进程
const NODE_VER = String(process.versions.node || '0').split('.').map((n) => Number(n) || 0);
const SQLITE_SUPPORTED = NODE_VER[0] > 22 || (NODE_VER[0] === 22 && NODE_VER[1] >= 5);

/**
 * 执行一次 SQLite 操作。
 * @param {{op:'get'|'set'|'keys', file:string, key?:string, value?:string, pattern?:string}} req
 */
export async function sqliteRun(req) {
  if (!SQLITE_SUPPORTED) {
    throw new Error(`读取该应用的登录凭据需要 Node 22.5+（当前 ${process.versions.node}）；桌面版已内置，命令行版请升级 Node 或改用桌面版`);
  }
  const mod = await builtinSqlite();
  if (mod) {
    let db = null;
    try {
      db = new mod.DatabaseSync(req.file, { timeout: 5000 });
      if (req.op === 'get') {
        const row = db.prepare('SELECT value FROM ItemTable WHERE key = ?').get(req.key);
        return { value: row ? String(row.value) : null };
      }
      if (req.op === 'set') {
        db.exec('BEGIN IMMEDIATE');
        try {
          const cur = db.prepare('SELECT key FROM ItemTable WHERE key = ?').get(req.key);
          if (cur) db.prepare('UPDATE ItemTable SET value = ? WHERE key = ?').run(req.value, req.key);
          else db.prepare('INSERT INTO ItemTable (key, value) VALUES (?, ?)').run(req.key, req.value);
          db.exec('COMMIT');
        } catch (e) {
          try { db.exec('ROLLBACK'); } catch { /* 事务未开 */ }
          throw e;
        }
        return {};
      }
      if (req.op === 'keys') {
        const rows = db.prepare('SELECT key FROM ItemTable WHERE key LIKE ?').all(req.pattern || '%');
        return { keys: rows.map((r) => r.key) };
      }
      throw new Error('unknown op');
    } finally {
      try { db?.close(); } catch { /* 已关闭 */ }
    }
  }
  return sqliteChild(req);
}

/**
 * 读一个 SecretStorage 条目并解密为明文。
 * @returns {Promise<{ plain: string, session: object, key: string } | null>}
 */
export async function readSecretJson({ stateDb, localState, keys }) {
  if (!fs.existsSync(stateDb)) return null;
  const masterKey = await getOscryptMasterKey(localState);
  const errors = [];
  for (const key of keys) {
    let rawValue;
    try {
      const r = await sqliteRun({ op: 'get', file: stateDb, key });
      rawValue = r.value;
    } catch (e) { errors.push(e.message); continue; }
    if (!rawValue) continue;
    try {
      const parsed = JSON.parse(rawValue);
      const data = Buffer.isBuffer(parsed?.data) ? parsed.data : Buffer.from(parsed?.data || []);
      const plain = data.length >= 31 && data.subarray(0, 3).equals(V10)
        ? decryptV10(masterKey, data)
        : Buffer.from(parsed?.data || []).toString('utf8');
      return { plain, session: JSON.parse(plain), key };
    } catch (e) {
      errors.push(`${key}: ${e.message}`);
    }
  }
  if (errors.length) throw new Error('读取登录态失败：' + errors[0]);
  return null;
}

/** 把 JSON 明文加密写回 SecretStorage（保留 "type":"Buffer" 包装） */
export async function writeSecretJson({ stateDb, localState, key, value }) {
  const masterKey = await getOscryptMasterKey(localState);
  const sealed = encryptV10(masterKey, JSON.stringify(value));
  const payload = JSON.stringify({ type: 'Buffer', data: [...sealed] });
  await sqliteRun({ op: 'set', file: stateDb, key, value: payload });
  return payload;
}

/** 列出 state.vscdb 中匹配的 secret 键 */
export async function listSecretKeys(stateDb, pattern = '%accessToken%') {
  try {
    const r = await sqliteRun({ op: 'keys', file: stateDb, pattern });
    return (r.keys || []).filter((k) => k.startsWith('secret://'));
  } catch {
    return [];
  }
}
