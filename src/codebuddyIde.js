/**
 * 本机 CodeBuddy CN IDE 凭据 — 读取已登录账号、切换当前账号。
 *
 * CodeBuddy CN IDE（VS Code 分支）的登录态与 WorkBuddy 桌面端是两套互不相通的存储：
 *   WorkBuddy 桌面端：%LOCALAPPDATA%\CodeBuddyExtension\Data\Public\auth\workbuddy-desktop.info
 *   CodeBuddy CN IDE：%APPDATA%\CodeBuddy CN\User\globalStorage\state.vscdb（SQLite ItemTable）
 * 因此切换 WorkBuddy 的会话文件不会影响 IDE 的登录态，必须单独写入。
 *
 * secret 键（值 = `{"type":"Buffer","data":[...]}`）：
 *   secret://{"extensionId":"tencent-cloud.coding-copilot","key":"planning-genie.new.accessTokencn"}
 * data 前 3 字节是 "v10"（Electron OSCrypt / Chromium 格式），其后为
 *   12 字节 nonce + AES-256-GCM 密文 + 16 字节 tag，
 * 主密钥在 <userData>/Local State 的 os_crypt.encrypted_key（base64，前 5 字节 "DPAPI"），
 * 由 Windows DPAPI（CurrentUser）保护。
 *
 * 解密后结构与 WorkBuddy 会话文件同构：
 *   { account: { uid, nickname, uin… }, auth: { accessToken, refreshToken, expiresAt, domain… }, accounts: [...] }
 * 所以账号库里直接复用 meta.session 承载这份模板。
 *
 * 切换账号：改 state.vscdb 的 secret 值 → 重启 IDE 生效。
 * IDE 运行时持有数据库连接与内存态（退出时还会回写），必须先关闭再写，见 terminateCodebuddyIde。
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import cp from 'node:child_process';
import { execFileSync } from 'node:child_process';
import { inspectToken } from './workbuddyClient.js';

const V10 = Buffer.from('v10', 'ascii');
const EXE_NAME = 'CodeBuddy CN.exe';
const APP_DIR_NAME = 'CodeBuddy CN';
const USER_DATA_DIR_NAME = 'CodeBuddy CN';
const SECRET_KEY_CN = 'secret://{"extensionId":"tencent-cloud.coding-copilot","key":"planning-genie.new.accessTokencn"}';
const SECRET_KEY_INTL = 'secret://{"extensionId":"tencent-cloud.coding-copilot","key":"planning-genie.new.accessToken"}';

const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

// ─────────────────────────── 路径 ───────────────────────────

/** IDE 用户数据目录（Electron app.getPath('userData')） */
export function codebuddyIdeUserDataDir() {
  const home = os.homedir();
  if (process.platform === 'win32') {
    return path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'), USER_DATA_DIR_NAME);
  }
  if (process.platform === 'darwin') return path.join(home, 'Library', 'Application Support', USER_DATA_DIR_NAME);
  return path.join(process.env.XDG_CONFIG_HOME || path.join(home, '.config'), USER_DATA_DIR_NAME);
}

export function codebuddyIdeStateDb() {
  return path.join(codebuddyIdeUserDataDir(), 'User', 'globalStorage', 'state.vscdb');
}

export function codebuddyIdeLocalState() {
  return path.join(codebuddyIdeUserDataDir(), 'Local State');
}

/** 客户端可执行文件候选（安装包允许自定义目录，常见装在 D 盘，如 D:\CodeBuddy CN） */
export function codebuddyIdeExeCandidates() {
  if (process.platform === 'win32') {
    const home = os.homedir();
    const la = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const pf = process.env.ProgramFiles || 'C:\\Program Files';
    const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const dirs = [
      path.join(la, 'Programs', APP_DIR_NAME),
      path.join(la, APP_DIR_NAME),
      path.join(pf, APP_DIR_NAME),
      path.join(pf86, APP_DIR_NAME),
    ];
    // 自定义安装目录最常见的就是把盘符换成 D/E（默认 C:\CodeBuddy CN）
    for (const drive of ['C:', 'D:', 'E:', 'F:']) dirs.push(`${drive}\\${APP_DIR_NAME}`);
    return dirs.map((d) => path.join(d, EXE_NAME));
  }
  if (process.platform === 'darwin') return [`/Applications/${APP_DIR_NAME}.app`];
  return [];
}

/** 已安装的客户端路径（找不到返回 null） */
export function codebuddyIdeClientPath() {
  for (const p of codebuddyIdeExeCandidates()) {
    try { if (fs.existsSync(p)) return p; } catch { /* 下一个 */ }
  }
  return null;
}

export function codebuddyIdeRunning() {
  if (process.platform !== 'win32') return false;
  try {
    const out = execFileSync('tasklist.exe', ['/FI', `IMAGENAME eq ${EXE_NAME}`, '/NH'], {
      windowsHide: true, stdio: 'pipe', timeout: 8000,
    }).toString();
    return /CodeBuddy CN\.exe/i.test(out);
  } catch {
    return false;
  }
}

/**
 * 本机 CodeBuddy CN IDE 探测（面板「客户端」状态与切换拦截用）。
 * installed 只认 exe：凭据目录不足以证明装了客户端（也能是别的机器同步来的）。
 */
export function detectCodebuddyIde() {
  const clientPath = codebuddyIdeClientPath();
  const userDataDir = codebuddyIdeUserDataDir();
  const db = codebuddyIdeStateDb();
  const dbExists = fs.existsSync(db);
  return {
    installed: Boolean(clientPath),
    clientPath,
    userDataDir,
    dbExists,
    signedIn: dbExists,
    running: codebuddyIdeRunning(),
  };
}

/** 关闭 IDE 客户端：先温和（taskkill /T），不退再强杀。切换写库前必须先调。 */
export function terminateCodebuddyIde({ timeoutMs = 8000 } = {}) {
  if (process.platform !== 'win32') return { closed: false, running: false, supported: false };
  if (!codebuddyIdeRunning()) return { closed: false, running: false, supported: true };
  try { execFileSync('taskkill.exe', ['/IM', EXE_NAME, '/T'], { windowsHide: true, stdio: 'ignore', timeout: 15_000 }); } catch { /* 可能已退出 */ }
  let deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && codebuddyIdeRunning()) nap(250);
  if (codebuddyIdeRunning()) {
    try { execFileSync('taskkill.exe', ['/IM', EXE_NAME, '/T', '/F'], { windowsHide: true, stdio: 'ignore', timeout: 15_000 }); } catch { /* 同上 */ }
    deadline = Date.now() + 3000;
    while (Date.now() < deadline && codebuddyIdeRunning()) nap(250);
  }
  return { closed: !codebuddyIdeRunning(), running: codebuddyIdeRunning(), supported: true };
}

// ─────────────────────── OSCrypt（v10 / AES-256-GCM） ───────────────────────

/**
 * 解出 OSCrypt 主密钥（32 字节）。
 * Windows：Local State → os_crypt.encrypted_key → 去 "DPAPI" 前缀 → DPAPI(CurrentUser) 解密。
 * macOS / Linux：Electron 的 Keychain / libsecret 机制不同，暂不支持，明确报错。
 */
let cachedMasterKey = null;
export async function getCodebuddyIdeMasterKey() {
  if (cachedMasterKey) return cachedMasterKey;
  if (process.platform !== 'win32') {
    throw new Error('当前平台暂不支持读取 CodeBuddy CN IDE 凭据（仅支持 Windows；macOS 走 Keychain，需单独适配）');
  }
  const file = codebuddyIdeLocalState();
  let raw;
  try {
    raw = JSON.parse(await fsp.readFile(file, 'utf8'));
  } catch (e) {
    throw new Error(`读取 CodeBuddy CN IDE 的 Local State 失败：${e.message}`);
  }
  const b64 = raw?.os_crypt?.encrypted_key;
  if (typeof b64 !== 'string' || !b64) {
    throw new Error('CodeBuddy CN IDE 的 Local State 中没有 os_crypt.encrypted_key（客户端可能尚未登录过）');
  }
  const buf = Buffer.from(b64, 'base64');
  const prefix = buf.subarray(0, 5).toString('ascii');
  const blob = prefix === 'DPAPI' ? buf.subarray(5) : buf;
  const key = await dpapiUnprotect(blob);
  if (key.length !== 32) throw new Error(`OSCrypt 主密钥长度异常（${key.length} 字节，期望 32）`);
  cachedMasterKey = key;
  return key;
}

/** 测试钩子：注入主密钥（避免测试机依赖 Local State） */
export function _setMasterKeyForTests(key) { cachedMasterKey = key || null; }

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
    const child = cp.spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded], {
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
 * state.vscdb 读写。daemon 可能跑在 Electron 主进程（Node 22，node:sqlite 需 --experimental-sqlite）
 * 或纯 Node（Node 24 内置可用）：先试进程内模块，不可用时用自身二进制以
 * ELECTRON_RUN_AS_NODE 子进程执行同一段 SQL，避免为 SQLite 引入原生依赖。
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

async function sqliteRun(req) {
  if (!SQLITE_SUPPORTED) {
    throw new Error(`读取 CodeBuddy CN IDE 凭据需要 Node 22.5+（当前 ${process.versions.node}）；桌面版已内置，命令行版请升级 Node 或改用桌面版`);
  }
  const mod = await builtinSqlite();
  if (mod) {
    let db = null;
    try {
      // 走同步 API：Node 24 的 DatabaseSync，与子进程脚本语义一致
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

// ─────────────────────── 会话读取 / 写入 ───────────────────────

/** 找出 IDE 里承载登录态的 secret 键（优先国内版） */
async function findSecretKeys() {
  const keys = new Set();
  try {
    const r = await sqliteRun({ op: 'keys', file: codebuddyIdeStateDb(), pattern: '%accessToken%' });
    for (const k of r.keys || []) {
      if (k.startsWith('secret://') && k.includes('coding-copilot')) keys.add(k);
    }
  } catch { /* 主查询失败时按固定键尝试 */ }
  keys.add(SECRET_KEY_CN);
  keys.add(SECRET_KEY_INTL);
  return [...keys];
}

/**
 * 读取 IDE 当前登录态。
 * @returns {Promise<{ session: object, key: string, file: string } | null>}
 */
export async function readCodebuddyIdeSession() {
  const file = codebuddyIdeStateDb();
  if (!fs.existsSync(file)) return null;
  const masterKey = await getCodebuddyIdeMasterKey();
  const errors = [];
  for (const key of await findSecretKeys()) {
    let rawValue;
    try {
      const r = await sqliteRun({ op: 'get', file, key });
      rawValue = r.value;
    } catch (e) { errors.push(e.message); continue; }
    if (!rawValue) continue;
    try {
      const parsed = JSON.parse(rawValue);
      const data = Buffer.isBuffer(parsed?.data) ? parsed.data : Buffer.from(parsed?.data || []);
      const plain = data.length >= 31 && data.subarray(0, 3).equals(V10)
        ? decryptV10(masterKey, data)
        : Buffer.from(parsed?.data || []).toString('utf8');
      const session = JSON.parse(plain);
      if (session?.auth?.accessToken) return { session, key, file };
    } catch (e) {
      errors.push(`${key}: ${e.message}`);
    }
  }
  if (errors.length) throw new Error('读取 CodeBuddy CN IDE 登录态失败：' + errors[0]);
  return null;
}

/** 当前 IDE 登录的 uid（未登录 / 读取失败返回 null） */
export async function currentCodebuddyIdeUid() {
  try {
    const r = await readCodebuddyIdeSession();
    return r?.session?.account?.uid || null;
  } catch {
    return null;
  }
}

/**
 * IDE 会话 JSON → 账号记录（供 addAccount）。
 * 结构与 WorkBuddy 会话同构，直接复用 meta.session 承载模板；provider 单独记为 codebuddy，
 * 与 WorkBuddy 产品线分开管理（两套存储互不影响）。
 */
export function codebuddySessionToAccount(session, source = 'CodeBuddy CN 当前登录') {
  const token = session?.auth?.accessToken;
  if (typeof token !== 'string' || !token) return null;
  const info = inspectToken(token);
  if (!info.provider) return null;
  const acc = session.account || {};
  const auth = session.auth || {};
  const iso = (ms) => (Number.isFinite(Number(ms)) && Number(ms) > 0 ? new Date(Number(ms)).toISOString() : null);
  const rawPhone = typeof acc.phoneNumber === 'string' ? acc.phoneNumber.trim() : '';
  const phone = (!rawPhone || rawPhone.includes('*')) ? (info.phone || rawPhone || null) : rawPhone;
  const { accessToken: _a, refreshToken: _r, ...authRest } = auth;
  return {
    provider: 'codebuddy',
    token,
    refreshToken: auth.refreshToken || null,
    expiresAt: iso(auth.expiresAt) || info.expiresAt,
    uid: acc.uid || info.uid,
    name: acc.nickname || acc.name || null,
    email: acc.email || null,
    source,
    meta: {
      domain: auth.domain || info.host,
      enterpriseId: acc.enterpriseId || null,
      phone,
      refreshExpiresAt: iso(auth.refreshExpiresAt),
      session: {
        account: session.account || acc,
        auth: authRest,
        accounts: Array.isArray(session.accounts) ? session.accounts : [],
      },
    },
  };
}

/** 读取本机 IDE 当前登录 → 标准化账号（未登录返回 null） */
export async function codebuddyIdeLiveAccount() {
  const r = await readCodebuddyIdeSession();
  if (!r) return null;
  return codebuddySessionToAccount(r.session, 'CodeBuddy CN 当前登录');
}

function backupStateDb(file) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const bak = `${file}.creditdaddy.${stamp}.bak`;
  try { fs.copyFileSync(file, bak); } catch { /* 备份失败不阻断切换，但会在返回值里体现 */ }
  return bak;
}

/**
 * 把账号写成 IDE 当前登录（切换账号）。
 * 调用方须先关闭 IDE（terminateCodebuddyIde），否则客户端持有连接/退出回写会覆盖。
 * @returns {{ file: string, previousUid: string|null, backup: string|null }}
 */
export async function writeCodebuddyIdeSession(account) {
  const s = account?.meta?.session;
  if (!s?.account) throw new Error('该账号缺少 CodeBuddy CN IDE 会话信息，请从本机重新导入后再切换');
  const file = codebuddyIdeStateDb();
  if (!fs.existsSync(file)) throw new Error('未找到 CodeBuddy CN IDE 的登录数据库，请先在 IDE 里登录一次');
  const masterKey = await getCodebuddyIdeMasterKey();

  // 顺带读出 IDE 当前会话：previousUid 用于防丢号回显，
  // sessionState 则是 IDE 生成的会话标识（浏览器登录 / 手工 Token 导入的账号没有它）
  let current = null;
  try { current = (await readCodebuddyIdeSession())?.session || null; } catch { /* 旧会话解不开不影响写入 */ }
  const previousUid = current?.account?.uid || null;

  const ms = (iso) => (iso ? new Date(iso).getTime() : undefined);
  const auth = {
    // 只补 IDE 专有的 sessionState，其余一律以目标账号为准——
    // 全量合并会把旧账号的 phoneNumber / uin 等身份字段串到新账号上
    ...(s.auth?.sessionState ? {} : (current?.auth?.sessionState ? { sessionState: current.auth.sessionState } : {})),
    ...(s.auth || {}),
    accessToken: account.token,
    refreshToken: account.refreshToken || s.auth?.refreshToken,
    expiresAt: ms(account.expiresAt) ?? s.auth?.expiresAt,
    lastRefreshTime: Date.now(),
  };
  const session = {
    account: s.account,
    auth,
    accounts: Array.isArray(s.accounts) && s.accounts.length ? s.accounts : (Array.isArray(current?.accounts) ? current.accounts : []),
  };
  const sealed = encryptV10(masterKey, JSON.stringify(session));
  const value = JSON.stringify({ type: 'Buffer', data: [...sealed] });
  const backup = backupStateDb(file);
  // 优先写国内版键；不存在时写国际版键，两者都没有则补国内版键（新装未登录的 IDE 不走到这里）
  const keys = await findSecretKeys();
  const target = keys.includes(SECRET_KEY_CN) ? SECRET_KEY_CN : keys[0] || SECRET_KEY_CN;
  await sqliteRun({ op: 'set', file, key: target, value });
  return { file, previousUid, backup };
}
