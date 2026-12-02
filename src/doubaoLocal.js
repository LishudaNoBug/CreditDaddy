/**
 * 豆包桌面客户端会话收割 — 「全部领取」里豆包每日签到的凭据来源。
 *
 * 客户端装在哪都行（用户装 D:\DouBao 也一样）：Chromium 数据固定在
 *   %LOCALAPPDATA%\Doubao\User Data\<profile>\
 *     Local State        os_crypt.encrypted_key（base64，前 5 字节 "DPAPI"）→ DPAPI(CurrentUser) 解 32 字节主密钥
 *     Network\Cookies    Chromium SQLite，value = "v10" + nonce(12) + AES-256-GCM 密文 + tag(16)
 *
 * 两个坑（2026-11-13 本机实测）：
 *   1) Chrome ≥ v24 的明文前缀 32 字节 = SHA256(host_key)，必须在解密后、UTF-8 解码前剥掉，
 *      否则整串都是替换字符（vscdbCrypt.decryptV10 直接返字符串，不吃这个格式，所以这里自己解）。
 *   2) 客户端运行时 Cookies 可能被独占锁（WinError 32）。做法：把 Cookies + -wal + -shm
 *      一起复制到临时目录再查，复制重试几次；仍被锁就给「关掉豆包客户端再试」的明确提示。
 *
 * 只读：不改客户端任何文件，cookie 只在内存里拼成请求头，落库的是账号本身（与本机导入其它客户端同口径）。
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import cp from 'node:child_process';
import { getOscryptMasterKey } from './vscdbCrypt.js';

/** 覆盖数据目录（自定义安装 / 便携版时用） */
const ENV_DIR = 'CD_DOUBAO_USER_DATA';
/** 只认 doubao.com 域（含 www / .doubao.com） */
const HOST_MATCH = /(^|\.)doubao\.com$/i;
/** 判定会话有效所需的 cookie；缺任一条视为未登录 */
const REQUIRED = ['sessionid', 'uid_tt'];
/** Chromium 时间基准：1601-01-01 到 1970-01-01 的毫秒数 */
const CHROME_EPOCH_MS = 11644473600000;

const exists = (p) => { try { return fs.existsSync(p); } catch { return false; } };

/** 扫描结果缓存（见 scanDoubao 的注释） */
const CACHE_MS = 5 * 60_000;
let cache = null;

/**
 * 找出所有可能的客户端数据目录。
 * @returns {string[]} 形如 <LOCALAPPDATA>\Doubao\User Data
 */
export function doubaoDataDirs() {
  const out = [];
  const env = process.env[ENV_DIR];
  if (env) out.push(env);
  const la = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  // Windows 目录大小写不敏感，但枚举时按实际存在的两个写法都试（去重成了同一个）
  for (const name of ['Doubao', 'doubao']) {
    out.push(path.join(la, name, 'User Data'));
  }
  const uniq = [];
  const seen = new Set();
  for (const p of out) {
    if (!exists(p)) continue;
    const k = p.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    uniq.push(p);
  }
  return uniq;
}

/** 某个数据目录下的 profile 目录（Default / Profile N）——识别依据是 Network\Cookies */
export function doubaoProfiles(userDataDir) {
  let entries = [];
  try { entries = fs.readdirSync(userDataDir, { withFileTypes: true }); } catch { return []; }
  return entries
    .filter((e) => e.isDirectory() && exists(path.join(userDataDir, e.name, 'Network', 'Cookies')))
    .map((e) => path.join(userDataDir, e.name));
}

/** 探测结果（面板 / 检测接口用） */
export function detectDoubao() {
  const dirs = doubaoDataDirs();
  const profiles = dirs.flatMap((d) => doubaoProfiles(d).map((p) => ({ dataDir: d, profile: path.basename(p), dir: p })));
  return {
    installed: dirs.length > 0,
    dataDirs: dirs,
    profiles,
    exeHints: ['D:\\DouBao\\Doubao.exe', path.join(os.homedir(), 'DouBao', 'Doubao.exe')].filter(exists),
  };
}

// ───────────────────────── Chromium v10（带 host 哈希前缀） ─────────────────────────

/**
 * v10 密文 → 明文。host 哈希前缀按 Chromium DB v24+ 约定剥离。
 * @param {Buffer} masterKey 32 字节
 * @param {Buffer} buf 整段 encrypted_value
 * @param {string} hostKey cookies.host_key
 */
export function decryptCookieValue(masterKey, buf, hostKey) {
  if (!buf || buf.length < 31 || buf.subarray(0, 3).toString('ascii') !== 'v10') return null;
  const nonce = buf.subarray(3, 15);
  const tag = buf.subarray(buf.length - 16);
  const ct = buf.subarray(15, buf.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', masterKey, nonce);
  d.setAuthTag(tag);
  let out = Buffer.concat([d.update(ct), d.final()]);
  if (out.length > 32) {
    const want = crypto.createHash('sha256').update(hostKey).digest();
    if (out.subarray(0, 32).equals(want)) out = out.subarray(32);
  }
  return out.toString('utf8');
}

/** Chromium expires_utc（自 1601 起的微秒）→ 毫秒时间戳；0 表示会话 cookie */
export function cookieExpiryMs(expiresUtc) {
  const n = Number(expiresUtc) || 0;
  if (n <= 0) return 0;
  return Math.floor(n / 1000) - CHROME_EPOCH_MS;
}

/** cookies 数组 → 请求头字符串 */
export function buildCookieHeader(cookies) {
  return cookies.map((c) => `${c.name}=${c.value}`).join('; ');
}

// ───────────────────────── SQLite（只读 Cookie 库） ─────────────────────────

// expires_utc 是 Chromium 的微秒时间戳，常超 Number.MAX_SAFE_INTEGER：
// node:sqlite 直接读会抛「Value is too large to be represented as a JavaScript number」，
// 用 TEXT 取回来再 Number()（日期精度足够，差 1µs 无所谓）
const SQL = "SELECT host_key, name, encrypted_value, CAST(expires_utc AS TEXT) AS expires_utc FROM cookies WHERE host_key LIKE '%doubao.com' ORDER BY name";

const CHILD_SCRIPT = `
const { DatabaseSync } = require('node:sqlite');
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { input += c; });
process.stdin.on('end', () => {
  let out;
  try {
    const req = JSON.parse(input);
    const db = new DatabaseSync(req.file, { readOnly: true, timeout: 3000 });
    try {
      const rows = db.prepare(req.sql).all();
      out = { ok: true, rows: rows.map((r) => ({
        host_key: String(r.host_key),
        name: String(r.name),
        enc: r.encrypted_value ? Buffer.from(r.encrypted_value).toString('base64') : '',
        expires_utc: Number(r.expires_utc) || 0,
      })) };
    } finally { try { db.close(); } catch {} }
  } catch (e) { out = { ok: false, error: e.message }; }
  process.stdout.write(JSON.stringify(out));
});
`;

let sqliteDriver;
async function builtinSqlite() {
  if (sqliteDriver !== undefined) return sqliteDriver;
  try { sqliteDriver = await import('node:sqlite'); } catch { sqliteDriver = false; }
  return sqliteDriver;
}

/** 子进程兜底：Node 22.5+ 需 --experimental-sqlite；Electron 主进程用 ELECTRON_RUN_AS_NODE */
function sqliteChild(file) {
  const major = Number(String(process.versions.node || '0').split('.')[0]) || 0;
  const args = major < 23 ? ['--experimental-sqlite'] : [];
  const env = { ...process.env };
  if (process.versions.electron) env.ELECTRON_RUN_AS_NODE = '1';
  return new Promise((resolve, reject) => {
    const child = cp.spawn(process.execPath, args, { env, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    const timer = setTimeout(() => { try { child.kill(); } catch { /* 已退出 */ } }, 15_000);
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('error', (e) => { clearTimeout(timer); reject(new Error('无法启动 SQLite 子进程：' + e.message)); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) return reject(new Error((err || '').trim() || `SQLite 子进程退出码 ${code}`));
      try {
        const j = JSON.parse(out.trim());
        if (!j.ok) return reject(new Error(j.error || 'SQLite 查询失败'));
        resolve(j.rows || []);
      } catch (e) { reject(new Error('SQLite 子进程输出无法解析：' + e.message)); }
    });
    child.stdin.end(JSON.stringify({ file, sql: SQL }));
  });
}

async function queryCookieRows(file) {
  const mod = await builtinSqlite();
  if (mod) {
    const db = new mod.DatabaseSync(file, { readOnly: true, timeout: 3000 });
    try {
      return db.prepare(SQL).all().map((r) => ({
        host_key: String(r.host_key),
        name: String(r.name),
        enc: r.encrypted_value ? Buffer.from(r.encrypted_value).toString('base64') : '',
        expires_utc: Number(r.expires_utc) || 0,
      }));
    } finally { try { db.close(); } catch { /* 已关闭 */ } }
  }
  return sqliteChild(file);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 把 Cookie 库连 WAL 一起快照到临时目录（客户端运行时会独占锁，复制是绕开它的唯一低风险办法）。
 * 重试 3 次；仍失败给出「关掉豆包客户端」的可执行提示。
 */
async function snapshotCookies(profileDir) {
  const netDir = path.join(profileDir, 'Network');
  const src = path.join(netDir, 'Cookies');
  if (!exists(src)) throw new Error('客户端该 profile 还没有 Cookie 库（可能未登录过豆包）');
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'cd-doubao-'));
  let lastErr;
  for (let i = 0; i < 6; i += 1) {
    try {
      await fsp.copyFile(src, path.join(tmp, 'Cookies'));
      for (const extra of ['-wal', '-shm']) {
        const p = `${src}${extra}`;
        if (exists(p)) { try { await fsp.copyFile(p, path.join(tmp, `Cookies${extra}`)); } catch { /* WAL 拿不到也能读到已落盘的部分 */ } }
      }
      return tmp;
    } catch (e) {
      lastErr = e;
      if (e.code !== 'EBUSY' && e.code !== 'EPERM' && e.code !== 'EACCES') break;
      await sleep(400 * (i + 1));
    }
  }
  await fsp.rm(tmp, { recursive: true, force: true }).catch(() => {});
  throw new Error(`Cookie 库被豆包客户端占用（${lastErr?.code || lastErr?.message || '未知'}）：请退出豆包客户端后重试`);
}

/**
 * 从一个 profile 读出 doubao.com 会话。
 * @returns {Promise<null|{cookie, uid, profile, dataDir, expiresAt, cookieCount}>}
 */
export async function readProfileSession(profileDir, dataDir) {
  const tmp = await snapshotCookies(profileDir);
  try {
    // 主密钥在数据目录根上的 Local State（profile 目录下没有），整个客户端只有一个
    const masterKey = await getOscryptMasterKey(path.join(dataDir || path.dirname(profileDir), 'Local State'));
    const rows = await queryCookieRows(path.join(tmp, 'Cookies'));
    const now = Date.now();
    const cookies = [];
    for (const r of rows) {
      if (!HOST_MATCH.test(r.host_key) || !r.enc) continue;
      const expMs = cookieExpiryMs(r.expires_utc);
      if (expMs && expMs < now) continue;              // 过期的不带
      let value;
      try { value = decryptCookieValue(masterKey, Buffer.from(r.enc, 'base64'), r.host_key); } catch { continue; }
      if (!value) continue;
      cookies.push({ name: r.name, value, expiresMs: expMs });
    }
    const byName = new Map(cookies.map((c) => [c.name, c]));
    if (REQUIRED.some((n) => !byName.has(n))) return null;
    const sessionCookie = byName.get('sessionid');
    return {
      cookie: buildCookieHeader(cookies),
      uid: byName.get('uid_tt')?.value || '',
      sessionId: sessionCookie?.value || '',
      profile: path.basename(profileDir),
      dataDir: dataDir || path.dirname(profileDir),
      expiresAt: sessionCookie?.expiresMs ? new Date(sessionCookie.expiresMs).toISOString() : null,
      cookieCount: cookies.length,
    };
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * 扫本机所有数据目录 / profile。
 * 带 5 分钟缓存：面板每 2 分钟轮询额度会调到这里，每次都起 PowerShell 解 DPAPI + 复制 Cookie 库
 * 太重（本机实测一次 ~1 秒）；签到/导入这类一次性动作可传 { fresh: true } 跳过缓存。
 * @returns {Promise<{sessions:Array<{cookie,uid,profile,dataDir,expiresAt,cookieCount}>, errors:Array<{file,error}>}>}
 *   同一 uid 只留一条；某个 profile 读不到（未登录 / 被客户端独占锁）不阻断其它 profile
 */
export async function scanDoubao({ fresh = false } = {}) {
  if (!fresh && cache && Date.now() - cache.at < CACHE_MS) return cache.value;
  const sessions = [];
  const errors = [];
  const seen = new Set();
  for (const dataDir of doubaoDataDirs()) {
    for (const profileDir of doubaoProfiles(dataDir)) {
      try {
        const s = await readProfileSession(profileDir, dataDir);
        if (!s || seen.has(s.uid)) continue;
        seen.add(s.uid);
        sessions.push(s);
      } catch (e) {
        errors.push({ file: path.join(profileDir, 'Network', 'Cookies'), error: e.message });
      }
    }
  }
  const value = { sessions, errors };
  cache = { at: Date.now(), value };
  return value;
}

/** 只取会话（读不到就空数组，签到/查额度自愈用） */
export async function readDoubaoSessions() {
  return (await scanDoubao()).sessions;
}

/**
 * 「本机导入」扫描结果：候选账号 + 读取失败明细（面板要如实告诉用户为什么没读到）。
 * @returns {Promise<{accounts:Array<object>, errors:Array<{file,error}>}>}
 */
export async function doubaoScan(opts = {}) {
  const { sessions, errors } = await scanDoubao(opts);
  const accounts = sessions.map((s) => ({
    provider: 'doubao',
    token: s.sessionId,
    uid: s.uid,
    name: `豆包 ${s.uid.slice(-6)}`,
    source: '豆包客户端当前登录',
    meta: {
      cookieSiteId: 'doubao',   // 挂到「网页会话」的豆包站卡上（面板按这个字段归行）
      cookieSiteSession: { cookie: s.cookie, capturedAt: new Date().toISOString(), source: 'doubao-local' },
      doubaoLocal: { profile: s.profile, dataDir: s.dataDir },
    },
  }));
  return { accounts, errors };
}

/** 兼容旧调用点：只要候选记录 */
export async function doubaoLiveAccounts() {
  return (await doubaoScan()).accounts;
}

/**
 * 签到 / 查额度前把 cookie 换成客户端当前会话（自愈：上游重新登录、cookie 轮换都不用重导）。
 * 拿不到新会话时保持账号里存的旧 cookie 不变。
 * @returns {Promise<boolean>} 是否刷新成功
 */
export async function refreshLocalCookie(account) {
  if (!account?.meta?.doubaoLocal) return false;
  let session = null;
  try {
    const sessions = await readDoubaoSessions();
    session = sessions.find((s) => s.uid === account.uid) || sessions[0] || null;
  } catch {
    return false;
  }
  if (!session) return false;
  account.meta.cookieSiteSession = {
    ...(account.meta.cookieSiteSession || {}),
    cookie: session.cookie,
    capturedAt: new Date().toISOString(),
    source: 'doubao-local',
  };
  account.token = session.sessionId;
  if (!account.uid) account.uid = session.uid;
  return true;
}
