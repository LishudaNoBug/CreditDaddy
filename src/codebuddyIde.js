/**
 * 本机 CodeBuddy CN IDE 凭据 — 读取已登录账号、切换当前账号。
 *
 * CodeBuddy CN IDE（VS Code 分支）的登录态与 WorkBuddy 桌面端是两套互不相通的存储：
 *   WorkBuddy 桌面端：%LOCALAPPDATA%\CodeBuddyExtension\Data\Public\auth\workbuddy-desktop.info
 *   CodeBuddy CN IDE：%APPDATA%\CodeBuddy CN\User\globalStorage\state.vscdb（SQLite ItemTable）
 * 因此切换 WorkBuddy 的会话文件不会影响 IDE 的登录态，必须单独写入。
 *
 * 加解密与 SQLite 细节见 vscdbCrypt.js（与 VS Code 插件版共用同一套底座）。
 * 解密后结构与 WorkBuddy 会话文件同构：
 *   { account: { uid, nickname, uin… }, auth: { accessToken, refreshToken, expiresAt, domain… }, accounts: [...] }
 * 所以账号库里直接复用 meta.session 承载这份模板。
 *
 * 切换账号：改 state.vscdb 的 secret 值 → 重启 IDE 生效。
 * IDE 运行时持有数据库连接与内存态（退出时还会回写），必须先关闭再写，见 terminateCodebuddyIde。
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { inspectToken } from './workbuddyClient.js';
import {
  decryptV10, encryptV10, getOscryptMasterKey, readSecretJson, writeSecretJson, listSecretKeys,
  _setOscryptKeyForTests,
} from './vscdbCrypt.js';

export { decryptV10, encryptV10 };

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

// ─────────────────────── 主密钥 ───────────────────────

export function getCodebuddyIdeMasterKey() {
  return getOscryptMasterKey(codebuddyIdeLocalState());
}

/** 测试钩子：注入主密钥（避免测试机依赖 Local State） */
export function _setMasterKeyForTests(key) {
  _setOscryptKeyForTests(codebuddyIdeLocalState(), key || null);
}

// ─────────────────────── 会话读取 / 写入 ───────────────────────

/** 找出 IDE 里承载登录态的 secret 键（优先国内版） */
async function findSecretKeys() {
  const keys = new Set(await listSecretKeys(codebuddyIdeStateDb(), '%accessToken%'));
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
  const r = await readSecretJson({ stateDb: file, localState: codebuddyIdeLocalState(), keys: await findSecretKeys() });
  if (!r?.session?.auth?.accessToken) return null;
  return { session: r.session, key: r.key, file };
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
  let ok = false;
  try { fs.copyFileSync(file, bak); ok = true; } catch { /* 备份失败不阻断切换，但会在返回值里体现 */ }
  return ok ? bak : null;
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

  const backup = backupStateDb(file);
  const keys = await findSecretKeys();
  const target = keys.includes(SECRET_KEY_CN) ? SECRET_KEY_CN : keys[0] || SECRET_KEY_CN;
  await writeSecretJson({ stateDb: file, localState: codebuddyIdeLocalState(), key: target, value: session });
  return { file, previousUid, backup };
}
