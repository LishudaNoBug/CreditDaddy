/**
 * VS Code 里的 CodeBuddy 官方插件凭据 — 读取已登录账号、切换当前账号。
 *
 * 与 CodeBuddy CN IDE（codebuddyIde.js）是同一套插件代码，但**登录存储完全独立**：
 *   IDE：    %APPDATA%\CodeBuddy CN\User\globalStorage\state.vscdb
 *   VS Code：%APPDATA%\Code\User\globalStorage\state.vscdb
 * 两份 Local State 的主密钥也不同（各自 DPAPI 保护），互不影响。
 *
 * secret 键：secret://{"extensionId":"tencent-cloud.coding-copilot","key":"Tencent-Cloud.coding-copilot.new.accessToken"}
 * 解密后除 { account, auth, accounts } 外还有一组扁平字段：
 *   id / token / refreshToken / expiresAt / domain / accessToken / converted
 * 写入时必须一并更新（插件侧读的是这组扁平字段），见 writeCodebuddyVscSession。
 *
 * 生效方式：插件在激活时读凭据，运行中不会重新读——切完需要「重载窗口」
 * （Ctrl+Shift+P → Developer: Reload Window），**不杀 VS Code 进程**（那是用户的工作环境）。
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { inspectToken } from './workbuddyClient.js';
import { readSecretJson, writeSecretJson } from './vscdbCrypt.js';

const APP_DIR_NAME = 'Code';
const EXE_NAME = 'Code.exe';
const EXT_PREFIX = 'tencent-cloud.coding-copilot';
const SECRET_KEY = 'secret://{"extensionId":"tencent-cloud.coding-copilot","key":"Tencent-Cloud.coding-copilot.new.accessToken"}';

// ─────────────────────────── 路径 ───────────────────────────

/** VS Code 用户数据目录（app.getPath('userData')） */
export function codebuddyVscUserDataDir() {
  const home = os.homedir();
  if (process.platform === 'win32') {
    return path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'), APP_DIR_NAME);
  }
  if (process.platform === 'darwin') return path.join(home, 'Library', 'Application Support', APP_DIR_NAME);
  return path.join(process.env.XDG_CONFIG_HOME || path.join(home, '.config'), APP_DIR_NAME);
}

export function codebuddyVscStateDb() {
  return path.join(codebuddyVscUserDataDir(), 'User', 'globalStorage', 'state.vscdb');
}

export function codebuddyVscLocalState() {
  return path.join(codebuddyVscUserDataDir(), 'Local State');
}

/** VS Code 扩展目录（~/.vscode/extensions，用于判断 CodeBuddy 插件是否安装） */
export function codebuddyVscExtensionsDir() {
  return path.join(os.homedir(), '.vscode', 'extensions');
}

/** 已安装的 CodeBuddy 插件目录（找不到返回 null） */
export function codebuddyVscPluginDir() {
  const dir = codebuddyVscExtensionsDir();
  try {
    const hit = fs.readdirSync(dir).find((n) => n.toLowerCase().startsWith(EXT_PREFIX));
    return hit ? path.join(dir, hit) : null;
  } catch {
    return null;
  }
}

export function codebuddyVscClientPath() {
  if (process.platform === 'win32') {
    const home = os.homedir();
    const la = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const cands = [
      path.join(la, 'Programs', 'Microsoft VS Code', EXE_NAME),
      path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Microsoft VS Code', EXE_NAME),
    ];
    for (const drive of ['C:', 'D:', 'E:', 'F:']) cands.push(`${drive}\\Microsoft VS Code\\${EXE_NAME}`);
    for (const p of cands) {
      try { if (fs.existsSync(p)) return p; } catch { /* 下一个 */ }
    }
    return null;
  }
  if (process.platform === 'darwin') return '/Applications/Visual Studio Code.app';
  return null;
}

/** VS Code 进程是否在运行（只用于提示用户「重载窗口」；绝不自动结束） */
export function codebuddyVscRunning() {
  if (process.platform !== 'win32') return false;
  try {
    const out = execFileSync('tasklist.exe', ['/FI', `IMAGENAME eq ${EXE_NAME}`, '/NH'], {
      windowsHide: true, stdio: 'pipe', timeout: 8000,
    }).toString();
    return /Code\.exe/i.test(out);
  } catch {
    return false;
  }
}

/**
 * 本机 VS Code CodeBuddy 插件探测。
 * installed 认「插件目录」或「state.vscdb 里有该插件的 secret」——只装 VS Code 不算。
 */
export function detectCodebuddyVsc() {
  const pluginDir = codebuddyVscPluginDir();
  const db = codebuddyVscStateDb();
  const dbExists = fs.existsSync(db);
  return {
    installed: Boolean(pluginDir) || dbExists,
    clientPath: codebuddyVscClientPath(),
    pluginDir,
    userDataDir: codebuddyVscUserDataDir(),
    dbExists,
    signedIn: dbExists,
    running: codebuddyVscRunning(),
  };
}

// ─────────────────────── 会话读取 / 写入 ───────────────────────

/**
 * 读取插件当前登录态。
 * @returns {Promise<{ session: object, key: string, file: string } | null>}
 */
export async function readCodebuddyVscSession() {
  const file = codebuddyVscStateDb();
  if (!fs.existsSync(file)) return null;
  const r = await readSecretJson({ stateDb: file, localState: codebuddyVscLocalState(), keys: [SECRET_KEY] });
  if (!r?.session?.auth?.accessToken) return null;
  return { session: r.session, key: r.key, file };
}

/** 当前插件登录的 uid（未登录 / 读取失败返回 null） */
export async function currentCodebuddyVscUid() {
  try {
    const r = await readCodebuddyVscSession();
    return r?.session?.account?.uid || null;
  } catch {
    return null;
  }
}

/**
 * 插件会话 JSON → 账号记录。
 * 与 IDE 版同构，但插件把登录信息额外平铺在顶层（token / refreshToken / domain…），
 * 这些字段必须原样存进 meta.session，写入时才能还原。
 */
export function codebuddyVscSessionToAccount(session, source = 'CodeBuddy VS Code 当前登录') {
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
  // 顶层扁平字段里的 token 也要剔除（其余如 id / converted / domain 保留）
  const { token: _t, accessToken: _at, refreshToken: _rt, ...flatRest } = session;
  return {
    // 与 IDE 共用同一产品线：账号体系相同，切换时一次写两边
    provider: 'codebuddy',
    token,
    refreshToken: auth.refreshToken || session.refreshToken || null,
    expiresAt: iso(auth.expiresAt) || iso(session.expiresAt) || info.expiresAt,
    uid: acc.uid || info.uid,
    name: acc.nickname || acc.name || null,
    email: acc.email || null,
    source,
    meta: {
      domain: auth.domain || session.domain || info.host,
      enterpriseId: acc.enterpriseId || null,
      phone,
      refreshExpiresAt: iso(auth.refreshExpiresAt),
      session: {
        ...flatRest,
        account: session.account || acc,
        auth: authRest,
        accounts: Array.isArray(session.accounts) ? session.accounts : [],
      },
    },
  };
}

/** 读取本机插件当前登录 → 标准化账号（未登录返回 null） */
export async function codebuddyVscLiveAccount() {
  const r = await readCodebuddyVscSession();
  if (!r) return null;
  return codebuddyVscSessionToAccount(r.session, 'CodeBuddy VS Code 当前登录');
}

function backupStateDb(file) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const bak = `${file}.creditdaddy.${stamp}.bak`;
  let ok = false;
  try { fs.copyFileSync(file, bak); ok = true; } catch { /* 备份失败不阻断切换 */ }
  return ok ? bak : null;
}

/**
 * 把账号写成插件当前登录（切换账号）。
 * 不在运行中强行结束 VS Code：调用方负责提示用户「重载窗口」。
 * @returns {{ file: string, previousUid: string|null, backup: string|null }}
 */
/**
 * 组装要写回插件的会话 JSON（纯函数，便于单测）。
 * 插件除了 { account, auth, accounts } 还读一组顶层扁平字段（id / converted / domain…），
 * 必须与 auth 同步；账号若来自 IDE 导入（没有这些字段），用 current（VS Code 当前会话）兜底。
 */
export function buildCodebuddyVscSession(account, current = null, now = Date.now()) {
  const s = account?.meta?.session;
  if (!s?.account) throw new Error('该账号缺少 CodeBuddy 会话信息，请从本机重新导入后再切换');
  const ms = (iso) => (iso ? new Date(iso).getTime() : undefined);
  const expiresAt = ms(account.expiresAt) ?? s.auth?.expiresAt ?? s.expiresAt;
  const refreshToken = account.refreshToken || s.auth?.refreshToken || s.refreshToken;
  const domain = s.auth?.domain || s.domain || current?.domain;
  const auth = {
    ...(current?.auth || {}),
    ...(s.auth || {}),
    accessToken: account.token,
    refreshToken,
    expiresAt,
    lastRefreshTime: now,
  };
  return {
    // current 提供插件专有的扁平字段（id / converted）；目标会话有则优先
    ...(current || {}),
    ...s,
    account: s.account,
    auth,
    accounts: Array.isArray(s.accounts) && s.accounts.length ? s.accounts : (Array.isArray(current?.accounts) ? current.accounts : []),
    // 插件读取的扁平字段必须与 auth 同步
    token: account.token,
    accessToken: account.token,
    refreshToken,
    expiresAt,
    ...(domain ? { domain } : {}),
  };
}

export async function writeCodebuddyVscSession(account) {
  const file = codebuddyVscStateDb();
  if (!fs.existsSync(file)) throw new Error('未找到 VS Code 的登录数据库，请先在 VS Code 的 CodeBuddy 插件里登录一次');

  let current = null;
  try { current = (await readCodebuddyVscSession())?.session || null; } catch { /* 旧会话解不开不影响写入 */ }
  const previousUid = current?.account?.uid || null;
  const session = buildCodebuddyVscSession(account, current);

  const backup = backupStateDb(file);
  await writeSecretJson({ stateDb: file, localState: codebuddyVscLocalState(), key: SECRET_KEY, value: session });
  return { file, previousUid, backup };
}

/**
 * 提示用：切换后必须「完全退出并重新打开 VS Code」。
 * 原因：SecretStorage 由 VS Code 主进程实现并带内存缓存，外部改写 state.vscdb 后
 * 重载窗口（Reload Window）只重启扩展宿主，主进程缓存仍在 → 插件读到的还是旧 token。
 * 桌面壳不代为结束 VS Code（用户工作环境，可能有未保存编辑），只回给面板展示。
 */
export const VSCODE_RELOAD_HINT = '切换已写入，但 VS Code 主进程会缓存登录态：请完全退出 VS Code 再重新打开（仅重载窗口不够）';
