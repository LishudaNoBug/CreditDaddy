/**
 * MiniMax Code 本机客户端探测与凭据自动读取。
 *
 * MiniMax Code 客户端文件路径：
 *   - 配置与模型: ~/.minimax/config.yaml
 *   - 凭据存储: ~/.minimax/auth/prod/cn/mcode-public/auth.json
 *   - 凭据状态: ~/.minimax/auth/prod/cn/mcode-public/auth-state.json
 *   - 可执行程序（Windows）: %LOCALAPPDATA%\Programs\MiniMax Code\MiniMax Code.exe
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fetchMiniMaxProfile } from './minimaxClient.js';
import { anyProcRunning } from './winProc.js';

export function minimaxHome() {
  return process.env.MINIMAX_HOME || path.join(os.homedir(), '.minimax');
}

export function minimaxAuthPath() {
  return path.join(minimaxHome(), 'auth', 'prod', 'cn', 'mcode-public', 'auth.json');
}

export function minimaxAuthStatePath() {
  return path.join(minimaxHome(), 'auth', 'prod', 'cn', 'mcode-public', 'auth-state.json');
}

export function minimaxConfigPath() {
  return path.join(minimaxHome(), 'config.yaml');
}

export function minimaxUidCachePath() {
  const authDir = path.dirname(minimaxAuthPath());
  return path.join(authDir, 'uid-cache.json');
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function writeJson(file, data) {
  const dir = path.dirname(file);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2), 'utf8');
}

/**
 * recordKey → uid 的小缓存。
 *
 * 为什么需要：auth.json 的 record 只有 accessToken / refreshToken / clientId 这些，
 * 稳定 uid 只能靠 profile 接口拿；profile 偶发失败时（离线 / 接口抖动），
 * 「客户端当前是哪个账号」就没法判断了，缓存一份兜底。
 *
 * 注意：缓存**只对 auth.json 里仍然存在的 record 生效**（见 currentMiniMaxUid）。
 * 客户端登出后 records 为空，此时若还回落到缓存，面板会把某个账号一直标成
 * 「客户端当前」——这正是「客户端明明没登录却显示已登录」的来源，所以读的时候必须
 * 与当前 record 集合求交集，不能无条件回落。
 */
function readUidCache() {
  return readJson(minimaxUidCachePath()) || {};
}

/** 写入 uid 缓存，并顺手丢掉 auth.json 里已经不存在的 record（防止缓存无限膨胀 / 陈旧） */
function writeUidCache(recordKey, uid) {
  if (!recordKey || !uid) return;
  try {
    const cache = readUidCache();
    if (cache[recordKey] === String(uid)) return;
    cache[recordKey] = String(uid);
    const live = liveRecordKeys();
    if (live) for (const k of Object.keys(cache)) if (!live.has(k)) delete cache[k];
    writeJson(minimaxUidCachePath(), cache);
  } catch {
    // 缓存写失败不影响调用方
  }
}

/** auth.json 里当前仍有 accessToken 的 recordKey 集合；读不到（文件缺失/损坏）返回 null */
function liveRecordKeys() {
  const authData = readJson(minimaxAuthPath());
  if (!authData?.records) return null;
  return new Set(Object.keys(authData.records).filter((k) => authData.records[k]?.accessToken));
}

/**
 * 寻找 MiniMax Code.exe 安装路径
 */
export function minimaxExePath() {
  if (process.platform !== 'win32') return null;
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const cand = path.join(local, 'Programs', 'MiniMax Code', 'MiniMax Code.exe');
  return fs.existsSync(cand) ? cand : null;
}

let runningOverride = null;

/** 测试钩子：控制 minimaxRunning() 返回值 */
export function _setRunningForTests(running) {
  runningOverride = running;
}

/**
 * MiniMax Code 客户端是否正在运行
 */
export function minimaxRunning() {
  if (runningOverride !== null) return runningOverride;
  return anyProcRunning('MiniMax Code.exe');
}

/**
 * 优雅关闭 MiniMax Code 客户端（先温和关窗，超时再强杀），避免内存态旧凭据退出回写覆盖 auth.json
 */
export function terminateMiniMax({ timeoutMs = 8000 } = {}) {
  if (runningOverride !== null) {
    const was = Boolean(runningOverride);
    runningOverride = false;
    return { closed: was, running: false };
  }
  if (process.platform !== 'win32') return { closed: false, supported: false, running: false };
  if (!minimaxRunning()) return { closed: false, running: false };
  const kill = (force) => {
    try {
      execFileSync('taskkill.exe', force ? ['/IM', 'MiniMax Code.exe', '/T', '/F'] : ['/IM', 'MiniMax Code.exe', '/T'],
        { windowsHide: true, stdio: 'ignore', timeout: 15_000 });
    } catch { /* 进程可能已退出 */ }
  };
  const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  const deadline = Date.now() + timeoutMs;
  kill(false);
  while (Date.now() < deadline && minimaxRunning()) nap(250);
  if (minimaxRunning()) {
    kill(true);
    const hard = Date.now() + 3000;
    while (Date.now() < hard && minimaxRunning()) nap(250);
  }
  return { closed: !minimaxRunning(), running: minimaxRunning() };
}

/**
 * 检测本机 MiniMax 客户端安装与登录状态
 */
export function detectMiniMax() {
  const exe = minimaxExePath();
  const authFile = minimaxAuthPath();
  const exists = Boolean(exe || fs.existsSync(authFile));
  const authData = readJson(authFile);
  const records = authData?.records || {};
  const hasRecord = Object.values(records).some((r) => r?.accessToken);

  return {
    installed: exists,
    exePath: exe,
    authPath: authFile,
    signedIn: hasRecord,
    running: minimaxRunning(),
  };
}

/**
 * 从本机 ~/.minimax 读取当前登录凭据，组装为账号记录
 */
export async function liveToAccount() {
  const authFile = minimaxAuthPath();
  const authData = readJson(authFile);
  if (!authData?.records) return null;

  const recordKey = Object.keys(authData.records).find((k) => authData.records[k]?.accessToken);
  if (!recordKey) return null;
  const record = authData.records[recordKey];
  if (!record || !record.accessToken) return null;

  let profile = null;
  try {
    profile = await fetchMiniMaxProfile(record.accessToken);
  } catch {
    // profile 失败不影响返回基础账号信息
  }

  // auth.json 的记录没有稳定 uid 字段，token 又高频轮换，profile 偶发失败时无处可查 ——
  // 用 recordKey 把 uid 记住，供 currentMiniMaxUid 离线比对（见 minimaxUidCachePath 注释）。
  const uid = profile?.userId || record.subject || record.accountId || readUidCache()[recordKey] || null;
  if (uid) writeUidCache(recordKey, uid);
  const name = profile?.name || (uid ? `MiniMax_${String(uid).slice(-6)}` : 'MiniMax Code');

  const capturedAt = new Date().toISOString();
  const authState = readJson(minimaxAuthStatePath()) || null;

  return {
    provider: 'minimax',
    token: record.accessToken,
    refreshToken: record.refreshToken || null,
    expiresAt: record.expiresAtMs ? new Date(record.expiresAtMs).toISOString() : null,
    uid: uid ? String(uid) : null,
    name,
    email: profile?.email || null,
    source: 'local-app',
    meta: {
      // 不写 authRecordKey：避免后台自动刷新触碰本机客户端链。
      // 方案 A（双独立链）：本机客户端快照单独存在 minimaxClientAuth（仅供切号，后台绝不刷新）。
      clientId: record.clientId,
      scopes: record.scopes,
      capturedAt,
      minimaxClientAuth: {
        recordKey,
        record: { ...record },
        ...(authState ? { authState } : {}),
        capturedAt,
      },
    },
  };
}

/**
 * 获取当前登录的 UID。
 * 优先用 record 自带字段；没有则按 recordKey 命中 uid 缓存（token 会轮换，uid 不会）。
 *
 * records 为空（客户端从未登录 / 已登出）时一律返回 null——绝不回落到缓存。
 * 回落的代价是：客户端登出后 uid 缓存还留着，面板会继续把那个旧账号标成
 * 「客户端当前」，看起来像登出没生效。
 */
export function currentMiniMaxUid() {
  const authFile = minimaxAuthPath();
  const authData = readJson(authFile);
  if (!authData?.records) return null;
  const recordKey = Object.keys(authData.records).find((k) => authData.records[k]?.accessToken);
  if (!recordKey) return null;
  const record = authData.records[recordKey];
  const own = record?.subject || record?.accountId;
  if (own) return String(own);
  return readUidCache()[recordKey] || null;
}

/**
 * 获取当前登录记录的稳定 key（token 轮换时保持不变，可跨账号库匹配）
 */
export function currentMiniMaxRecordKey() {
  const authFile = minimaxAuthPath();
  const authData = readJson(authFile);
  if (!authData?.records) return null;
  return Object.keys(authData.records).find((k) => authData.records[k]?.accessToken) || null;
}

/**
 * 获取当前登录的 Token（用于比对当前登录账号）
 */
export function currentMiniMaxToken() {
  const authFile = minimaxAuthPath();
  const authData = readJson(authFile);
  if (!authData?.records) return null;
  const record = Object.values(authData.records).find((r) => r?.accessToken);
  return record?.accessToken || null;
}

/**
 * 读取指定 record（刷新前对齐本机客户端最新 refreshToken 用）。
 * recordKey 见 liveToAccount 写入的 meta.authRecordKey。
 */
export function readMiniMaxRecord(recordKey) {
  if (!recordKey) return null;
  const authData = readJson(minimaxAuthPath());
  return authData?.records?.[recordKey] || null;
}

/**
 * 刷新前对齐：本机导入账号（带 meta.authRecordKey）从 ~/.minimax auth.json 重读该 record 的
 * 最新凭据，原地更新 account.{token,refreshToken,expiresAt}。
 *
 * 背景：MiniMax 的 refreshToken 是轮换式一次性的，本机客户端会独立刷新（auth.json 的 generation
 * 随之累加）。账号库里的快照可能早被服务端作废，直接用会触发 invalid_grant
 * （"this refresh token can no longer be used"）。device 登录账号无 authRecordKey，跳过（自持独立链）。
 *
 * @returns {boolean} 是否发生了对齐更新
 */
export function alignMiniMaxFromLocal(account, log) {
  const key = account?.meta?.authRecordKey;
  if (!key) return false;
  try {
    // 归属校验：本机客户端同一时刻只登录一个账号，auth.json 里那条 record 属于**它**，
    // 不一定属于调用方这个账号。若两个账号（如「本机导入」与「浏览器登录」）因为历史原因
    // 挂了同一个 authRecordKey，不校验就会拿别人的链去刷新——两个账号共用一次性 refreshToken，
    // 必然互相作废（invalid_grant）。uid 对不上就认定不是本账号的链，直接跳过对齐。
    const rec = readMiniMaxRecord(key);
    if (!rec?.refreshToken || rec.refreshToken === account.refreshToken) return false;
    const recUid = rec.subject || rec.accountId || readUidCache()[key] || null;
    if (recUid && account.uid && String(recUid) !== String(account.uid)) {
      log?.('本机客户端当前登录的是另一个 MiniMax 账号，跳过凭据对齐（避免两条链互相作废）');
      return false;
    }
    account.refreshToken = rec.refreshToken;
    if (rec.accessToken) account.token = rec.accessToken;
    if (rec.expiresAtMs) account.expiresAt = new Date(rec.expiresAtMs).toISOString();
    log?.('检测到本机客户端已轮换凭据，改用最新 refreshToken 刷新…');
    return true;
  } catch {
    return false;
  }
}

/**
 * 安全回写刷新后的凭据到 ~/.minimax auth.json。返回是否实际写入。
 *
 * 仅对「本机导入」账号（带 meta.authRecordKey）且**客户端未运行**时回写：
 *   - device 登录账号（minimaxAuth.js）持有独立 loginEpoch，绝不回写，避免与客户端刷新链互斥；
 *   - 客户端运行中不回写——它内存里的 refreshToken 不受文件控制，回写新 token 会让客户端
 *     下次刷新命中已被我们消费的旧 token（invalid_grant），反而弄坏客户端。
 * 回写失败静默返回 false：账号库已由 refreshContext 更新，下次刷新前会再重读文件对齐。
 */
export function writeMiniMaxAuth(account) {
  const key = account?.meta?.authRecordKey;
  if (!key) return false;
  if (minimaxRunning()) return false;
  const authFile = minimaxAuthPath();
  const authData = readJson(authFile);
  const rec = authData?.records?.[key];
  if (!rec) return false;

  rec.accessToken = account.token;
  if (account.refreshToken) rec.refreshToken = account.refreshToken;
  if (account.expiresAt) {
    const ms = new Date(account.expiresAt).getTime();
    if (Number.isFinite(ms)) rec.expiresAtMs = ms;
  }
  rec.generation = (Number(rec.generation) || 0) + 1;

  const tmp = authFile + '.tmp';
  try {
    fs.writeFileSync(tmp, JSON.stringify(authData, null, 2), { mode: 0o600, encoding: 'utf8' });
    fs.renameSync(tmp, authFile);
    return true;
  } catch {
    try { fs.rmSync(tmp, { force: true }); } catch {}
    return false;
  }
}

// ── 方案 A：双独立链客户端快照与硬切换 ──

function atomicWriteJson(file, data) {
  const dir = path.dirname(file);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600, encoding: 'utf8' });
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.rmSync(tmp, { force: true }); } catch {}
    throw e;
  }
}

const napAsync = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 解析本机 MiniMax Code 的固定 recordKey（路径派生槽位键）。
 * 优先顺序：当前 auth.json 活动键 → auth.json 任意键 → 目标快照键 → 兜底槽位键 → uid-cache 键。
 */
export function resolveLocalRecordKey(preferredKey = null, fallbackKey = null) {
  const authData = readJson(minimaxAuthPath());
  if (authData?.records && typeof authData.records === 'object') {
    const active = Object.keys(authData.records).find((k) => authData.records[k]?.accessToken);
    if (active) return active;
    const any = Object.keys(authData.records)[0];
    if (any) return any;
  }
  if (preferredKey) return preferredKey;
  if (fallbackKey) return fallbackKey;
  const cache = readUidCache();
  const cachedKey = Object.keys(cache)[0];
  return cachedKey || null;
}

/**
 * 纯本地读取客户端当前 auth.json + auth-state.json 快照（不发任何网络请求，绝不刷新 token）。
 */
export function readLiveClientSnapshot() {
  const authData = readJson(minimaxAuthPath());
  if (!authData?.records) return null;
  const recordKey = Object.keys(authData.records).find((k) => authData.records[k]?.accessToken);
  if (!recordKey) return null;
  const record = authData.records[recordKey];
  if (!record?.accessToken) return null;
  const authState = readJson(minimaxAuthStatePath()) || null;
  const uid = record.subject || record.accountId || readUidCache()[recordKey] || null;
  return {
    recordKey,
    record: { ...record },
    ...(authState ? { authState } : {}),
    uid: uid ? String(uid) : null,
    capturedAt: new Date().toISOString(),
  };
}

/** 目标账号是否已持有独立的客户端切号快照（钥匙 2） */
export function hasMiniMaxClientAuth(account) {
  const rec = account?.meta?.minimaxClientAuth?.record;
  return Boolean(rec?.accessToken && rec?.refreshToken);
}

/**
 * 把一次独立浏览器设备码授权拿到的 OAuth 凭据封装成客户端专用快照（钥匙 2）。
 */
export function buildClientAuthFromOAuth({ token, refreshToken, expiresAt, recordKey = null } = {}) {
  if (!token || !refreshToken) {
    throw new Error('MiniMax 授权未返回完整凭据（缺少 access_token 或 refresh_token）');
  }
  const resolvedKey = recordKey || resolveLocalRecordKey();
  const expMs = expiresAt ? Date.parse(expiresAt) : NaN;
  const expiresAtMs = Number.isFinite(expMs) ? expMs : Date.now() + 3600 * 1000;
  return {
    ...(resolvedKey ? { recordKey: resolvedKey } : {}),
    record: {
      schemaVersion: 1,
      accessToken: String(token),
      refreshToken: String(refreshToken),
      tokenType: 'Bearer',
      clientId: 'mcode-public',
      scopes: ['agent.default'],
      audience: 'agent-backend',
      expiresAtMs,
      generation: 1,
      loginEpoch: crypto.randomUUID(),
    },
    capturedAt: new Date().toISOString(),
  };
}

/**
 * 方案 A 硬切换：把目标账号独立的客户端凭据快照（meta.minimaxClientAuth）写入 ~/.minimax。
 *
 * 铁律：
 *  1. 绝不写入账号顶层的后台签到链（account.token / account.refreshToken），保证双链彻底隔离；
 *  2. 客户端运行中拒绝写入（force=true 时先彻底关闭 MiniMax Code.exe，避免内存态旧凭据退出回写覆盖）；
 *  3. 关闭客户端后再读取当前 auth.json 作为 previousSnapshot 返回给调用方归档，保住旧号最新轮换链；
 *  4. 同步原子更新 auth.json + auth-state.json（generation 单调递增）+ uid-cache.json。
 */
export async function switchMiniMaxTo(targetAccount, { force = false, requireClient = true, fallbackRecordKey = null } = {}) {
  if (!hasMiniMaxClientAuth(targetAccount)) {
    const err = new Error(`账号「${targetAccount?.name || targetAccount?.uid || targetAccount?.id || ''}」尚未绑定客户端专用切号凭据，请先点击绑定一次（独立于后台签到链，不会互踢）`);
    err.code = 'MINIMAX_NEED_CLIENT_AUTH';
    throw err;
  }

  const authFile = minimaxAuthPath();
  if (requireClient && !minimaxExePath() && !fs.existsSync(authFile)) {
    const err = new Error('本机未安装 MiniMax Code 客户端，无法切换（切换是把登录写入客户端凭据，由客户端应用）');
    err.minimaxNotInstalled = true;
    err.code = 'MINIMAX_NOT_INSTALLED';
    throw err;
  }

  const targetAuth = targetAccount.meta.minimaxClientAuth;
  const targetRec = targetAuth.record;

  // 若目标账号就是当前客户端登录账号，直接返回 alreadyActive
  const curUid = currentMiniMaxUid();
  const curSnapBefore = readLiveClientSnapshot();
  const sameUid = Boolean(targetAccount.uid && curUid && String(targetAccount.uid) === String(curUid));
  const sameEpoch = Boolean(targetRec.loginEpoch && curSnapBefore?.record?.loginEpoch && targetRec.loginEpoch === curSnapBefore.record.loginEpoch);
  const sameToken = Boolean(curSnapBefore?.record?.accessToken && curSnapBefore.record.accessToken === targetRec.accessToken);
  if (sameUid || sameEpoch || sameToken) {
    return { switched: false, alreadyActive: true, closedClient: false, verified: true };
  }

  const recordKey = resolveLocalRecordKey(targetAuth.recordKey, fallbackRecordKey);
  if (!recordKey) {
    const err = new Error('本机 MiniMax Code 尚未初始化过登录槽位，请先在 MiniMax Code 客户端内登录任意账号一次后再使用一键切号');
    err.code = 'MINIMAX_NO_SLOT';
    throw err;
  }

  let closedClient = false;
  if (minimaxRunning()) {
    if (!force) {
      const err = new Error('MiniMax Code 客户端正在运行，请先退出后再切换（或强制切换，切换后自动重新拉起客户端）');
      err.minimaxRunning = true;
      err.code = 'MINIMAX_RUNNING';
      throw err;
    }
    const t = terminateMiniMax();
    closedClient = t.closed === true;
  }

  // 客户端已退出后再读盘，确保拿到旧号最后一次落盘的最新 refreshToken 与 generation
  const previousSnapshot = readLiveClientSnapshot();
  const curAuthState = readJson(minimaxAuthStatePath()) || {};
  const curGen = Math.max(
    Number(previousSnapshot?.record?.generation) || 0,
    Number(curAuthState?.generation) || 0,
  );
  const nextGen = Math.max(Number(targetRec.generation) || 1, curGen + 1);
  const expiresAtMs = Number(targetRec.expiresAtMs) || (Date.now() + 3600 * 1000);

  const nextRecord = {
    schemaVersion: 1,
    ...targetRec,
    tokenType: targetRec.tokenType || 'Bearer',
    clientId: targetRec.clientId || 'mcode-public',
    scopes: Array.isArray(targetRec.scopes) && targetRec.scopes.length ? targetRec.scopes : ['agent.default'],
    audience: targetRec.audience || 'agent-backend',
    expiresAtMs,
    generation: nextGen,
    loginEpoch: targetRec.loginEpoch || crypto.randomUUID(),
  };

  const nextAuthJson = {
    schemaVersion: 1,
    records: {
      [recordKey]: nextRecord,
    },
  };

  const nextAuthState = {
    ...curAuthState,
    ...(targetAuth.authState || {}),
    schemaVersion: 2,
    status: 'authenticated',
    storeKind: 'file',
    clientId: nextRecord.clientId,
    scopes: nextRecord.scopes,
    audience: nextRecord.audience,
    buildEnv: 'prod',
    region: 'cn',
    generation: nextGen,
    expiresAtMs,
  };

  const writeBoth = () => {
    atomicWriteJson(authFile, nextAuthJson);
    atomicWriteJson(minimaxAuthStatePath(), nextAuthState);
    if (targetAccount.uid) writeUidCache(recordKey, targetAccount.uid);
  };

  writeBoth();

  // 刚强关过客户端时做一次短暂复核，防止残余子进程退出回写冲掉新凭据
  let verified = readJson(authFile)?.records?.[recordKey]?.accessToken === nextRecord.accessToken;
  if (closedClient) {
    await napAsync(400);
    verified = readJson(authFile)?.records?.[recordKey]?.accessToken === nextRecord.accessToken;
    if (!verified) {
      writeBoth();
      await napAsync(400);
      verified = readJson(authFile)?.records?.[recordKey]?.accessToken === nextRecord.accessToken;
    }
  }

  return {
    switched: true,
    alreadyActive: false,
    closedClient,
    verified,
    recordKey,
    previousSnapshot,
    updatedClientAuth: {
      recordKey,
      record: nextRecord,
      authState: nextAuthState,
      capturedAt: new Date().toISOString(),
    },
  };
}
