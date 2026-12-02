/**
 * 账号新增 / 导入的统一入口 — daemon、CLI、设备码登录、本机导入、文件导入共用。
 *
 * 网络校验（userinfo）在锁外完成；去重 + 入库在 withAccounts 串行队列内完成，
 * 并发请求（如签到轮与添加账号同时发生）不会互相覆盖。
 * 同一 provider 下 uid 相同但 token 不同 → 视为 token 续期，原地更新而不是新增。
 */

import { normalizeAccountInput, findDuplicate, loadAccounts, withAccounts, withSettings } from './store.js';
import { productImpl, displayNameFrom } from './providers.js';
import { clearRefreshDead } from './refreshGuard.js';

export { displayNameFrom };

/**
 * 若该 Qoder 账号有 uid 但还没有网页会话（逐资源包明细用），从 settings 的暂存区取货挂上。
 * 暂存区由桌面版登录窗口写入（会话可能先于账号入库出现）。返回是否有变化。
 */
async function attachPendingWebSession(target) {
  if (!String(target.provider || '').startsWith('qoder') || !target.uid) return false;
  // 与 daemon 写入暂存会话（/api/auth/qoder-web-session）共用 withSettings 队列，
  // 否则两边同时「读 pending → 改 → 写回」会把对方的暂存项冲掉
  const item = await withSettings((settings) => {
    const pending = settings.pendingQoderWebSessions || {};
    const found = pending[target.uid];
    if (!found || found.kind !== target.provider || !found.cookie) return null;
    delete pending[target.uid];
    return found;
  });
  if (!item) return false;
  // 新收割的会话**无条件替换**旧会话（刷新语义）：旧守卫「已有会话就 return false」让
  // 重新登录永远挂不上新 cookie（会话过期的账号走「浏览器登录」更新 = 死路——10R 卡上
  // 「网页会话已失效」的账号因此无法在 CD 侧自愈）。与 cookie-site 捕获的原位更新对齐。
  target.meta = { ...(target.meta || {}), qoderWebSession: { cookie: item.cookie, capturedAt: item.capturedAt || new Date().toISOString() } };
  return true;
}

/**
 * 用新记录刷新已存在账号（保留 id / 名字 / 签到记录）：
 *   凭据换新 → 续期（更新 token 和凭据元数据）；凭据相同 → 补全缺失字段
 * 返回是否有变化。
 */
function refreshExisting(existing, incoming) {
  let changed = false;
  const set = (k, v) => { if (v && existing[k] !== v) { existing[k] = v; changed = true; } };

  // 方案 A 双独立链保护：MiniMax 账号已持有浏览器设备码独立后台链（钥匙 1）时，
  // 再从本机客户端导入只捕获客户端专用快照（钥匙 2），绝不用客户端链覆盖后台独立链，避免互踢。
  const preserveMiniMaxBackend = existing.provider === 'minimax'
    && incoming.source === 'local-app'
    && Boolean(incoming.meta?.minimaxClientAuth)
    && (existing.source === 'browser' || existing.meta?.loginVia === 'device-code');

  if (preserveMiniMaxBackend) {
    if (!existing.uid) set('uid', incoming.uid);
    if (!existing.email) set('email', incoming.email);
    const nextMeta = { ...(existing.meta || {}), minimaxClientAuth: incoming.meta.minimaxClientAuth };
    if (JSON.stringify(nextMeta) !== JSON.stringify(existing.meta || {})) {
      existing.meta = nextMeta;
      changed = true;
    }
    if (changed) existing.updatedAt = new Date().toISOString();
    return changed;
  }

  const codebuddyRefreshChanged = existing.provider === 'codebuddy'
    && incoming.refreshToken && incoming.refreshToken !== existing.refreshToken;
  if (existing.token !== incoming.token || codebuddyRefreshChanged) {
    set('token', incoming.token);
    // 换了 token 就必须连 refreshToken 一起换：新会话没带 refreshToken（WorkBuddy 会轮换它）时，
    // 用 set 的真值判断会留下服务端已作废的旧 refreshToken，之后每次刷新都失败，而「重新导入」
    // 同样清不掉它——死循环。token 变了就以新记录为准，没有就是没有。
    if (existing.refreshToken !== (incoming.refreshToken || null)) {
      existing.refreshToken = incoming.refreshToken || null;
      changed = true;
    }
    set('expiresAt', incoming.expiresAt);
    if (incoming.verified !== undefined) existing.verified = incoming.verified;
    if (incoming.source && existing.source !== incoming.source) {
      existing.source = incoming.source;
      changed = true;
    }
    // 换上了新凭据：清除进程内失效链熔断，并清掉旧 token 留下的失败结果，
    // 否则卡片会一直显示旧错误，直到下一次签到才被覆盖
    clearRefreshDead(existing);
    if (existing.lastResult?.status === 'failed') { existing.lastResult = null; changed = true; }
    if (existing.verifyError) { delete existing.verifyError; changed = true; }
  } else {
    if (!existing.refreshToken) set('refreshToken', incoming.refreshToken);
    if (!existing.expiresAt) set('expiresAt', incoming.expiresAt);
  }
  if (!existing.uid) set('uid', incoming.uid);
  if (!existing.email) set('email', incoming.email);
  // 产品元数据（如 WorkBuddy 会话 / 域名）以最新导入为准
  const incomingMeta = incoming.meta && Object.keys(incoming.meta).length ? incoming.meta : null;
  if (incomingMeta && JSON.stringify({ ...existing.meta, ...incomingMeta }) !== JSON.stringify(existing.meta || {})) {
    existing.meta = { ...(existing.meta || {}), ...incomingMeta };
    changed = true;
  }
  // MiniMax：meta.authRecordKey 是「绑定本机客户端凭据链」的开关（刷新前对齐 + 刷新后回写
  // auth.json）。它只该待在「这条链真正的主人」身上。若同一个 uid 先被本机导入（带 key）、
  // 又被浏览器登录（不带 key）刷新，浅合并会把链留在账号上；反过来则会给设备登录账号凭空
  // 挂上客户端的链——两种都会让两条链共用一次性 refreshToken 互相作废。
  // 这里按来源回收：只有本机导入（source: 'local-app'）才保留，其余来源清掉。
  if (existing.provider === 'minimax' && existing.meta?.authRecordKey && incoming.source !== 'local-app') {
    delete existing.meta.authRecordKey;
    if (!Object.keys(existing.meta).length) delete existing.meta;
    changed = true;
  }
  if (changed) existing.updatedAt = new Date().toISOString();
  return changed;
}

/** 在锁内合并一条记录：新增 / 续期 / 重复；顺带挂上暂存的 Qoder 网页会话 */
async function mergeInto(accounts, account) {
  const dup = findDuplicate(accounts, account.provider, account.token, account.uid);
  if (!dup) {
    await attachPendingWebSession(account);
    accounts.push(account);
    return { account, duplicate: false, updated: false };
  }
  const refreshed = refreshExisting(dup, account);
  const attached = await attachPendingWebSession(dup);
  return { account: dup, duplicate: true, updated: refreshed || attached };
}

/**
 * 新增一个账号。
 * @param {{name?, provider, token, uid?, email?, refreshToken?, expiresAt?, source?}} input
 * @param {{verify?: boolean, trusted?: boolean}} opts
 *   verify  调用 userinfo 校验 token 并补全昵称 / uid / 邮箱（默认 true，失败仍会保存）
 *   trusted token 来源已可信（如设备码登录、本机客户端），直接标记 verified
 * @returns {Promise<{account, duplicate: boolean, updated: boolean}>}
 *   duplicate=true 时 account 为已存在的记录；updated=true 表示已用新 token 续期
 */
export async function addAccount(input, { verify = true, trusted = false } = {}) {
  const account = normalizeAccountInput(input);

  // 先快速查重：完全相同的 token 无需再发网络请求（只在锁内补全缺失的元数据）
  const existing = findDuplicate(await loadAccounts(), account.provider, account.token);
  if (existing && existing.token === account.token) return withAccounts((accounts) => mergeInto(accounts, account));

  if (trusted) {
    account.verified = true;
  } else if (verify) {
    try {
      const info = await productImpl(account.provider).verify(account);
      if (!account.name && info.name) account.name = info.name;
      if (!account.uid && info.uid) account.uid = info.uid;
      if (!account.email && info.email) account.email = info.email;
      account.verified = true;
    } catch (e) {
      account.verified = false;
      account.verifyError = e.message;
    }
  }

  return withAccounts((accounts) => mergeInto(accounts, account));
}

/**
 * 批量导入（已解析的记录数组，见 transfer.parseImport），不做网络校验。
 * @returns {Promise<{added, updated, skipped}>}
 */
export function importAccounts(list) {
  return withAccounts(async (accounts) => {
    let added = 0, updated = 0, skipped = 0;
    for (const item of list) {
      try {
        const r = await mergeInto(accounts, normalizeAccountInput(item));
        if (!r.duplicate) added++;
        else if (r.updated) updated++;
        else skipped++;
      } catch { skipped++; }
    }
    return { added, updated, skipped };
  });
}

/**
 * 单独写入 MiniMax 账号的客户端切号专用凭据快照（钥匙 2：meta.minimaxClientAuth）。
 * 绝不触碰账号顶层的后台签到/查额度链（account.token / refreshToken / expiresAt）。
 */
export function attachMiniMaxClientAuth({ accountId = null, uid = null, clientAuth }) {
  if (!clientAuth?.record?.accessToken) return Promise.resolve(null);
  return withAccounts((accounts) => {
    const cur = accounts.find((a) => a.provider === 'minimax' && (
      (accountId && a.id === accountId)
      || (uid && a.uid && String(a.uid) === String(uid))
    ));
    if (!cur) return null;
    if (!cur.uid && uid) cur.uid = String(uid);
    cur.meta = { ...(cur.meta || {}), minimaxClientAuth: clientAuth };
    cur.updatedAt = new Date().toISOString();
    return cur;
  });
}

/**
 * token 刷新后的回写上下文（传给 productImpl(...).checkin / quota 的 ctx）：
 * 新 token 立即写回账号库；若该账号正是 WorkBuddy 客户端当前登录的账号，同步写回客户端会话文件，
 * 避免客户端手里被轮换掉的旧 refreshToken 失效导致掉线。
 */
export function refreshContext(account, log) {
  return {
    onRefresh: async (creds) => {
      account.token = creds.token;
      account.refreshToken = creds.refreshToken;
      account.expiresAt = creds.expiresAt;
      await withAccounts((accounts) => {
        const cur = accounts.find((a) => a.id === account.id);
        if (!cur) return;
        cur.token = creds.token;
        cur.refreshToken = creds.refreshToken;
        cur.expiresAt = creds.expiresAt;
        if (creds.refreshExpiresAt) cur.meta = { ...(cur.meta || {}), refreshExpiresAt: creds.refreshExpiresAt };
        cur.updatedAt = new Date().toISOString();
      });
      log?.('token 已刷新');
      // VS Code 版同理，但 VS Code 常驻：运行中写入会被插件内存态覆盖，
      // 只能等用户重载窗口后由插件自己刷新，故运行中一律跳过
      if (account.provider === 'codebuddy-vsc') {
        const { currentCodebuddyVscUid, writeCodebuddyVscSession, codebuddyVscRunning } = await import('./codebuddyVsc.js');
        try {
          if (codebuddyVscRunning()) {
            log?.('VS Code 正在运行，跳过 token 回写（重载窗口后插件会自动刷新）');
          } else if (account.uid && await currentCodebuddyVscUid() === account.uid) {
            await writeCodebuddyVscSession(account);
            log?.('已同步新 token 到 CodeBuddy VS Code 插件');
          }
        } catch (e) { log?.('同步到 CodeBuddy VS Code 失败：' + e.message); }
      }
      if (account.provider.startsWith('workbuddy')) {
        const { currentWorkbuddyUid, writeWorkbuddySession } = await import('./workbuddyLocal.js');
        try {
          if (account.uid && await currentWorkbuddyUid() === account.uid) {
            await writeWorkbuddySession(account);
            log?.('已同步新 token 到 WorkBuddy 客户端');
          }
        } catch (e) { log?.('同步到 WorkBuddy 客户端失败：' + e.message); }
      }
    },
  };
}
