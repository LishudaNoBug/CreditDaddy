import { codebuddyIdeLiveAccount } from './codebuddyIde.js';
import { codebuddyVscLiveAccount } from './codebuddyVsc.js';
import { findDuplicate } from './store.js';
import { fetchWorkbuddyQuota, inspectToken } from './workbuddyClient.js';

const clients = [
  { read: codebuddyIdeLiveAccount, file: 'CodeBuddy CN/User/globalStorage/state.vscdb', source: 'CodeBuddy CN IDE 当前登录' },
  { read: codebuddyVscLiveAccount, file: 'Code/User/globalStorage/state.vscdb', source: 'CodeBuddy VS Code 当前登录' },
];

let pendingRead;

function accessExpiry(record) {
  return Date.parse(inspectToken(record.token).expiresAt || record.expiresAt) || 0;
}

/** 同一账号分为一组，组内先尝试访问凭据有效期更晚的会话。 */
export function readCodebuddyLocalAccounts() {
  if (pendingRead) return pendingRead;
  pendingRead = Promise.allSettled(clients.map(client => client.read())).then(results => {
    const groups = [];
    const errors = [];
    for (const [i, result] of results.entries()) {
      const { file, source } = clients[i];
      if (result.status === 'rejected') {
        errors.push({ file, error: result.reason.message });
        continue;
      }
      if (!result.value) continue;
      const record = { ...result.value, source };
      const group = groups.find(records => findDuplicate(records, 'codebuddy', record.token, record.uid));
      if (group) group.push(record);
      else groups.push([record]);
    }
    for (const group of groups) {
      group.sort((a, b) => accessExpiry(b) - accessExpiry(a) || Number(Boolean(b.refreshToken)) - Number(Boolean(a.refreshToken)));
    }
    return { groups, errors };
  }).finally(() => { pendingRead = null; });
  return pendingRead;
}

export function matchingCodebuddySessions(groups, account) {
  return groups.find(records => findDuplicate(records, 'codebuddy', account.token, account.uid)) || [];
}

function authError(message, cause) {
  return Object.assign(new Error(message, { cause }), { code: 'CODEBUDDY_AUTH_INVALID' });
}

/** 查询只使用访问令牌，客户端继续管理自己的轮换式刷新令牌。 */
export async function checkCodebuddyLocalSessions(records) {
  const tried = new Set();
  let lastError;
  for (const record of records) {
    if (tried.has(record.token)) continue;
    tried.add(record.token);
    try {
      const quota = await fetchWorkbuddyQuota(record, { refresh: false });
      return { record, quota: { ...quota, credentialMode: 'client' } };
    } catch (error) {
      if (!error.authInvalid) throw error;
      lastError = error;
    }
  }
  throw authError('CodeBuddy 本机登录已失效，请在客户端重新登录后再同步，或使用浏览器登录', lastError);
}

export async function fetchCodebuddyQuota(account, ctx) {
  const { groups, errors } = await readCodebuddyLocalAccounts();
  const sessions = matchingCodebuddySessions(groups, account);
  const fromClient = /^CodeBuddy .+当前登录$/.test(account.source || '');
  const sharesCredential = sessions.some(record => record.token === account.token
    || (record.refreshToken && record.refreshToken === account.refreshToken));
  if (sessions.length && (fromClient || sharesCredential)) {
    return (await checkCodebuddyLocalSessions(sessions)).quota;
  }
  if (fromClient && errors.length) return (await checkCodebuddyLocalSessions([account])).quota;

  try {
    return await fetchWorkbuddyQuota(account, ctx);
  } catch (error) {
    if (!error.authInvalid) throw error;
    if (sessions.length) return (await checkCodebuddyLocalSessions(sessions)).quota;
    throw authError('CodeBuddy 登录已失效，请通过浏览器重新登录', error);
  }
}
