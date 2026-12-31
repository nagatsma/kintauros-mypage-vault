// サイト・ページの設定の検証(純関数。プラグインの config-schema.json と同じ形)。設計 §4.7 / §4.5.1
// 不正な値は落として既定に戻す(保存を止めるのは errors に入れたものだけ)
import {
  CONDITION_MAX, CONTACT_MAX, LIST_FIELDS_MAX, PAGE_DAILY_LIMIT_DEFAULT, PAGE_DAILY_LIMIT_MAX, PAGE_NAME_MAX, SESSION_DAYS_DEFAULT, SESSION_DAYS_MAX, SESSION_DAYS_MIN,
  SITE_NAME_MAX, THEME_COLOR_DEFAULT, THEME_COLOR_RE, URL_MAX, LINE_LINK_DAYS_DEFAULT, LINE_LINK_DAYS_MAX, LINE_LINK_DAYS_MIN, SIGNUP_CONSENT_MAX, SIGNUP_FIELDS_MAX,
  CHECKIN_COOLDOWN_HOURS_DEFAULT, CHECKIN_COOLDOWN_HOURS_MAX, CHECKIN_COOLDOWN_HOURS_MIN, CHECKIN_COPY_MAX, CHECKIN_NOTICE_MAX, CHECKIN_RADIUS_DEFAULT, CHECKIN_RADIUS_MAX, CHECKIN_RADIUS_MIN,
  CHECKIN_REWARD_NAME_MAX, CHECKIN_REWARD_NOTE_MAX, CHECKIN_REWARDS_MAX, CHECKIN_STORE_CODE_RE, CHECKIN_STORE_ID_RE, CHECKIN_STORE_NAME_MAX, CHECKIN_STORES_MAX,
} from './config.js';
import { normalizeAttachmentRule } from './kit/files.js';
import { isEmail } from './match.js';

const CODE_RE = /^[^\s\x00-\x1f\x7f"]{1,128}$/;
const HTTPS_RE = /^https:\/\/[^\s"'<>]+$/;
const str = (v, max) => (typeof v === 'string' ? v.slice(0, max).trim() : '');
const bool = (v, d = false) => (typeof v === 'boolean' ? v : d);
const code = (v) => (typeof v === 'string' && CODE_RE.test(v) ? v : '');
const codeList = (v, max) => (Array.isArray(v) ? v.map(code).filter(Boolean).filter((c, i, a) => a.indexOf(c) === i).slice(0, max) : []);
const idList = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && /^[0-9a-f-]{36}$/.test(x)).slice(0, 200) : []);

// ---- 来店チェックイン(サイトに 1 つ。kintauros-plugins の docs/MYPAGE-CHECKIN-DESIGN-2026-12.md §4.3)----
//   会員のアプリ(ページ)の来店回数・最終来店日時・最終来店店舗は保管庫が値を決めて書く。来店ログは別のアプリに 1 来店 1 件。
//   店舗の id と code(QR に入る値)は保管庫が決める(api.js putSite。設定画面から届いた code は使わない)。
//   緯度・経度・半径・code はメンバーの画面に返さない(checkin.js)
const objOf = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
const numOf = (v) => (typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
const intIn = (v, min, max, d) => (Number.isInteger(v) && v >= min && v <= max ? v : d);
const LOG_REQUIRED = ['at', 'store', 'member', 'count', 'key'];
const LOG_OPTIONAL = ['reward', 'geo', 'distance'];

export function validateCheckin(input) {
  const c = objOf(input);
  const log = objOf(c.log);
  const lf = objOf(log.fields);
  const errors = [];
  const usedIds = new Set();
  const stores = (Array.isArray(c.stores) ? c.stores : []).slice(0, CHECKIN_STORES_MAX).map((x, i) => {
    const o = objOf(x);
    const lat = numOf(o.lat);
    const lng = numOf(o.lng);
    const id = typeof o.id === 'string' && CHECKIN_STORE_ID_RE.test(o.id) && !usedIds.has(o.id) ? o.id : '';
    if (id) usedIds.add(id);
    const s = {
      id,
      name: str(o.name, CHECKIN_STORE_NAME_MAX),
      lat: Number.isFinite(lat) && Math.abs(lat) <= 90 ? lat : null,
      lng: Number.isFinite(lng) && Math.abs(lng) <= 180 ? lng : null,
      radius: intIn(o.radius, CHECKIN_RADIUS_MIN, CHECKIN_RADIUS_MAX, CHECKIN_RADIUS_DEFAULT),
      code: typeof o.code === 'string' && CHECKIN_STORE_CODE_RE.test(o.code) ? o.code : '',
      stopped: bool(o.stopped),
    };
    if (!s.name) errors.push({ path: `checkin.stores.${i}.name`, message: '店舗の名前を入力してください' });
    if (s.lat === null || s.lng === null) errors.push({ path: `checkin.stores.${i}.location`, message: '店舗の緯度と経度を入力してください' });
    return s;
  });
  const counts = new Set();
  const rewards = (Array.isArray(c.rewards) ? c.rewards : []).map(objOf)
    .map((o) => ({ count: o.count, name: str(o.name, CHECKIN_REWARD_NAME_MAX), note: str(o.note, CHECKIN_REWARD_NOTE_MAX) }))
    .filter((r) => Number.isInteger(r.count) && r.count >= 1 && r.count <= 9999 && r.name && !counts.has(r.count) && counts.add(r.count))
    .slice(0, CHECKIN_REWARDS_MAX).sort((a, b) => a.count - b.count);
  const ev = objOf(c.every);
  const every = Number.isInteger(ev.n) && ev.n >= 1 && ev.n <= 999 && str(ev.name, CHECKIN_REWARD_NAME_MAX) ? { n: ev.n, name: str(ev.name, CHECKIN_REWARD_NAME_MAX), note: str(ev.note, CHECKIN_REWARD_NOTE_MAX) } : null;
  const fields = {};
  for (const k of [...LOG_REQUIRED, ...LOG_OPTIONAL]) fields[k] = code(lf[k]);
  const copy = (Array.isArray(log.copy) ? log.copy : []).map(objOf).map((x) => ({ from: code(x.from), to: code(x.to) })).filter((x) => x.from && x.to).slice(0, CHECKIN_COPY_MAX);
  const value = {
    enabled: bool(c.enabled),
    page: typeof c.page === 'string' && /^[0-9a-f-]{36}$/.test(c.page) ? c.page : '',
    countField: code(c.countField),
    lastAtField: code(c.lastAtField),
    lastStoreField: code(c.lastStoreField),
    log: { appId: /^\d{1,12}$/.test(String(log.appId ?? '')) && Number(log.appId) > 0 ? String(Number(log.appId)) : '', fields, copy },
    stores,
    cooldownHours: intIn(c.cooldownHours, CHECKIN_COOLDOWN_HOURS_MIN, CHECKIN_COOLDOWN_HOURS_MAX, CHECKIN_COOLDOWN_HOURS_DEFAULT),
    noLocation: c.noLocation === 'record' ? 'record' : 'reject', // 位置を確認できない人: 記録しない(既定)/ 記録して来店ログに印を付ける
    rewards,
    every,
    entry: c.entry === 'site' ? 'site' : 'line',                 // チェックインの入口に出すログイン方法: LINE だけ(既定)/ サイトの設定どおり
    friend: ['none', 'normal'].includes(c.friend) ? c.friend : 'aggressive', // LINE ログインでの友だち追加の誘導(bot_prompt)
    notice: str(c.notice, CHECKIN_NOTICE_MAX),
  };
  if (value.enabled) {
    if (!value.page) errors.push({ path: 'checkin.page', message: '会員のアプリを選んでください' });
    const mine = [value.countField, value.lastAtField, value.lastStoreField];
    if (mine.some((x) => !x) || new Set(mine).size !== mine.length) errors.push({ path: 'checkin.fields', message: '来店回数・最終来店日時・最終来店店舗のフィールドを、それぞれ別のフィールドで選んでください' });
    if (!value.log.appId) errors.push({ path: 'checkin.log.appId', message: '来店ログのアプリを指定してください' });
    const used = [...Object.values(fields).filter(Boolean), ...copy.map((x) => x.to)];
    if (LOG_REQUIRED.some((k) => !fields[k]) || new Set(used).size !== used.length) errors.push({ path: 'checkin.log.fields', message: '来店ログのフィールド(来店日時・店舗・会員のレコード番号・来店回数・受付キー)を、それぞれ別のフィールドで選んでください' });
    if (!stores.some((s) => !s.stopped)) errors.push({ path: 'checkin.stores', message: '店舗を 1 つ以上登録してください' });
  }
  return { ok: errors.length === 0, value, errors };
}
// 保存済みの設定から読む(古い設定・検証を経ていない値でも既定の形にそろえる)
export const checkinOf = (site) => validateCheckin(site && site.settings && site.settings.checkin).value;
// 保管庫が値を決めて書くフィールド(このページが会員のアプリのとき)。メンバーには編集させない(edit.js。LINE 連携 ID と同じ扱い)
export function checkinLockedFields(site, page) {
  const c = checkinOf(site);
  return c.page && page && c.page === page.id ? [c.countField, c.lastAtField, c.lastStoreField].filter(Boolean) : [];
}
// 来店ログのトークンの権限検証に使う「必ず検証エラーになる本文」(来店日時・来店回数に文字を入れる)。追加だけのトークンはフィールド定義を読めないので設定から作る
export function checkinProbe(c) {
  const b = {};
  if (c.log.fields.at) b[c.log.fields.at] = { value: 'not-a-value' };
  if (c.log.fields.count) b[c.log.fields.count] = { value: 'not-a-value' };
  return Object.keys(b).length ? b : null;
}
// 来店ログのアプリを kintoneFor に渡す形(アプリごとの 1 日の回数を SiteGate が数える)
export const checkinLogPage = (c) => ({ app_id: c.log.appId, settings: { dailyLimit: PAGE_DAILY_LIMIT_DEFAULT } });
// 来店ログのトークンが使えるか(登録済み・検証に通っている・いまの設定のアプリのもの)
export const checkinTokenReady = (site, c) => !!(site && site.checkin_token_enc && !site.checkin_token_error && site.dek_wrapped && c.log.appId && site.checkin_token_app === c.log.appId);

export function validateSiteSettings(input) {
  const s = input && typeof input === 'object' ? input : {};
  const errors = [];
  const checkin = validateCheckin(s.checkin);
  errors.push(...checkin.errors);
  const login = s.login && typeof s.login === 'object' ? s.login : {};
  const line = s.line && typeof s.line === 'object' ? s.line : {};
  const card = s.card && typeof s.card === 'object' ? s.card : {};
  const out = {
    name: str(s.name, SITE_NAME_MAX),
    themeColor: typeof s.themeColor === 'string' && THEME_COLOR_RE.test(s.themeColor) ? s.themeColor.toLowerCase() : THEME_COLOR_DEFAULT,
    contact: str(s.contact, CONTACT_MAX),
    privacyUrl: str(s.privacyUrl, URL_MAX),
    // 管理者の通知先(任意。量の上限を超えたときの通知。alert.js)。メンバーの画面(/v1/site)には返さない
    notifyEmail: str(s.notifyEmail, 254).toLowerCase(),
    login: { google: bool(login.google, true), email: bool(login.email, true) },
    sessionDays: Number.isInteger(s.sessionDays) && s.sessionDays >= SESSION_DAYS_MIN && s.sessionDays <= SESSION_DAYS_MAX ? s.sessionDays : SESSION_DAYS_DEFAULT,
    topCheckScope: s.topCheckScope === 'pages' ? 'pages' : 'all',
    topCheckPages: idList(s.topCheckPages),
    pageOrder: idList(s.pageOrder),
    lang: ['ja', 'en', 'zh', 'zh-TW'].includes(s.lang) ? s.lang : 'ja',
    // LINE ログイン(§4.2.10)。チャネル ID とシークレットは settings でなく sites の列(api.js putSite)
    line: {
      enabled: bool(line.enabled),
      linkDays: Number.isInteger(line.linkDays) && line.linkDays >= LINE_LINK_DAYS_MIN && line.linkDays <= LINE_LINK_DAYS_MAX ? line.linkDays : LINE_LINK_DAYS_DEFAULT,
      selfLink: bool(line.selfLink, true),
    },
    // メンバー証(QR。設計 §18。2026-09-27 にドメイン単位へ): 対象のアプリ(ページ)は 1 つ。フィールドがそのページで閲覧できるかは cardForPage で見る(api.js putSite / member.js)
    card: { enabled: bool(card.enabled), page: typeof card.page === 'string' && /^[0-9a-f-]{36}$/.test(card.page) ? card.page : '', field: code(card.field), fields: codeList(card.fields, LIST_FIELDS_MAX), name: str(card.name, PAGE_NAME_MAX) },
    checkin: checkin.value,
  };
  if (out.privacyUrl && !HTTPS_RE.test(out.privacyUrl)) errors.push({ path: 'privacyUrl', message: 'https:// で始まる URL を指定してください' });
  if (out.notifyEmail && !isEmail(out.notifyEmail)) errors.push({ path: 'notifyEmail', message: 'メールアドレスの形式で入力してください' });
  if (!out.login.google && !out.login.email) errors.push({ path: 'login', message: 'ログイン方法を 1 つ以上選んでください' });
  return { ok: errors.length === 0, value: out, errors };
}

// フィールド・テーブルのアクセス権(§4.5.1)。編集/削除をオンにすると閲覧も自動でオン。閲覧を外すと編集・削除も外れる
const fieldAccess = (a) => {
  const edit = bool(a && a.edit);
  const view = bool(a && a.view) || edit;
  return { view, edit };
};
const rowAccess = (a, withAdd) => {
  const edit = bool(a && a.edit);
  const del = bool(a && a.del);
  const view = bool(a && a.view) || edit || del;
  const out = { view, edit, del };
  if (withAdd) out.add = bool(a && a.add);
  return out;
};

export function validatePageSettings(input) {
  const s = input && typeof input === 'object' ? input : {};
  const errors = [];
  const member = s.member && typeof s.member === 'object' ? s.member : {};
  const list = s.list && typeof s.list === 'object' ? s.list : {};
  const sort = list.sort && typeof list.sort === 'object' ? list.sort : {};
  const record = s.record && typeof s.record === 'object' ? s.record : {};
  const line = s.line && typeof s.line === 'object' ? s.line : {};
  const signup = s.signup && typeof s.signup === 'object' ? s.signup : {};
  const fields = {};
  if (s.fields && typeof s.fields === 'object') {
    for (const [c, a] of Object.entries(s.fields)) {
      if (!code(c)) continue;
      const acc = fieldAccess(a);
      if (acc.view) fields[c] = acc;
    }
  }
  const tables = {};
  if (s.tables && typeof s.tables === 'object') {
    for (const [c, t] of Object.entries(s.tables)) {
      if (!code(c) || !t || typeof t !== 'object') continue;
      const all = rowAccess(t.all, true);
      const owner = rowAccess(t.owner, false);
      // 「すべての行」で許したものは「行の作成者」でも自動でオン
      owner.view = owner.view || all.view;
      owner.edit = owner.edit || all.edit;
      owner.del = owner.del || all.del;
      const columns = {};
      if (t.columns && typeof t.columns === 'object') {
        for (const [cc, a] of Object.entries(t.columns)) {
          if (!code(cc)) continue;
          const acc = fieldAccess(a);
          if (acc.view) columns[cc] = acc;
        }
      }
      const ownerColumn = code(t.ownerColumn);
      if (!ownerColumn) {
        // 列を指定しないと「行の作成者」の行は選べない
        owner.view = all.view;
        owner.edit = all.edit;
        owner.del = all.del;
      }
      if (!all.view && !all.add && !owner.view) continue; // 何も許していないテーブルは持たない
      const editable = Object.values(columns).some((a) => a.edit);
      if ((all.add || all.edit || owner.edit) && !editable) errors.push({ path: `tables.${c}`, message: '入力できる列を 1 つ以上選んでください' });
      tables[c] = { all, owner, ownerColumn, deleteMode: t.deleteMode === 'cancel' ? 'cancel' : 'remove', cancelColumn: code(t.cancelColumn), columns };
    }
  }
  const out = {
    name: str(s.name, PAGE_NAME_MAX),
    enabled: bool(s.enabled),
    member: { field: code(member.field), table: code(member.table) },
    condition: str(s.condition, CONDITION_MAX),
    fields,
    tables,
    list: {
      fields: codeList(list.fields, LIST_FIELDS_MAX),
      sort: { field: code(sort.field), order: sort.order === 'asc' ? 'asc' : 'desc' },
      search: codeList(list.search, LIST_FIELDS_MAX),
    },
    checkScope: s.checkScope === 'pages' ? 'pages' : 'all',
    checkPages: idList(s.checkPages),
    record: { updaterField: code(record.updaterField), lastLoginField: code(record.lastLoginField) },
    // メンバーがアップロードできるファイルの形式(§4.5。Webフォーム公開と同じ規則: 既定は画像・実行形式は常に拒否)
    attachments: normalizeAttachmentRule(s.attachments),
    // LINE 連携 ID のフィールド(§4.2.10。メンバー表を使うページではその表の列のコード)
    line: { field: code(line.field) },
    // メンバーの自己登録(§19): 本人確認した人がレコードを持っていなければ、その場で自分のレコードを作れる。追加専用の第 2 トークンが要る
    signup: {
      enabled: bool(signup.enabled),
      fields: codeList(signup.fields, SIGNUP_FIELDS_MAX),
      defaults: (Array.isArray(signup.defaults) ? signup.defaults : []).map((d) => ({ field: code(d && d.field), value: typeof (d && d.value) === 'string' ? d.value.slice(0, 1000) : '' })).filter((d) => d.field).slice(0, SIGNUP_FIELDS_MAX),
      consent: str(signup.consent, SIGNUP_CONSENT_MAX),
    },
    dailyLimit: Number.isInteger(s.dailyLimit) && s.dailyLimit >= 100 && s.dailyLimit <= PAGE_DAILY_LIMIT_MAX ? s.dailyLimit : PAGE_DAILY_LIMIT_DEFAULT,
  };
  // 一覧に出せるのは「閲覧」を付けたフィールドだけ(外したら自動で外れる)
  out.list.fields = out.list.fields.filter((c) => fields[c] && fields[c].view);
  out.list.search = out.list.search.filter((c) => fields[c] && fields[c].view);
  if (out.signup.enabled && out.member.table) errors.push({ path: 'signup', message: '自己登録は、メンバーのメールアドレスがテーブルの列ではないアプリでだけ使えます' });
  if (out.enabled) {
    if (!out.member.field) errors.push({ path: 'member.field', message: 'メンバーのメールアドレスのフィールドを選んでください' });
    if (!out.name) errors.push({ path: 'name', message: 'ページ名を入力してください' });
  }
  return { ok: errors.length === 0, value: out, errors };
}

// メンバー証の設定をページに当てる(純関数): 対象がこのページで、QR のフィールドに閲覧が付いていれば { field, fields(閲覧できるものだけ), name }。そうでなければ null
//   card は site.settings.card。ページの設定(閲覧)を外したら自動で使えなくなる(保存は止めない)
export function cardForPage(card, page) {
  if (!card || !card.enabled || !page || card.page !== page.id) return null;
  const fields = (page.settings && page.settings.fields) || {};
  if (!(card.field && fields[card.field] && fields[card.field].view)) return null;
  return { field: card.field, fields: (card.fields || []).filter((c) => c !== card.field && fields[c] && fields[c].view), name: card.name || '' };
}

// 取得に使うフィールド(表示・照合に必要なものだけ。§4.4)。site を渡すとメンバー証のフィールドも含める
export function requestedFields(page, site = null) {
  const s = page.settings;
  const set = new Set(['$id', '$revision']);
  if (s.member.table) set.add(s.member.table);
  else if (s.member.field) set.add(s.member.field);
  if (s.line && s.line.field && !s.member.table) set.add(s.line.field);
  for (const c of Object.keys(s.fields)) set.add(c);
  for (const c of Object.keys(s.tables)) set.add(c);
  for (const c of s.list.fields) set.add(c);
  const card = site ? cardForPage(site.settings && site.settings.card, page) : null;
  if (card) { set.add(card.field); for (const c of card.fields) set.add(c); }
  return [...set];
}
