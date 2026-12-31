// 来店チェックイン(設計は kintauros-plugins の docs/MYPAGE-CHECKIN-DESIGN-2026-12.md)。
// 前提: 画面側(mypage-worker)は乗っ取られていて、攻撃者は画面側との共有の鍵と、ログイン中のメンバーのセッションを持ち、/v1 を任意の内容で呼べる。
//   それでも「他人のレコードの回数を増やせない」「回数・日時・店舗名を自分で決められない」「制限の時間の中で 2 回数えられない(並列でも)」
//   「店舗から離れていれば書かない」「どの応答にもトークン・店舗の座標・ほかの店舗のコードが出ない」「座標が D1・kintone に残らない」ことを確かめる。
// kintone の代役はクエリの照合条件を見ない(本人以外のレコードも返す)。保管庫が取得後に再照合していることを確かめるため
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker, { runTokenRecheck } from '../src/index.js';
import { judgeLocation, minuteIso, nextReward, parsePosition, rewardFor, sameMinute } from '../src/checkin-rules.js';
import { CHECKIN_TRIES_PER_MEMBER_HOUR } from '../src/config.js';
import { encryptSecret, encryptToken, newWrappedDek } from '../src/crypto.js';
import { getSiteById } from '../src/db.js';
import { afterVerify } from '../src/member-auth.js';
import { issueSession, signSignup } from '../src/session.js';
import { checkinOf, validateCheckin, validatePageSettings, validateSiteSettings } from '../src/settings.js';
import { safeNext } from '../src/util.js';
import { call as api, createD1, envOf, fakeGate, keyOf, seedPage, seedSite, slowD1, v1 } from './helpers.js';

const SITE = '11111111-1111-4111-8111-111111111111';
const PAGE = '22222222-2222-4222-8222-222222222222';
const OTHER_PAGE = '33333333-3333-4333-8333-333333333333'; // トークンの無いページ(サイト全体の設定は変えられない)
const TOKEN = 'ViewEditToken0000000000000000000000001';
const LOG_TOKEN = 'AddOnlyLogToken000000000000000000000002';
const WIDE_TOKEN = 'TooWideLogToken000000000000000000000003'; // 追加に加えて閲覧もできる(登録を断る)
const SIGNUP_TOKEN = 'AddOnlyMemberToken0000000000000000000004';
const VICTIM = 'victim@gmail.com';
const STRANGER = 'stranger@example.com';
const NOBODY = 'nobody@example.com';
const LINE_ID = 'U0123456789abcdef0123456789abcdef';
const LINE_CHANNEL = '1234567890';
const LINE_SECRET = 'abcdef0123456789abcdef0123456789';
const CODE_A = 'AAAAAAAAAAAAAAAA';
const CODE_B = 'BBBBBBBBBBBBBBBB';
const CODE_C = 'CCCCCCCCCCCCCCCC'; // 停止中の店舗
const STORE_A = 'storea000001';
const STORE_B = 'storeb000002';
const LAT = 35.681236;
const LNG = 139.767125;
const HERE = { lat: LAT, lng: LNG, acc: 20 };
const FAR = { lat: LAT + 0.0027, lng: LNG, acc: 30 }; // 約 300m 先
const HOUR = 60 * 60 * 1000;

const FIELDS = {
  氏名: { type: 'SINGLE_LINE_TEXT', code: '氏名', label: '氏名' },
  メール: { type: 'SINGLE_LINE_TEXT', code: 'メール', label: 'メール' },
  LINE: { type: 'SINGLE_LINE_TEXT', code: 'LINE', label: 'LINE 連携 ID' },
  来店回数: { type: 'NUMBER', code: '来店回数', label: '来店回数' },
  最終来店日時: { type: 'DATETIME', code: '最終来店日時', label: '最終来店日時' },
  最終来店店舗: { type: 'SINGLE_LINE_TEXT', code: '最終来店店舗', label: '最終来店店舗' },
  社内メモ: { type: 'MULTI_LINE_TEXT', code: '社内メモ', label: '社内メモ' },
};
const v = (value) => ({ value });
const RECORDS = () => [
  { $id: v('5'), $revision: v('3'), 氏名: v('被害者'), メール: v('Victim@Gmail.com'), LINE: v(''), 来店回数: v('4'), 最終来店日時: v(''), 最終来店店舗: v(''), 社内メモ: v('秘密のメモ') },
  { $id: v('6'), $revision: v('1'), 氏名: v('他人'), メール: v(STRANGER), LINE: v(''), 来店回数: v('9'), 最終来店日時: v(''), 最終来店店舗: v(''), 社内メモ: v('') },
  { $id: v('8'), $revision: v('1'), 氏名: v('似たアドレス'), メール: v(`x.${VICTIM}`), LINE: v(''), 来店回数: v('2'), 最終来店日時: v(''), 最終来店店舗: v(''), 社内メモ: v('') },
  { $id: v('9'), $revision: v('1'), 氏名: v('LINE の人'), メール: v(''), LINE: v(LINE_ID), 来店回数: v(''), 最終来店日時: v(''), 最終来店店舗: v(''), 社内メモ: v('') },
];
const PAGE_RAW = {
  name: '会員', enabled: true, member: { field: 'メール', table: '' }, line: { field: 'LINE' }, condition: '', checkScope: 'all', checkPages: [],
  // 保管庫が書くフィールド(来店回数など)に「編集」を付けても、メンバーには書かせない
  fields: { 氏名: { view: true, edit: true }, 来店回数: { view: true, edit: true }, 最終来店日時: { view: true, edit: true }, 最終来店店舗: { view: true, edit: true } },
  tables: {}, list: { fields: ['氏名'], sort: { field: '', order: 'desc' }, search: [] }, record: { updaterField: '', lastLoginField: '' },
  signup: { enabled: true, fields: ['氏名', '来店回数'], defaults: [] },
};
const CHECKIN = {
  enabled: true, page: PAGE, countField: '来店回数', lastAtField: '最終来店日時', lastStoreField: '最終来店店舗',
  log: { appId: '30', fields: { at: '来店日時', store: '店舗', member: '会員番号', count: '回数', key: '受付キー', reward: '特典', geo: '位置の確認', distance: '距離' }, copy: [{ from: '氏名', to: '氏名' }] },
  stores: [
    { id: STORE_A, name: '本店', lat: LAT, lng: LNG, radius: 200, code: CODE_A },
    { id: STORE_B, name: '駅前店', lat: 35.6896, lng: 139.7006, radius: 200, code: CODE_B },
    { id: 'storec000003', name: '閉店した店', lat: 35.0, lng: 139.0, radius: 200, code: CODE_C, stopped: true },
  ],
  cooldownHours: 12, noLocation: 'reject',
  rewards: [{ count: 10, name: '10 回記念', note: '' }, { count: 5, name: 'ドリンク 1 杯', note: 'この画面をスタッフにお見せください' }],
  entry: 'line', friend: 'aggressive', notice: '来店の確認のために位置情報を使います。位置は保存しません',
};
const siteSettings = (checkin = CHECKIN) => validateSiteSettings({ name: '本物の店', login: { email: true, google: false }, sessionDays: 90, topCheckScope: 'all', line: { enabled: true, selfLink: true }, lang: 'ja', notifyEmail: '', checkin }).value;

// ---- kintone の代役: アプリ 10 = 会員(閲覧+編集のトークン)、アプリ 30 = 来店ログ(追加だけ。受付キーは重複禁止)。fail で失敗を差し込む ----
function fakeApp() {
  const st = {
    perms: { [TOKEN]: { app: '10', read: true, edit: true }, [LOG_TOKEN]: { app: '30', add: true }, [WIDE_TOKEN]: { app: '30', add: true, read: true }, [SIGNUP_TOKEN]: { app: '10', add: true } },
    apps: { 10: { records: RECORDS() }, 30: { records: [] } },
    calls: [],
    fail: { put: [], post: [] }, // 先頭から 1 つずつ使う: 'no_write'(届かずに時間切れ)・'lost'(書かれたが応答が届かない)・'400'・'500'・fn(record)(直前に他の更新が入る)
  };
  const res = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const denied = () => res(403, { code: 'GAIA_NO01', message: 'denied' });
  st.handle = async (url, init = {}) => {
    const u = new URL(url);
    const method = (init.method || 'GET').toUpperCase();
    const token = new Headers(init.headers).get('X-Cybozu-API-Token');
    const path = u.pathname.replace(/^\/k\/v1\//, '');
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : null;
    const fieldsParam = [...u.searchParams.entries()].filter(([k]) => /^fields\[\d+\]$/.test(k)).map(([, x]) => x);
    st.calls.push({ method, path, token, app: u.searchParams.get('app') || (body && body.app), query: u.searchParams.get('query'), fields: fieldsParam, body, text: `${url} ${typeof init.body === 'string' ? init.body : ''}` });
    const p = st.perms[token];
    if (!p) return res(401, { code: 'CB_AU01' });
    const appId = String(u.searchParams.get('app') || (body && body.app) || '');
    if (appId !== p.app) return res(400, { code: 'GAIA_IA02' });
    const a = st.apps[appId];
    if (method === 'GET' && path === 'records.json') {
      if (!p.read) return denied();
      const m = /\$id = (\d+)/.exec(u.searchParams.get('query') || '');
      let list = a.records.filter((r) => !m || r.$id.value === m[1]);
      if (fieldsParam.length) list = list.map((r) => Object.fromEntries(Object.entries(r).filter(([c]) => fieldsParam.includes(c))));
      return res(200, { records: JSON.parse(JSON.stringify(list)), totalCount: null });
    }
    if (method === 'PUT' && path === 'record.json') {
      if (!p.edit) return denied();
      const r = a.records.find((x) => x.$id.value === String(body.id));
      if (!r) return res(404, { code: 'GAIA_RE01' });
      const f = st.fail.put.shift();
      if (f === 'no_write') throw new Error('timeout');
      if (f === '400') return res(400, { code: 'CB_VA01', message: 'invalid' });
      if (f === '500') return res(500, { code: 'CB_IL02' });
      if (typeof f === 'function') f(r);
      if (body.revision && body.revision !== r.$revision.value) return res(409, { code: 'GAIA_CO02' });
      for (const [code, cell] of Object.entries(body.record)) r[code] = { value: cell.value };
      r.$revision.value = String(Number(r.$revision.value) + 1);
      if (f === 'lost') throw new Error('timeout');
      return res(200, { revision: r.$revision.value });
    }
    if (method === 'DELETE' && path === 'records.json') return p.del ? res(404, { code: 'GAIA_RE01' }) : denied();
    if (method === 'GET' && path === 'preview/app/form/fields.json') return p.manage ? res(200, { properties: FIELDS }) : denied();
    if (method === 'GET' && path === 'app/form/fields.json') return p.read ? res(200, { properties: FIELDS }) : denied();
    if (method === 'GET' && path === 'app/form/layout.json') return p.read ? res(200, { layout: [] }) : denied();
    if (method === 'POST' && path === 'record.json') {
      if (!p.add) return denied();
      const rec = body.record || {};
      if (Object.values(rec).some((c) => c && c.value === 'not-a-value')) return res(400, { code: 'CB_VA01', message: 'invalid' });
      const f = st.fail.post.shift();
      if (f === '403') return denied();
      if (appId === '30' && a.records.some((x) => x.受付キー.value === rec.受付キー.value)) return res(400, { code: 'CB_VA01', message: 'duplicate' });
      const id = String(1000 + a.records.length);
      a.records.push({ $id: v(id), $revision: v('1'), ...rec });
      return res(200, { id, revision: '1' });
    }
    return res(404, { code: 'NOT_FOUND' });
  };
  st.puts = () => st.calls.filter((c) => c.method === 'PUT' && c.path === 'record.json');
  st.member = (id = '5') => st.apps[10].records.find((r) => r.$id.value === id);
  st.logs = () => st.apps[30].records;
  return st;
}

let db, app, env, site, texts, jobs;
const ctx = { waitUntil: (p) => jobs.push(p) };
const LIMITS = { LIMIT_MEMBER_REQUESTS_PER_MIN: '1000', LIMIT_RECORDS_PER_SESSION_HOUR: '1000' };
const reloadSite = async () => { site = await getSiteById(db, SITE); return site; };
beforeEach(async () => {
  db = createD1();
  app = fakeApp();
  env = envOf(db, app, { ...LIMITS });
  env.SITE_GATE = fakeGate(app);
  texts = [];
  jobs = [];
  const siteDek = await newWrappedDek(env);
  await seedSite(db, {
    id: SITE, slug: 'sample', domain: 'sample.cybozu.com', settings: JSON.stringify(siteSettings()), dek_wrapped: siteDek,
    line_channel_id: LINE_CHANNEL, line_secret_enc: await encryptSecret(env, siteDek, LINE_SECRET),
    checkin_token_enc: await encryptSecret(env, siteDek, LOG_TOKEN), checkin_token_last4: LOG_TOKEN.slice(-4), checkin_token_app: '30', checkin_token_verified_at: new Date().toISOString(),
  });
  const dek = await newWrappedDek(env);
  await seedPage(db, { id: PAGE, site_id: SITE, app_id: '10', slug: 'members', settings: JSON.stringify(validatePageSettings(PAGE_RAW).value), dek_wrapped: dek, token_enc: await encryptToken(env, dek, TOKEN), add_token_enc: await encryptToken(env, dek, SIGNUP_TOKEN), token_verified_at: new Date().toISOString() });
  await seedPage(db, { id: OTHER_PAGE, site_id: SITE, app_id: '11', slug: 'other', settings: JSON.stringify(validatePageSettings({ name: 'ほか', enabled: false }).value), dek_wrapped: await newWrappedDek(env) });
  await reloadSite();
});
// どの応答にも、トークン・秘密・店舗の座標・ほかの店舗のコード・社内の値が出ないこと(各テストの最後に確かめる)
afterEach(() => {
  const all = texts.join('\n');
  for (const s of [TOKEN, LOG_TOKEN, WIDE_TOKEN, SIGNUP_TOKEN, LINE_SECRET, env.VAULT_KEK, env.VAULT_SESSION_KEY, env.VAULT_FRONT_KEY, String(LAT), String(LNG), '35.6896', CODE_B, CODE_C, '秘密のメモ', STRANGER]) {
    expect(all.includes(s), `メンバー向けの応答に出てはいけない値: ${s.slice(0, 8)}…`).toBe(false);
  }
  vi.useRealTimers();
});

const sessionOf = async (id = VICTIM) => (await issueSession(env, site, { ident: typeof id === 'string' ? { kind: 'email', id } : id, method: typeof id === 'string' ? 'email' : 'line' })).value;
async function call(method, path, opts = {}) {
  const r = await v1(worker, env, method, path, { ctx, ...opts });
  texts.push(r.text);
  return r;
}
const get = (path, session) => call('GET', path, { session });
const post = (path, session, body) => call('POST', path, { session, body });
const open = async (s, code = CODE_A) => (await get(`/v1/checkin?store=${code}`, s)).body;
// 画面を開いて(csrf を受け取って)「チェックインする」を押す
async function checkin(s, { code = CODE_A, pos = HERE, csrf, ...rest } = {}) {
  const token = csrf === undefined ? (await open(s, code)).csrf : csrf;
  return post('/v1/checkin', s, { store: code, csrf: token, ...(pos ? { pos } : {}), ...rest });
}
const holds = () => db.rows('SELECT * FROM checkin_holds');
const ops = (action) => db.rows('SELECT * FROM ops_log WHERE action = ?', action);
const putSite = (body, page = PAGE) => api(worker, env, 'PUT', `/api/pages/${page}/site`, { key: keyOf(page), body });

describe('規則(純関数)', () => {
  it('位置: 店舗の半径 + 測位の誤差(上限 200m)以内なら店舗にいる', () => {
    const store = { lat: LAT, lng: LNG, radius: 200 };
    expect(judgeLocation(store, HERE)).toEqual({ near: true, distance: 0 });
    expect(judgeLocation(store, FAR).near).toBe(false); // 300m 先・誤差 30m
    expect(judgeLocation(store, FAR).distance).toBe(300);
    expect(judgeLocation(store, { ...FAR, acc: 400 }).near).toBe(true); // 誤差は 200m まで足す → 400m 以内
    expect(judgeLocation(store, { lat: LAT + 0.009, lng: LNG, acc: 1500 }).near).toBe(false); // 1km 先。誤差を大きく申告しても広がらない
  });
  it('位置の形が違えば位置なし', () => {
    for (const p of [null, 'x', [], {}, { lat: '35', lng: 139, acc: 1 }, { lat: 91, lng: 0, acc: 1 }, { lat: 0, lng: 181, acc: 1 }, { lat: 0, lng: 0, acc: -1 }, { lat: NaN, lng: 0, acc: 1 }, { lat: 0, lng: 0 }]) expect(parsePosition(p)).toBe(null);
    expect(parsePosition({ lat: 1, lng: 2, acc: 3, extra: 'x' })).toEqual({ lat: 1, lng: 2, acc: 3 });
  });
  it('特典: いまの回数が特典の回数と同じときだけ。次の特典までの回数', () => {
    const c = validateCheckin({ ...CHECKIN, every: { n: 4, name: '4 回ごと', note: '' } }).value;
    expect(c.rewards.map((r) => r.count)).toEqual([5, 10]); // 回数の順に並べ直す
    expect(rewardFor(c, 5)).toEqual({ name: 'ドリンク 1 杯', note: 'この画面をスタッフにお見せください' });
    expect(rewardFor(c, 6)).toBe(null);
    expect(rewardFor(c, 8)).toEqual({ name: '4 回ごと', note: '' });
    expect(rewardFor(c, 0)).toBe(null);
    expect(nextReward(c, 2)).toEqual({ count: 4, remaining: 2, name: '4 回ごと' });
    expect(nextReward(c, 4)).toEqual({ count: 5, remaining: 1, name: 'ドリンク 1 杯' });
    expect(nextReward(validateCheckin(CHECKIN).value, 10)).toBe(null);
  });
  it('時刻は分で比べる(kintone の日時は秒を持たない)', () => {
    expect(minuteIso(Date.parse('2026-12-31T02:45:59.999Z'))).toBe('2026-12-31T02:45:00.000Z');
    expect(sameMinute('2026-12-31T02:45:00Z', '2026-12-31T02:45:00.000Z')).toBe(true);
    expect(sameMinute('2026-12-31T02:46:00Z', '2026-12-31T02:45:00.000Z')).toBe(false);
    expect(sameMinute('', '2026-12-31T02:45:00.000Z')).toBe(false);
  });
  it('設定の検証: 範囲の外は既定に戻し、有効にするのに足りないものは保存を止める', () => {
    const d = validateCheckin(undefined);
    expect(d.ok).toBe(true);
    expect(d.value).toMatchObject({ enabled: false, cooldownHours: 12, noLocation: 'reject', entry: 'line', friend: 'aggressive', stores: [], rewards: [] });
    const c = validateCheckin({ ...CHECKIN, cooldownHours: 0, stores: [{ name: 'A', lat: '35.1', lng: '139.2', radius: 5, id: 'BAD ID', code: 'short' }] }).value;
    expect(c.cooldownHours).toBe(12);
    expect(c.stores[0]).toEqual({ id: '', name: 'A', lat: 35.1, lng: 139.2, radius: 200, code: '', stopped: false });
    expect(validateCheckin({ enabled: true }).errors.map((e) => e.path)).toEqual(['checkin.page', 'checkin.fields', 'checkin.log.appId', 'checkin.log.fields', 'checkin.stores']);
    expect(validateCheckin({ ...CHECKIN, stores: [{ name: '', lat: 100, lng: 0 }] }).errors.map((e) => e.path)).toEqual(['checkin.stores.0.name', 'checkin.stores.0.location']);
    expect(validateCheckin({ ...CHECKIN, stores: CHECKIN.stores.map((x) => ({ ...x, stopped: true })) }).errors.map((e) => e.path)).toEqual(['checkin.stores']);
    // 同じフィールドを 2 つの用途に選べない
    expect(validateCheckin({ ...CHECKIN, lastStoreField: '来店回数' }).errors.map((e) => e.path)).toEqual(['checkin.fields']);
    expect(validateCheckin({ ...CHECKIN, log: { ...CHECKIN.log, copy: [{ from: '氏名', to: '店舗' }] } }).errors.map((e) => e.path)).toEqual(['checkin.log.fields']);
  });
  it('戻り先: チェックインの画面のパスだけ足す(ほかの /_ は不可のまま)', () => {
    expect(safeNext(`/_checkin/${CODE_A}`)).toBe(`/_checkin/${CODE_A}`);
    for (const n of ['/_checkin/short', `/_checkin/${CODE_A}/x`, `/_checkin/${CODE_A}?a=1`, '/_logout', `//evil.example/_checkin/${CODE_A}`]) expect(safeNext(n)).toBe('/');
  });
});

describe('画面用の情報', () => {
  it('入口(セッションなし): 店舗名と入口のログイン方法だけ。知らないコード・停止中の店舗は 404', async () => {
    const r = await get(`/v1/checkin/store?store=${CODE_A}`);
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ ok: true, store: { name: '本店' }, entry: 'line', notice: CHECKIN.notice });
    for (const code of [CODE_C, 'ZZZZZZZZZZZZZZZZ', 'short', '']) {
      const x = await get(`/v1/checkin/store?store=${code}`);
      expect(x.status).toBe(404);
      expect(x.body.error).toBe('store_gone');
    }
  });
  it('セッションが無い・偽物なら 401(何も読まない・書かない)', async () => {
    for (const s of [undefined, 'x.y', `${(await sessionOf()).slice(0, -3)}AAA`]) {
      expect((await get(`/v1/checkin?store=${CODE_A}`, s)).status).toBe(401);
      expect((await post('/v1/checkin', s, { store: CODE_A, pos: HERE })).status).toBe(401);
    }
    expect(app.calls.length).toBe(0);
  });
  it('開いたとき: 本人の回数・次の特典・フォームのトークン。照合の条件は保管庫が組み立てる', async () => {
    const r = await get(`/v1/checkin?store=${CODE_A}`, await sessionOf());
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, state: 'ready', store: { name: '本店' }, page: 'members', count: 4, next: { count: 5, remaining: 1, name: 'ドリンク 1 杯' }, needLocation: true });
    expect(typeof r.body.csrf).toBe('string');
    expect(r.body.reward).toBeUndefined(); // 記録の前は特典を出さない
    const q = app.calls.find((c) => c.path === 'records.json');
    expect(q.query).toBe('(メール = "victim@gmail.com" or メール like "victim@gmail.com") order by $id asc limit 20');
    expect(q.fields).not.toContain('社内メモ'); // 要るフィールドだけ取る
    expect(app.puts().length).toBe(0);
  });
  it('本人のレコードが無い人は not_member(自己登録できるかを返す)。何も書かない', async () => {
    const s = await sessionOf(NOBODY);
    expect(await open(s)).toMatchObject({ state: 'not_member', signup: true });
    const r = await post('/v1/checkin', s, { store: CODE_A, csrf: 'x', pos: HERE });
    expect(r.status).toBe(403); // フォームのトークンが無い
    expect(app.puts().length).toBe(0);
  });
});

describe('記録: 書く相手と値は保管庫が決める', () => {
  it('会員レコードの回数を +1 し、来店ログに 1 件追加する。達した特典を返す', async () => {
    const r = await checkin(await sessionOf());
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, result: 'recorded', store: { name: '本店' }, count: 5, reward: { name: 'ドリンク 1 杯' }, next: { count: 10, remaining: 5 } });
    expect(sameMinute(r.body.at, new Date().toISOString()) || sameMinute(r.body.at, new Date(Date.now() - 60000).toISOString())).toBe(true);
    expect(Date.parse(r.body.nextAt) - Date.parse(r.body.at)).toBe(12 * HOUR);
    // 会員レコード: 本人の 1 件に、3 つのフィールドだけを revision つきで
    expect(app.puts().length).toBe(1);
    const put = app.puts()[0];
    expect(put.token).toBe(TOKEN);
    expect(put.body).toMatchObject({ app: '10', id: '5', revision: '3' });
    expect(Object.keys(put.body.record).sort()).toEqual(['最終来店店舗', '最終来店日時', '来店回数'].sort());
    expect(app.member()).toMatchObject({ 来店回数: { value: '5' }, 最終来店店舗: { value: '本店' } });
    expect(app.member().最終来店日時.value).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:00Z$/);
    // 来店ログ: 追加だけのトークンで 1 件
    const post1 = app.calls.filter((c) => c.method === 'POST' && c.path === 'record.json');
    expect(post1.length).toBe(1);
    expect(post1[0].token).toBe(LOG_TOKEN);
    expect(post1[0].app).toBe('30');
    const log = app.logs()[0];
    expect(log).toMatchObject({ 店舗: { value: '本店' }, 会員番号: { value: '5' }, 回数: { value: '5' }, 特典: { value: 'ドリンク 1 杯' }, 位置の確認: { value: '確認済み' }, 距離: { value: '0' }, 氏名: { value: '被害者' } });
    expect(log.来店日時.value).toBe(app.member().最終来店日時.value);
    expect(log.受付キー.value).toMatch(/^[0-9a-f]{32}$/);
    expect(holds()).toMatchObject([{ store: STORE_A, state: 'done', geo: 'ok', distance: 0 }]);
    expect(ops('checkin').length).toBe(1);
  });
  it('位置の座標は D1・kintone・操作ログのどこにも残らない', async () => {
    const pos = { lat: LAT + 0.000123, lng: LNG + 0.000456, acc: 17.25 };
    expect((await checkin(await sessionOf(), { pos })).body.result).toBe('recorded');
    await Promise.all(jobs);
    const tables = db.rows("SELECT name FROM sqlite_master WHERE type = 'table'").map((t) => t.name);
    const dump = tables.map((t) => JSON.stringify(db.rows(`SELECT * FROM ${t}`))).join('\n') + app.calls.map((c) => c.text).join('\n');
    for (const s of [String(pos.lat), String(pos.lng), pos.lat.toFixed(6), pos.lng.toFixed(6), pos.lat.toFixed(4), pos.lng.toFixed(4), '17.25']) expect(dump.includes(s)).toBe(false);
    // 会員の識別子も D1 に生で残さない(HMAC だけ)
    expect(JSON.stringify(holds())).not.toContain(VICTIM);
    expect(holds()[0].member_hash).toMatch(/^[0-9a-f]{64}$/);
  });
  it('他人のレコードには書けない: レコード番号・回数・店舗名・日時を送っても使わない。kintone が他人のレコードを返しても本人の条件で落とす', async () => {
    const s = await sessionOf();
    const r = await checkin(s, { record: '6', recordId: '6', id: '6', count: 999, at: '2020-01-01T00:00:00Z', storeName: '偽の店', member: STRANGER });
    expect(r.body).toMatchObject({ result: 'recorded', count: 5 });
    expect(app.puts().map((p) => p.body.id)).toEqual(['5']);
    expect(app.member('6')).toMatchObject({ 来店回数: { value: '9' }, $revision: { value: '1' } });
    expect(app.member('8')).toMatchObject({ 来店回数: { value: '2' }, $revision: { value: '1' } }); // like で拾われる似たアドレス
    expect(app.logs().map((l) => l.会員番号.value)).toEqual(['5']);
    expect(app.logs()[0].店舗.value).toBe('本店');
  });
  it('LINE でログインした人は、LINE 連携 ID で照合したレコードに書く', async () => {
    const r = await checkin(await sessionOf({ kind: 'line', id: LINE_ID, name: 'らいん' }));
    expect(r.body).toMatchObject({ result: 'recorded', count: 1 });
    expect(app.calls.find((c) => c.path === 'records.json').query).toBe(`LINE = "${LINE_ID}" order by $id asc limit 20`);
    expect(app.puts().map((p) => p.body.id)).toEqual(['9']);
  });
  it('同じ本人のレコードが複数あれば、番号のいちばん小さいものに書く', async () => {
    app.apps[10].records.push({ $id: v('12'), $revision: v('1'), 氏名: v('被害者(重複)'), メール: v(VICTIM), LINE: v(''), 来店回数: v('0'), 最終来店日時: v(''), 最終来店店舗: v('') });
    expect((await checkin(await sessionOf())).body).toMatchObject({ result: 'recorded', count: 5 });
    expect(app.puts().map((p) => p.body.id)).toEqual(['5']);
  });
  it('フォームのトークンが無い・別のセッション・別の店舗のものでは書けない', async () => {
    const s = await sessionOf();
    const other = await sessionOf();
    const mine = (await open(s)).csrf;
    const forB = (await open(s, CODE_B)).csrf;
    for (const [session, csrf] of [[s, ''], [s, 'x.y'], [other, mine], [s, forB]]) {
      const r = await post('/v1/checkin', session, { store: CODE_A, csrf, pos: HERE });
      expect(r.status).toBe(403);
      expect(r.body.error).toBe('csrf');
    }
    expect(app.puts().length).toBe(0);
    expect(holds().length).toBe(0);
  });
});

describe('位置の確認', () => {
  it('店舗から離れていれば書かない(確保もしない)', async () => {
    const s = await sessionOf();
    for (const pos of [FAR, { lat: LAT + 0.009, lng: LNG, acc: 100000 }]) {
      const r = await checkin(s, { pos });
      expect(r.status).toBe(200);
      expect(r.body).toEqual({ ok: true, store: { name: '本店' }, result: 'far' });
    }
    expect(app.puts().length).toBe(0);
    expect(app.logs().length).toBe(0);
    expect(holds().length).toBe(0);
    await Promise.all(jobs);
    expect(ops('checkin_far').length).toBe(2);
    expect((await checkin(s)).body.result).toBe('recorded'); // 店舗に来れば記録できる
  });
  it('位置を確認できない人は、既定では記録しない', async () => {
    const s = await sessionOf();
    for (const body of [{ pos: null, geoError: 'denied' }, { pos: { lat: 'x' } }, { pos: null, geoError: '<script>' }]) expect((await checkin(s, body)).body).toMatchObject({ result: 'no_location' });
    expect(app.puts().length).toBe(0);
    expect(holds().length).toBe(0);
    await Promise.all(jobs);
    expect(ops('checkin_no_location').map((o) => JSON.parse(o.detail).e)).toEqual(['denied', null, null]); // 理由は決まった語だけを残す
  });
  it('設定で「記録して印を付ける」にすると、位置なしでも記録し、来店ログに未確認と書く(距離は書かない)', async () => {
    db.sqlite.prepare('UPDATE sites SET settings = ? WHERE id = ?').run(JSON.stringify(siteSettings({ ...CHECKIN, noLocation: 'record' })), SITE);
    await reloadSite();
    const s = await sessionOf();
    expect((await open(s)).needLocation).toBe(false);
    expect((await checkin(s, { pos: null, geoError: 'denied' })).body).toMatchObject({ result: 'recorded', count: 5 });
    expect(app.logs()[0].位置の確認.value).toBe('未確認');
    expect(app.logs()[0].距離).toBeUndefined();
    // 位置を送ってきて離れている人は、この設定でも記録しない
    expect((await checkin(await sessionOf({ kind: 'line', id: LINE_ID }), { pos: FAR })).body.result).toBe('far');
  });
});

describe('再チェックインの制限: 同じ会員・同じ店舗で、決めた時間に 1 回だけ', () => {
  it('2 回目は記録せず、前回の記録(回数・特典)を返す。開き直しても同じ画面', async () => {
    const s = await sessionOf();
    const first = (await checkin(s)).body;
    const again = await checkin(s, { csrf: (await open(s)).csrf || (await sessionCsrf(s)) });
    expect(again.body).toMatchObject({ result: 'cooldown', count: 5, at: first.at, nextAt: first.nextAt, reward: { name: 'ドリンク 1 杯' } });
    expect(app.puts().length).toBe(1);
    expect(app.logs().length).toBe(1);
    expect(await open(s)).toMatchObject({ state: 'recorded', count: 5, at: first.at, reward: { name: 'ドリンク 1 杯' } });
    // 別のセッション(別の端末)でも同じ本人なら同じ枠
    expect((await checkin(await sessionOf(), { csrf: await sessionCsrf(await sessionOf()) })).status).toBe(403); // 別のセッションのトークンは使えない
    const s2 = await sessionOf();
    expect((await post('/v1/checkin', s2, { store: CODE_A, csrf: await sessionCsrf(s2), pos: HERE })).body.result).toBe('cooldown');
    expect(app.puts().length).toBe(1);
  });
  it('別の店舗なら同じ日でも記録する。制限の時間を過ぎれば同じ店舗でも記録する', async () => {
    const s = await sessionOf();
    expect((await checkin(s)).body.count).toBe(5);
    expect((await checkin(s, { code: CODE_B, pos: { lat: 35.6896, lng: 139.7006, acc: 10 } })).body).toMatchObject({ result: 'recorded', count: 6, store: { name: '駅前店' } });
    // 11 時間後はまだ記録できず、13 時間後は記録できる(時計だけ進める)
    const t0 = Date.now();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(t0 + 11 * HOUR);
    expect(await open(s)).toMatchObject({ state: 'recorded', count: 6 });
    vi.setSystemTime(t0 + 13 * HOUR);
    expect(await open(s)).toMatchObject({ state: 'ready', count: 6 });
    expect((await checkin(s)).body).toMatchObject({ result: 'recorded', count: 7 });
    expect(app.logs().map((l) => l.回数.value)).toEqual(['5', '6', '7']);
    expect(new Set(app.logs().map((l) => l.受付キー.value)).size).toBe(3);
  });
  it('並列に何度押しても 1 回だけ(D1 の待ち時間があっても)', async () => {
    env.DB = slowD1(db);
    const s = await sessionOf();
    const csrf = (await open(s)).csrf;
    const rs = await Promise.all(Array.from({ length: 8 }, () => post('/v1/checkin', s, { store: CODE_A, csrf, pos: HERE })));
    expect(rs.filter((r) => r.body.result === 'recorded').length).toBe(1);
    for (const r of rs) expect(r.body.result === 'recorded' || r.body.result === 'cooldown' || (r.status === 409 && r.body.error === 'in_progress')).toBe(true);
    expect(app.puts().length).toBe(1);
    expect(app.member().来店回数.value).toBe('5');
    expect(app.logs().length).toBe(1);
  });
  it('QR を作り直した後も、同じ店舗の制限は続く(店舗の ID で数える)', async () => {
    const s = await sessionOf();
    await checkin(s);
    const NEW = 'DDDDDDDDDDDDDDDD';
    db.sqlite.prepare('UPDATE sites SET settings = ? WHERE id = ?').run(JSON.stringify(siteSettings({ ...CHECKIN, stores: CHECKIN.stores.map((x) => (x.id === STORE_A ? { ...x, code: NEW } : x)) })), SITE);
    await reloadSite();
    expect((await get(`/v1/checkin?store=${CODE_A}`, s)).status).toBe(404); // 古い QR は使えない
    expect(await open(s, NEW)).toMatchObject({ state: 'recorded', count: 5 });
  });
});
// 開いた画面のフォームのトークン。記録済みの画面には無いので、印を一時的に外して受け取る
async function sessionCsrf(s) {
  const rows = holds();
  db.sqlite.prepare('DELETE FROM checkin_holds').run();
  const csrf = (await open(s)).csrf;
  for (const h of rows) db.sqlite.prepare('INSERT INTO checkin_holds (site_id, member_hash, store, at, state, claimed_at, geo, distance) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(h.site_id, h.member_hash, h.store, h.at, h.state, h.claimed_at, h.geo, h.distance);
  return csrf;
}

describe('書き込みの失敗: 二重に数えない側に倒す', () => {
  it('ほかの更新と衝突したら取り直してやり直す(スタッフが直した回数に +1)', async () => {
    app.fail.put.push((r) => { r.来店回数 = v('20'); r.$revision.value = '4'; });
    expect((await checkin(await sessionOf())).body).toMatchObject({ result: 'recorded', count: 21 });
    expect(app.puts().length).toBe(2);
    expect(app.puts()[1].body.revision).toBe('4');
    expect(app.member().来店回数.value).toBe('21');
  });
  it('衝突が続いたらあきらめ、確保を戻す(もう一度ためせる)', async () => {
    const bump = (r) => { r.$revision.value = String(Number(r.$revision.value) + 1); };
    app.fail.put.push(bump, bump, bump);
    const s = await sessionOf();
    const r = await checkin(s);
    expect(r.status).toBe(409);
    expect(r.body.error).toBe('conflict');
    expect(app.member().来店回数.value).toBe('4');
    expect(holds().length).toBe(0);
    expect(app.logs().length).toBe(0);
    expect((await checkin(s)).body).toMatchObject({ result: 'recorded', count: 5 });
  });
  it('kintone がはっきり断ったら、確保を戻してエラーを返す', async () => {
    app.fail.put.push('400');
    const s = await sessionOf();
    const r = await checkin(s);
    expect(r.status).toBe(502);
    expect(r.body).toMatchObject({ ok: false, error: 'save' });
    expect(holds().length).toBe(0);
    expect(app.logs().length).toBe(0);
    expect((await checkin(s)).body).toMatchObject({ result: 'recorded', count: 5 });
    expect(app.logs().length).toBe(1);
  });
  it('書けたか分からない(応答が届かない)ときは確保を残す。届いていたら、次に開いたとき記録済みとして扱い、来店ログを 1 件だけ書く', async () => {
    app.fail.put.push('lost'); // 書かれたが、応答が届かなかった
    const s = await sessionOf();
    const csrf = (await open(s)).csrf;
    const r = await post('/v1/checkin', s, { store: CODE_A, csrf, pos: HERE });
    expect(r.status).toBe(503);
    expect(r.body.error).toBe('unknown');
    expect(app.member().来店回数.value).toBe('5');
    expect(holds()).toMatchObject([{ state: 'pending' }]);
    expect(app.logs().length).toBe(0);
    // すぐ開き直す: 会員レコードの最終来店日時が印と同じなので記録済み。処理が進行中かもしれないので、来店ログはまだ書かない
    expect(await open(s)).toMatchObject({ state: 'recorded', count: 5, reward: { name: 'ドリンク 1 杯' } });
    expect(app.logs().length).toBe(0);
    // 止まった処理だと分かる時間が過ぎた後: 記録済みにして来店ログを書く(1 件だけ。並列に開いても)
    db.sqlite.prepare('UPDATE checkin_holds SET claimed_at = ?').run(new Date(Date.now() - 2 * 60 * 1000).toISOString());
    const opened = await Promise.all([open(s), open(s), post('/v1/checkin', s, { store: CODE_A, csrf, pos: HERE }).then((x) => x.body)]);
    expect(opened[0]).toMatchObject({ state: 'recorded', count: 5 });
    expect(opened[2]).toMatchObject({ result: 'cooldown', count: 5 });
    expect(app.logs()).toMatchObject([{ 回数: { value: '5' }, 位置の確認: { value: '確認済み' }, 距離: { value: '0' } }]);
    expect(holds()).toMatchObject([{ state: 'done' }]);
    expect(app.puts().length).toBe(1);
    expect(app.member().来店回数.value).toBe('5');
    expect(ops('checkin_recovered').length).toBe(1);
  });
  it('書けたか分からず、届いていなかったとき: すぐのやり直しは待たせ、止まった処理だと分かったら引き継いで 1 回だけ数える', async () => {
    app.fail.put.push('no_write');
    const s = await sessionOf();
    const csrf = (await open(s)).csrf;
    expect((await post('/v1/checkin', s, { store: CODE_A, csrf, pos: HERE })).status).toBe(503);
    expect(app.member().来店回数.value).toBe('4');
    const soon = await post('/v1/checkin', s, { store: CODE_A, csrf, pos: HERE });
    expect(soon.status).toBe(409);
    expect(soon.body.error).toBe('in_progress');
    expect(await open(s)).toMatchObject({ state: 'ready', count: 4 });
    expect(app.member().来店回数.value).toBe('4');
    const old = new Date(Date.now() - 2 * 60 * 1000);
    db.sqlite.prepare('UPDATE checkin_holds SET claimed_at = ?, at = ?').run(old.toISOString(), minuteIso(old.getTime()));
    env.DB = slowD1(db);
    const rs = await Promise.all(Array.from({ length: 4 }, () => post('/v1/checkin', s, { store: CODE_A, csrf, pos: HERE })));
    expect(rs.filter((x) => x.body.result === 'recorded').length).toBe(1);
    expect(app.member().来店回数.value).toBe('5');
    expect(app.logs().length).toBe(1);
  });
  it('来店ログに書けなくても、回数は記録済みなので成功を返す。操作ログに残す', async () => {
    app.fail.post.push('403');
    const r = await checkin(await sessionOf());
    expect(r.body).toMatchObject({ result: 'recorded', count: 5 });
    expect(app.logs().length).toBe(0);
    expect(holds()).toMatchObject([{ state: 'done' }]);
    expect(ops('checkin_log_failed').map((o) => JSON.parse(o.detail))).toEqual([{ status: 403, code: 'GAIA_NO01' }]);
    expect(db.rows("SELECT * FROM usage_counters WHERE kind = 'alert'").length).toBe(1); // 通知は 1 時間に 1 回の枠を取る
  });
});

describe('使える状態・量の上限', () => {
  it('オフ・来店ログのトークンが無い/問題あり/別のアプリのもの・会員のページが止まっている → 404 checkin_off', async () => {
    const s = await sessionOf();
    const expectOff = async () => {
      await reloadSite();
      for (const r of [await get(`/v1/checkin/store?store=${CODE_A}`), await get(`/v1/checkin?store=${CODE_A}`, s), await post('/v1/checkin', s, { store: CODE_A, csrf: 'x', pos: HERE })]) {
        expect(r.status).toBe(404);
        expect(r.body.error).toBe('checkin_off');
      }
    };
    const setSite = (sql, ...args) => db.sqlite.prepare(`UPDATE sites SET ${sql} WHERE id = ?`).run(...args, SITE);
    setSite('settings = ?', JSON.stringify(siteSettings({ ...CHECKIN, enabled: false })));
    await expectOff();
    setSite('settings = ?, checkin_token_error = ?', JSON.stringify(siteSettings()), 'token_can_read');
    await expectOff();
    setSite('checkin_token_error = NULL, checkin_token_app = ?', '31');
    await expectOff();
    setSite('checkin_token_app = ?, checkin_token_enc = NULL', '30');
    await expectOff();
    setSite('checkin_token_enc = ?', site.checkin_token_enc || 'x');
    db.sqlite.prepare('UPDATE pages SET token_error = ? WHERE id = ?').run('token_can_add', PAGE);
    await expectOff();
    expect(app.puts().length).toBe(0);
  });
  it('知らないコード・停止中の店舗・座標の無い店舗には記録できない', async () => {
    const s = await sessionOf();
    const csrf = (await open(s)).csrf;
    for (const code of [CODE_C, 'ZZZZZZZZZZZZZZZZ', '', null, { $ne: 1 }]) {
      const r = await post('/v1/checkin', s, { store: code, csrf, pos: HERE });
      expect(r.status).toBe(404);
      expect(r.body.error).toBe('store_gone');
    }
    expect(app.puts().length).toBe(0);
  });
  it('1 人が 1 時間に試せる回数を超えたら 429。量の上限の設定が無ければ開かない', async () => {
    const s = await sessionOf();
    const csrf = (await open(s)).csrf;
    for (let i = 0; i < CHECKIN_TRIES_PER_MEMBER_HOUR; i++) expect((await post('/v1/checkin', s, { store: CODE_A, csrf, pos: FAR })).status).toBe(200);
    const r = await post('/v1/checkin', s, { store: CODE_A, csrf, pos: HERE });
    expect(r.status).toBe(429);
    expect(app.puts().length).toBe(0);
    // 別の人は別に数える
    expect((await checkin(await sessionOf({ kind: 'line', id: LINE_ID }))).body.result).toBe('recorded');
    delete env.LIMIT_MEMBER_REQUESTS_PER_MIN;
    expect((await get(`/v1/checkin?store=${CODE_A}`, s)).status).toBe(503);
  });
});

describe('保管庫が書くフィールドは、メンバーに書かせない', () => {
  it('来店回数・最終来店に「編集」を付けていても、編集できる範囲に入らず、保存しても書かれない', async () => {
    const s = await sessionOf();
    const d = (await get('/v1/pages/members/records/5', s)).body;
    expect(d.editable.fields).toEqual(['氏名']);
    const r = await post('/v1/pages/members/records/5/save', s, { csrf: d.csrf, revision: d.record.revision, fields: { values: { 氏名: '新しい名前', 来店回数: '999', 最終来店店舗: '偽の店' } } });
    expect(r.status).toBe(200);
    expect(Object.keys(app.puts()[0].body.record)).toEqual(['氏名']);
    expect(app.member().来店回数.value).toBe('4');
  });
  it('自己登録の入力欄にも出さない(登録のときに回数を入れられない)', async () => {
    const token = await signSignup(env, { s: SITE, k: 'email', e: NOBODY, n: '', p: PAGE, next: '/members/', exp: Date.now() + 60000 });
    const f = await post('/v1/signup/form', undefined, { token });
    expect(f.body.codes).toEqual(['氏名']);
    await post('/v1/signup', undefined, { token, values: { 氏名: '新規', 来店回数: '50' } });
    const created = app.apps[10].records.find((r) => r.氏名.value === '新規');
    expect(created.来店回数).toBeUndefined();
  });
});

describe('入口からのログインと登録', () => {
  it('QR の画面から来た登録済みの人は、ログイン後にその画面へ戻る。未登録の人は登録へ進み、登録後に戻る', async () => {
    const pages = [await (await import('../src/db.js')).getPageById(db, PAGE)];
    const next = `/_checkin/${CODE_A}`;
    const known = await afterVerify(env, site, ctx, { ident: { kind: 'email', id: VICTIM }, method: 'email', pageIds: [PAGE], pages, next, su: true });
    expect(known.body).toMatchObject({ result: 'login', next });
    const fresh = await afterVerify(env, site, ctx, { ident: { kind: 'email', id: NOBODY }, method: 'email', pageIds: [], pages, next, su: true });
    expect(fresh.body).toMatchObject({ result: 'signup', signup: { page: 'members' }, next });
    const done = await post('/v1/signup', undefined, { token: fresh.body.signup.token, values: { 氏名: '新しい会員' } });
    expect(done.body).toMatchObject({ result: 'login', next });
    // ふつうの登録の入口は従来どおり
    const usual = await afterVerify(env, site, ctx, { ident: { kind: 'email', id: VICTIM }, method: 'email', pageIds: [PAGE], pages, next: '/members/', su: true });
    expect(usual.body.next).toBe('/?already=1');
  });
  it('LINE ログインの画面で友だち追加を促す(チェックインを使うサイトだけ・設定に従う)', async () => {
    const start = async () => new URL((await post('/v1/login/line/start', undefined, { next: `/_checkin/${CODE_A}`, su: 1 })).body.url);
    expect((await start()).searchParams.get('bot_prompt')).toBe('aggressive');
    const set = async (c) => { db.sqlite.prepare('UPDATE sites SET settings = ? WHERE id = ?').run(JSON.stringify(siteSettings(c)), SITE); await reloadSite(); };
    await set({ ...CHECKIN, friend: 'normal' });
    expect((await start()).searchParams.get('bot_prompt')).toBe('normal');
    await set({ ...CHECKIN, friend: 'none' });
    expect((await start()).searchParams.has('bot_prompt')).toBe(false);
    await set({ ...CHECKIN, enabled: false });
    expect((await start()).searchParams.has('bot_prompt')).toBe(false);
  });
});

describe('管理 API(設定画面から)', () => {
  const settingsWith = (checkin) => ({ ...site.settings, checkin });
  // 管理 API の応答は texts に入れない(設定画面には店舗の座標とコードを返してよい)。トークンが出ないことはここで確かめる
  const noSecrets = (r) => { for (const s of [TOKEN, LOG_TOKEN, WIDE_TOKEN, LINE_SECRET]) expect(r.text.includes(s)).toBe(false); return r; };

  it('トークンを登録していないページの鍵では変えられない', async () => {
    const r = await putSite({ settings: settingsWith({ ...CHECKIN, enabled: false }) }, OTHER_PAGE);
    expect(r.status).toBe(403);
    expect(r.body.error).toBe('site_admin_requires_token');
    expect((await api(worker, env, 'POST', `/api/pages/${OTHER_PAGE}/site/checkin-qr`, { key: keyOf(OTHER_PAGE), body: { store: STORE_A } })).status).toBe(403);
  });
  it('店舗のコードは保管庫が決める: 届いた値は使わず、既存の店舗は保ち、新しい店舗と「作り直す」は新しい乱数', async () => {
    const stores = [
      { id: STORE_A, name: '本店(改名)', lat: LAT, lng: LNG, radius: 300, code: 'EVILEVILEVILEVIL' },
      { id: STORE_B, name: '駅前店', lat: 35.6896, lng: 139.7006, radius: 200, code: CODE_B },
      { name: '新しい店', lat: 35.7, lng: 139.4, radius: 100, code: CODE_A },
      { id: STORE_A, name: 'ID の重複', lat: 35.7, lng: 139.4, radius: 100 },
    ];
    const r = noSecrets(await putSite({ settings: settingsWith({ ...CHECKIN, stores }), checkin: { renew: [STORE_B] } }));
    expect(r.status).toBe(200);
    const saved = checkinOf(await reloadSite()).stores;
    expect(saved[0]).toMatchObject({ id: STORE_A, name: '本店(改名)', radius: 300, code: CODE_A });
    expect(saved[1].id).toBe(STORE_B);
    expect(saved[1].code).not.toBe(CODE_B);
    for (const s of saved.slice(2)) {
      expect(s.id).toMatch(/^[a-z0-9]{12}$/);
      expect(s.id).not.toBe(STORE_A);
      expect(s.code).toMatch(/^[A-Za-z0-9_-]{16}$/);
      expect([CODE_A, CODE_B, 'EVILEVILEVILEVIL']).not.toContain(s.code);
    }
    expect(new Set(saved.map((s) => s.code)).size).toBe(4);
    expect(r.body.site.checkin.stores[0]).toEqual({ id: STORE_A, url: `https://sample.kintauros.me/_checkin/${CODE_A}` });
    expect(r.body.site.checkin.token).toMatchObject({ set: true, last4: LOG_TOKEN.slice(-4), appId: '30', error: null });
    // 古い QR(駅前店)は使えなくなる
    expect((await get(`/v1/checkin/store?store=${CODE_B}`)).status).toBe(404);
    texts.length = 0;
  });
  it('来店ログのトークン: 追加だけであることを検証してから暗号化して置く。閲覧もできるトークンは断る', async () => {
    db.sqlite.prepare('UPDATE sites SET checkin_token_enc = NULL, checkin_token_app = NULL, checkin_token_last4 = NULL WHERE id = ?').run(SITE);
    await reloadSite();
    // トークンが無いままでは有効にできない
    const none = await putSite({ settings: settingsWith(CHECKIN) });
    expect(none.status).toBe(409);
    expect(none.body.error).toBe('checkin_token_required');
    const wide = noSecrets(await putSite({ settings: settingsWith(CHECKIN), checkin: { token: WIDE_TOKEN } }));
    expect(wide.status).toBe(400);
    expect(wide.body.error).toBe('token_can_read');
    expect((await reloadSite()).checkin_token_enc).toBe(null);
    for (const t of [TOKEN, 'UnknownToken000000000000000000000000009']) expect((await putSite({ settings: settingsWith(CHECKIN), checkin: { token: t } })).status).toBe(400);
    const ok = noSecrets(await putSite({ settings: settingsWith(CHECKIN), checkin: { token: LOG_TOKEN } }));
    expect(ok.status).toBe(200);
    expect(ok.body.site.checkin.token).toMatchObject({ set: true, last4: LOG_TOKEN.slice(-4), appId: '30' });
    expect(JSON.stringify(db.rows('SELECT * FROM sites'))).not.toContain(LOG_TOKEN); // D1 には暗号化したものだけ
    expect(app.logs().length).toBe(0); // 検証でレコードを作らない
    // 登録したトークンで記録できる
    await reloadSite();
    expect((await checkin(await sessionOf())).body.result).toBe('recorded');
  });
  it('来店ログのアプリを変えたら・オフにしたら、トークンを捨てる。対応前の版の設定画面からの保存では設定を残す', async () => {
    const changed = await putSite({ settings: settingsWith({ ...CHECKIN, enabled: false, log: { ...CHECKIN.log, appId: '31' } }) });
    expect(changed.status).toBe(200);
    expect(changed.body.site.checkin.token.set).toBe(false);
    expect((await reloadSite()).checkin_token_enc).toBe(null);
    // 来店チェックインを知らない版の保存(settings.checkin が無い)
    const { checkin: _drop, ...old } = site.settings;
    const kept = await putSite({ settings: { ...old, name: '名前だけ変えた' } });
    expect(kept.status).toBe(200);
    expect(checkinOf(await reloadSite())).toMatchObject({ log: { appId: '31' }, stores: [{ id: STORE_A, code: CODE_A }, { id: STORE_B }, {}] });
    expect(site.settings.name).toBe('名前だけ変えた');
  });
  it('有効にするとき: 会員のアプリとフィールドの型を確かめる', async () => {
    const tryWith = async (patch) => (await putSite({ settings: settingsWith({ ...CHECKIN, ...patch }) })).body;
    expect(await tryWith({ page: OTHER_PAGE })).toMatchObject({ error: 'invalid_settings', details: [{ path: 'checkin.page' }] });
    expect(await tryWith({ countField: '氏名' })).toMatchObject({ error: 'invalid_settings', details: [{ path: 'checkin.countField' }] });
    expect(await tryWith({ lastAtField: '氏名' })).toMatchObject({ error: 'invalid_settings', details: [{ path: 'checkin.lastAtField' }] });
    expect(await tryWith({ lastStoreField: 'メール' })).toMatchObject({ error: 'invalid_settings', details: [{ path: 'checkin.lastStoreField' }] }); // 照合に使うフィールド
    expect(await tryWith({ lastStoreField: 'LINE' })).toMatchObject({ error: 'invalid_settings', details: [{ path: 'checkin.lastStoreField' }] });
    expect(await tryWith({ log: { ...CHECKIN.log, copy: [{ from: '無いフィールド', to: '氏名' }] } })).toMatchObject({ error: 'invalid_settings', details: [{ path: 'checkin.log.copy' }] });
    expect(await tryWith({ log: { ...CHECKIN.log, appId: '10' } })).toMatchObject({ error: 'invalid_settings' }); // 会員のアプリを来店ログにできない
    expect(await tryWith({ log: { ...CHECKIN.log, appId: '11' } })).toMatchObject({ error: 'invalid_settings' }); // ほかのマイページのアプリも
    expect(await tryWith({ log: { ...CHECKIN.log, appId: '31' } })).toMatchObject({ error: 'checkin_token_required' }); // アプリを変えるならトークンも要る
    expect((await reloadSite()).checkin_token_enc).not.toBe(null); // 断った保存では、登録済みのトークンを捨てない
    expect((await putSite({ settings: settingsWith(CHECKIN) })).status).toBe(200);
  });
  it('店舗の QR: SVG と URL を返す。知らない店舗は 404', async () => {
    const r = noSecrets(await api(worker, env, 'POST', `/api/pages/${PAGE}/site/checkin-qr`, { key: keyOf(PAGE), body: { store: STORE_A } }));
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, name: '本店', url: `https://sample.kintauros.me/_checkin/${CODE_A}` });
    expect(r.body.qr).toMatch(/^<svg/);
    expect((await api(worker, env, 'POST', `/api/pages/${PAGE}/site/checkin-qr`, { key: keyOf(PAGE), body: { store: 'nostore00000' } })).status).toBe(404);
  });
  it('毎日の再検証: 来店ログのトークンの権限が広がっていたら破棄し、チェックインを止める', async () => {
    const old = new Date(Date.now() - 25 * HOUR).toISOString();
    db.sqlite.prepare('UPDATE sites SET checkin_token_verified_at = ? WHERE id = ?').run(old, SITE);
    await runTokenRecheck(env);
    expect((await reloadSite()).checkin_token_verified_at > old).toBe(true); // 問題が無ければ検証日時を進めるだけ
    expect(app.logs().length).toBe(0);
    db.sqlite.prepare('UPDATE sites SET checkin_token_verified_at = ? WHERE id = ?').run(old, SITE);
    app.perms[LOG_TOKEN].read = true;
    await runTokenRecheck(env);
    expect(await reloadSite()).toMatchObject({ checkin_token_enc: null, checkin_token_error: 'token_can_read' });
    expect((await get(`/v1/checkin/store?store=${CODE_A}`)).status).toBe(404);
    expect(ops('checkin_token_revoked').length).toBe(1);
  });
});
