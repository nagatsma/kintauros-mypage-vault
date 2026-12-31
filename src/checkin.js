// 来店チェックイン(メンバー向け。/v1/checkin。設計は kintauros-plugins の docs/MYPAGE-CHECKIN-DESIGN-2026-12.md §4)。
// 店舗の QR をメンバー本人が読み、「チェックインする」を押すと、保管庫が
//   会員のアプリの本人のレコードの来店回数を +1 し(閲覧+編集のトークン)、来店ログのアプリに 1 件追加する(追加だけのトークン)。
// 画面側(mypage-worker)は乗っ取られている前提で信頼しない。権限の根拠はセッションと、ここで行う照合だけ:
//   1. 書く相手は、セッションの本人を保管庫が照合して見つけたレコードだけ(画面側からレコード番号を受け取らない)
//   2. 書く値(回数・日時・店舗名)は保管庫が決める(画面側から受け取らない)。店舗は、いまの設定にある店舗コードだけ
//   3. 位置は画面側の申告なので目安(不正をしにくくするための確認)。判定にだけ使い、座標は D1・ログ・kintone のどこにも残さない
//   4. 同じ会員・同じ店舗の再チェックインは、1 つの SQL で確保してから書く(2 回押し・並列の呼び出しで 2 回数えない)
//   5. 確保の前は何も書かない。会員レコードの更新がはっきり失敗したら確保を戻し、結果が分からなければ確保を残す(二重に数えない側に倒す)
// 応答に緯度・経度・半径・店舗コードの一覧・トークンを含めない
import { CHECKIN_CSRF_TTL_MS, CHECKIN_MEMBER_RECORDS_MAX, CHECKIN_PENDING_GRACE_MS, CHECKIN_PUT_TRIES, CHECKIN_STORE_CODE_RE, CHECKIN_TRIES_PER_MEMBER_HOUR } from './config.js';
import { alertCheckinLog } from './alert.js';
import { countOf, judgeLocation, kintoneTime, minuteIso, nextReward, parsePosition, rewardFor, sameMinute } from './checkin-rules.js';
import { INFO, decryptSecret, hmacHex, sign, verify } from './crypto.js';
import { finishCheckinHold, getCheckinHold, getPageById, logOp, releaseCheckinHold, reserveCheckinHold, takeOverCheckinHold } from './db.js';
import { identHash } from './ident.js';
import { classifyPageError, kintoneFor, pageToken } from './kintone.js';
import { identMatches, matchSpec, membershipQuery, pageAcceptsIdent, recordQuery } from './match.js';
import { signupCapable, usablePage } from './member-auth.js';
import { overLimit } from './quota.js';
import { checkinLogPage, checkinOf, checkinTokenReady } from './settings.js';
import { timingSafeEqual } from './util.js';

const out = (status, body) => ({ status, body });
const fail = (status, error, extra = {}) => out(status, { ok: false, error, ...extra });
const HOUR = 60 * 60 * 1000;
const GEO_ERRORS = new Set(['denied', 'timeout', 'unavailable', 'unsupported']);
// 来店ログの「位置の確認」に書く文字(サイトの言語)
const GEO_LABEL = { ja: ['確認済み', '未確認'], en: ['Verified', 'Not verified'], zh: ['已确认', '未确认'], 'zh-TW': ['已確認', '未確認'] };
const cell = (record, code) => (record && code && record[code] ? record[code].value : undefined);

// 使える状態か: 有効・会員のアプリのページが使える・来店ログのトークンが検証済み。戻り値: { c, page } | { error }
async function openCheckin(env, site) {
  const c = checkinOf(site);
  if (!c.enabled || !checkinTokenReady(site, c)) return { error: fail(404, 'checkin_off') };
  const page = c.page ? await getPageById(env.DB, c.page) : null;
  if (!page || page.site_id !== site.id || !usablePage(page) || page.settings.member.table) return { error: fail(404, 'checkin_off') };
  return { c, page };
}
// 店舗コード(QR に入る値)から店舗を引く。作り直した後の古いコード・停止中の店舗は無い扱い
function storeOf(c, code) {
  const text = typeof code === 'string' ? code : '';
  if (!CHECKIN_STORE_CODE_RE.test(text)) return null;
  const s = c.stores.find((x) => x.code && timingSafeEqual(x.code, text));
  return s && !s.stopped && s.lat !== null && s.lng !== null ? s : null;
}

// 本人のレコードを会員のアプリで照合する(条件は保管庫が組み立て、取得後に再照合)。recordId を渡すと、その 1 件を本人の条件で取り直す。
//   複数あれば、レコード番号のいちばん小さいものに記録する。戻り値: { k, token, record, dup } | { none: true } | { error }
async function loadMember(env, site, page, c, ident, recordId = null) {
  if (!pageAcceptsIdent(page, ident)) return { none: true }; // LINE 連携 ID のフィールドが無いページに LINE で来た
  const token = await pageToken(env, page).catch(() => null);
  if (!token) return { error: fail(503, 'token') };
  const k = kintoneFor(env, site, page);
  const spec = matchSpec(page, ident);
  const fields = [...new Set(['$id', '$revision', spec.field, c.countField, c.lastAtField, c.lastStoreField, ...c.log.copy.map((x) => x.from)])].filter(Boolean);
  const query = recordId ? recordQuery(page, ident, recordId) : membershipQuery(page, ident).replace(/ limit 1$/, ` order by $id asc limit ${CHECKIN_MEMBER_RECORDS_MAX}`);
  const r = await k.getRecords(site.domain, page.app_id, token, { query, fields });
  if (!r.ok) return { error: fail(503, classifyPageError(r)) };
  const hits = identMatches(r.records, page, ident)
    .filter((x) => x.$id && /^\d{1,12}$/.test(String(x.$id.value)) && x.$revision && (!recordId || String(x.$id.value) === String(recordId)))
    .sort((a, b) => Number(a.$id.value) - Number(b.$id.value));
  return hits.length ? { k, token, record: hits[0], dup: hits.length } : { none: true };
}

// 再チェックインの制限の単位: 会員(ページとレコード番号の HMAC)と店舗
const holdKey = async (env, site, page, record, store) => ({ siteId: site.id, memberHash: await hmacHex(env, `checkin:${page.id}:${record.$id.value}`, INFO.hash), store: store.id });
// 来店ログの受付キー(重複禁止のフィールドに書く)。同じ来店の書き直しは同じ値になる
const receiptKey = async (env, key, at) => (await hmacHex(env, `checkin-key:${key.siteId}:${key.memberHash}:${key.store}:${at}`, INFO.hash)).slice(0, 32);

const csrfOf = (env, site, sid, store) => sign(env, { s: site.id, sid, st: store.id, exp: Date.now() + CHECKIN_CSRF_TTL_MS }, INFO.checkin);
async function csrfOk(env, text, site, sid, store) {
  const t = typeof text === 'string' ? await verify(env, text, INFO.checkin) : null;
  return !!t && t.s === site.id && t.sid === sid && t.st === store.id && t.exp > Date.now();
}

// 画面に出すもの: 回数・チェックインの時刻・次に記録できる時刻・達している特典・次の特典
const summary = (c, store, count, at) => ({ count, at, nextAt: new Date(Date.parse(at) + c.cooldownHours * HOUR).toISOString(), reward: rewardFor(c, count), next: nextReward(c, count) });

// 来店ログに 1 件追加する(追加だけのトークン)。失敗しても来店回数は記録済みなので、操作ログに残して管理者に知らせる(1 時間に 1 回まで)。戻り値: 書けたか
async function writeLog(env, ctx, site, c, { record, store, at, count, geo, distance, key, recovering = false }) {
  const f = c.log.fields;
  const labels = GEO_LABEL[site.settings.lang] || GEO_LABEL.ja;
  const reward = rewardFor(c, count);
  const rec = {
    [f.at]: { value: kintoneTime(at) },
    [f.store]: { value: store.name },
    [f.member]: { value: String(record.$id.value) },
    [f.count]: { value: String(count) },
    [f.key]: { value: await receiptKey(env, key, at) },
  };
  if (f.reward) rec[f.reward] = { value: reward ? reward.name : '' };
  if (f.geo) rec[f.geo] = { value: geo === 'ok' ? labels[0] : labels[1] };
  if (f.distance && geo === 'ok' && Number.isFinite(distance)) rec[f.distance] = { value: String(distance) };
  // 写すフィールド(契約者が選んだ会員のアプリのフィールド。文字にできる値だけ)
  for (const cp of c.log.copy) {
    const v = cell(record, cp.from);
    const text = Array.isArray(v) ? (v.every((x) => typeof x === 'string') ? v.join(', ') : null) : v === null || v === undefined ? '' : typeof v === 'object' ? null : String(v);
    if (text !== null) rec[cp.to] = { value: text.slice(0, 1000) };
  }
  let r;
  try {
    const token = await decryptSecret(env, site.dek_wrapped, site.checkin_token_enc);
    r = token ? await kintoneFor(env, site, checkinLogPage(c)).postRecord(site.domain, c.log.appId, token, rec) : { ok: false, status: 0, code: 'NO_TOKEN' };
  } catch (err) {
    console.error(`[checkin log ${site.id}] ${err.message}`);
    r = { ok: false, status: 0, code: 'ERROR' };
  }
  if (r.ok) return true;
  // 止まった処理の書き直しで検証エラーになるのは、前の処理の追加が届いていた(受付キーの重複)とみなす
  if (recovering && r.status === 400 && r.code === 'CB_VA01') return true;
  await logOp(env.DB, site.id, c.page, 'system', 'checkin_log_failed', { status: r.status || 0, code: r.code || null });
  ctx.waitUntil(alertCheckinLog(env, site).catch((e) => console.error(`[alert checkin] ${e.message}`)));
  return false;
}

// 制限の時間の中にある印が「記録済み」か。書き込み中のままでも、会員レコードの最終来店日時が印の時刻と同じ(店舗も同じ)なら、更新は届いている。
//   その印が止まった処理のもの(古い)なら、記録済みにして来店ログを書く(受け取れた 1 つだけ。進行中の処理の邪魔をしない)。
//   戻り値: チェックインの時刻 | null(まだ記録されていない)
async function settled(env, ctx, site, c, { key, hold, record, store, now }) {
  if (hold.state === 'done') return hold.at;
  if (!sameMinute(cell(record, c.lastAtField), hold.at) || cell(record, c.lastStoreField) !== store.name) return null;
  const got = await finishCheckinHold(env.DB, { ...key, at: hold.at, staleBefore: new Date(now - CHECKIN_PENDING_GRACE_MS).toISOString() });
  if (got) {
    await writeLog(env, ctx, site, c, { record, store, at: hold.at, count: countOf(cell(record, c.countField)), geo: got.geo, distance: got.distance, key, recovering: true });
    await logOp(env.DB, site.id, c.page, 'member', 'checkin_recovered', { st: store.id });
  }
  return hold.at;
}

// kintone に届く前に断られた・kintone がはっきり断った(4xx)なら、書かれていない。時間切れ・通信の失敗・5xx は書かれたか分からない
const notWritten = (r) => r.code === 'KINTAUROS_BUSY' || (r.status >= 400 && r.status < 500);

// ---- GET /v1/checkin/store?store=  入口の画面用(セッションなし)。店舗名と、入口に出すログイン方法だけ ----
export async function checkinStore(env, site, code) {
  const o = await openCheckin(env, site);
  if (o.error) return o.error;
  const store = storeOf(o.c, code);
  if (!store) return fail(404, 'store_gone');
  return out(200, { ok: true, store: { name: store.name }, entry: o.c.entry, notice: o.c.notice });
}

// ---- GET /v1/checkin?store=  チェックインの画面用 ----
//   state: 'ready'(記録できる。count・next・needLocation・csrf)| 'recorded'(制限の時間の中。count・at・nextAt・reward・next)| 'not_member'(本人のレコードが無い。signup)
//   ready・recorded には page(会員のページの slug。登録情報へのリンク用)も返す
//   特典は「記録済み」のときだけ返す(次の来店の前に QR を読み直して、前回の特典の画面を出せないように)
export async function getCheckin(env, ctx, site, v, code) {
  const o = await openCheckin(env, site);
  if (o.error) return o.error;
  const { c, page } = o;
  const store = storeOf(c, code);
  if (!store) return fail(404, 'store_gone');
  const mem = await loadMember(env, site, page, c, v.ident);
  if (mem.error) return mem.error;
  const base = { ok: true, store: { name: store.name }, notice: c.notice };
  if (mem.none) return out(200, { ...base, state: 'not_member', signup: signupCapable(page, v.ident) });
  base.page = page.slug; // 「登録情報を確認・変更する」のリンク先(本人が入れる会員のページ)
  const key = await holdKey(env, site, page, mem.record, store);
  const now = Date.now();
  const count = countOf(cell(mem.record, c.countField));
  const hold = await getCheckinHold(env.DB, key);
  const at = hold && Date.parse(hold.at) > now - c.cooldownHours * HOUR ? await settled(env, ctx, site, c, { key, hold, record: mem.record, store, now }) : null;
  if (at) return out(200, { ...base, state: 'recorded', ...summary(c, store, count, at) });
  return out(200, { ...base, state: 'ready', count, next: nextReward(c, count), needLocation: c.noLocation !== 'record', csrf: await csrfOf(env, site, v.session.sid, store) });
}

// ---- POST /v1/checkin { store, csrf, pos: { lat, lng, acc } | geoError }  記録 ----
//   result: 'recorded' | 'cooldown'(制限の時間の中。前回の記録を返す)| 'far'(店舗から離れている)| 'no_location'(位置を確認できない)| 'not_member'
//   エラー: 403 csrf / 404 store_gone・checkin_off / 409 in_progress・conflict / 429 rate_limited / 502 save / 503 unknown(記録できたか分からない。もう一度開くと確かめる)
export async function postCheckin(env, ctx, site, v, body) {
  const o = await openCheckin(env, site);
  if (o.error) return o.error;
  const { c, page } = o;
  const store = storeOf(c, body.store);
  if (!store) return fail(404, 'store_gone');
  if (!(await csrfOk(env, body.csrf, site, v.session.sid, store))) return fail(403, 'csrf');
  const mh = await identHash(env, v.ident);
  if (await overLimit(env, site, 'checkin', mh, HOUR, CHECKIN_TRIES_PER_MEMBER_HOUR)) return fail(429, 'rate_limited');
  const m = mh.slice(0, 16);
  const mem = await loadMember(env, site, page, c, v.ident);
  if (mem.error) return mem.error;
  const base = { ok: true, store: { name: store.name } };
  if (mem.none) return out(200, { ...base, result: 'not_member', signup: signupCapable(page, v.ident) });

  // 位置の判定(座標はここで使うだけ)
  const pos = parsePosition(body.pos);
  let geo = 'none';
  let distance = null;
  if (pos) {
    const j = judgeLocation(store, pos);
    if (!j.near) {
      ctx.waitUntil(logOp(env.DB, site.id, page.id, 'member', 'checkin_far', { m, st: store.id }));
      return out(200, { ...base, result: 'far' });
    }
    geo = 'ok';
    distance = j.distance;
  } else if (c.noLocation !== 'record') {
    ctx.waitUntil(logOp(env.DB, site.id, page.id, 'member', 'checkin_no_location', { m, st: store.id, e: GEO_ERRORS.has(body.geoError) ? body.geoError : null }));
    return out(200, { ...base, result: 'no_location' });
  }

  // 再チェックインの確保(ここより前は何も書いていない)
  const now = Date.now();
  const at = minuteIso(now);
  let record = mem.record;
  const key = await holdKey(env, site, page, record, store);
  const held = await reserveCheckinHold(env.DB, { ...key, at, cutoff: new Date(now - c.cooldownHours * HOUR).toISOString(), geo, distance });
  if (!held) {
    const hold = await getCheckinHold(env.DB, key);
    if (!hold) return fail(409, 'in_progress');
    const done = await settled(env, ctx, site, c, { key, hold, record, store, now });
    if (done) return out(200, { ...base, result: 'cooldown', ...summary(c, store, countOf(cell(record, c.countField)), done) });
    // 書き込み中のまま、会員レコードには届いていない: 進行中の処理なら待ってもらい、止まった処理のものなら引き継いでやり直す
    const took = await takeOverCheckinHold(env.DB, { ...key, oldAt: hold.at, at, staleBefore: new Date(now - CHECKIN_PENDING_GRACE_MS).toISOString(), geo, distance });
    if (!took) return fail(409, 'in_progress');
  }

  // 会員レコードの更新(revision つき。ほかの更新と衝突したら取り直してやり直す)
  let put = { ok: false, conflict: true };
  let count = 0;
  for (let i = 0; i < CHECKIN_PUT_TRIES; i++) {
    count = countOf(cell(record, c.countField)) + 1;
    put = await mem.k.putRecord(site.domain, page.app_id, mem.token, {
      id: String(record.$id.value),
      revision: String(record.$revision.value),
      record: { [c.countField]: { value: String(count) }, [c.lastAtField]: { value: kintoneTime(at) }, [c.lastStoreField]: { value: store.name } },
    });
    if (put.ok || !put.conflict) break;
    const again = await loadMember(env, site, page, c, v.ident, String(record.$id.value));
    if (!again.record) break;
    record = again.record;
  }
  if (!put.ok) {
    if (put.conflict || notWritten(put)) {
      await releaseCheckinHold(env.DB, { ...key, at });
      ctx.waitUntil(logOp(env.DB, site.id, page.id, 'member', 'checkin_failed', { m, st: store.id, code: put.code || null, conflict: !!put.conflict }));
      return put.conflict ? fail(409, 'conflict') : fail(502, 'save', { kind: classifyPageError(put) });
    }
    ctx.waitUntil(logOp(env.DB, site.id, page.id, 'member', 'checkin_unknown', { m, st: store.id, status: put.status || 0 }));
    return fail(503, 'unknown');
  }

  // 記録済みにして、来店ログを書く(印を受け取れた 1 つだけ)
  const got = await finishCheckinHold(env.DB, { ...key, at });
  const logged = got ? await writeLog(env, ctx, site, c, { record, store, at, count, geo, distance, key }) : true;
  ctx.waitUntil(logOp(env.DB, site.id, page.id, 'member', 'checkin', { m, st: store.id, geo, log: logged, ...(mem.dup > 1 ? { dup: mem.dup } : {}) }));
  return out(200, { ...base, result: 'recorded', ...summary(c, store, count, at) });
}
