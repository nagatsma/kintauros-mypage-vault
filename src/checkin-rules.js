// 来店チェックインの規則(純関数)。位置の判定・時刻の丸め・特典の判定。
//   位置の判定は Arrivelet と同じ式: 店舗からの距離 <= 店舗の半径 + min(測位の誤差, 上限)。
//   位置はメンバーのスマホが申告する値なので、偽ることはできる(不正をしにくくするための確認。設計 §5)
import { CHECKIN_ACCURACY_CAP_M } from './config.js';

const fin = (v) => typeof v === 'number' && Number.isFinite(v);

// 画面側から届く位置 { lat, lng, acc }。形が違えば null(位置なしとして扱う)
export function parsePosition(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return null;
  const { lat, lng, acc } = p;
  if (!fin(lat) || !fin(lng) || !fin(acc) || Math.abs(lat) > 90 || Math.abs(lng) > 180 || acc < 0) return null;
  return { lat, lng, acc };
}

// 2 点の距離(m。球面三角法)
export function distanceM(a, b) {
  const R = 6371000;
  const rad = (d) => (d * Math.PI) / 180;
  const dLat = rad(b.lat - a.lat);
  const dLng = rad(b.lng - a.lng);
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(rad(a.lat)) * Math.cos(rad(b.lat)) * Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.asin(Math.min(1, Math.sqrt(h)));
}

// 店舗にいるか。戻り値: { near, distance }(distance は m。10m 単位に丸めたもの)
export function judgeLocation(store, pos) {
  const d = distanceM({ lat: store.lat, lng: store.lng }, pos);
  return { near: d <= store.radius + Math.min(pos.acc, CHECKIN_ACCURACY_CAP_M), distance: Math.round(d / 10) * 10 };
}

// チェックインの時刻は分までに丸める(kintone の日時フィールドは秒を持たないので、書いた値と読んだ値を分で比べる)
export const minuteIso = (ms) => new Date(Math.floor(ms / 60000) * 60000).toISOString();
export const kintoneTime = (iso) => String(iso).replace(/\.\d{3}Z$/, 'Z');
export function sameMinute(a, b) {
  const x = Date.parse(a);
  const y = Date.parse(b);
  return Number.isFinite(x) && Number.isFinite(y) && Math.floor(x / 60000) === Math.floor(y / 60000);
}

// 来店回数(会員レコードの数値フィールド)。空・不正な値は 0。スタッフが kintone で直した値はそのまま使う
export function countOf(value) {
  const n = Math.floor(Number(value));
  return Number.isFinite(n) && n > 0 ? n : 0;
}

// いまの回数で達している特典(「n 回目」が先。無ければ「n 回ごと」)。戻り値: { name, note } | null
export function rewardFor(c, count) {
  if (!(count > 0)) return null;
  const hit = c.rewards.find((r) => r.count === count);
  if (hit) return { name: hit.name, note: hit.note };
  if (c.every && count % c.every.n === 0) return { name: c.every.name, note: c.every.note };
  return null;
}
// 次の特典。戻り値: { count, remaining, name } | null
export function nextReward(c, count) {
  const cands = [];
  const r = c.rewards.find((x) => x.count > count);
  if (r) cands.push({ count: r.count, name: r.name });
  if (c.every) cands.push({ count: (Math.floor(count / c.every.n) + 1) * c.every.n, name: c.every.name });
  if (!cands.length) return null;
  const n = cands.sort((a, b) => a.count - b.count)[0];
  return { count: n.count, remaining: n.count - count, name: n.name };
}
