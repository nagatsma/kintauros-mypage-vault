// 異常の通知(VAULT 設計 §6.2-5・§14.5「P4b の 4 の決定」)。サイト全体の確認コードの失敗数が上限を超えたら、
//   当社(環境変数 ALERT_EMAIL)と契約者の管理者(ドメイン全体の設定の notifyEmail)にメールする。サイト自体は止めない。
//   通知はサイトごとに UTC の 1 時間に 1 回まで(usage_counters に先に数を入れてから、1 件目のときだけ送る。並列でも二重に送らない)。
//   本文に上限の値・メンバーのアドレス・確認コードを入れない。宛先はログに出さない
import { siteUrlOf } from './api.js';
import { logOp } from './db.js';
import { sendEmail } from './kit/email.js';

const hourBucket = (d = new Date()) => d.toISOString().slice(0, 13);

// この 1 時間で最初の通知なら true(数を入れてから返す)
async function firstInHour(env, site, key) {
  const row = await env.DB.prepare('INSERT INTO usage_counters (site_id, kind, key_hash, bucket, n) VALUES (?, ?, ?, ?, 1) ON CONFLICT(site_id, kind, key_hash, bucket) DO UPDATE SET n = n + 1 RETURNING n')
    .bind(site.id, 'alert', key, hourBucket()).first();
  return !!row && Number(row.n) === 1;
}

export async function alertCodeFails(env, site) {
  if (!(await firstInHour(env, site, 'code_fail'))) return;
  await logOp(env.DB, site.id, null, 'system', 'code_fail_limit', null);
  if (!env.RESEND_API_KEY) return console.log('[alert skipped] RESEND_API_KEY is not configured');
  const name = site.settings.name || site.slug;
  const url = siteUrlOf(env, site);
  const from = env.MAIL_FROM || 'KINTAUROS マイページ <noreply@kintauros.com>';
  const sends = [];
  if (env.ALERT_EMAIL) {
    const m = codeFailMail('ja', { siteName: name, url, domain: site.domain, forCompany: true });
    sends.push(sendEmail(env, { to: env.ALERT_EMAIL, subject: m.subject, text: m.text, from }, { logTo: false }));
  }
  if (site.settings.notifyEmail) {
    const m = codeFailMail(site.settings.lang || 'ja', { siteName: name, url });
    sends.push(sendEmail(env, { to: site.settings.notifyEmail, subject: m.subject, text: m.text, from }, { logTo: false }));
  }
  await Promise.all(sends);
}

export function codeFailMail(lang, { siteName, url, domain = '', forCompany = false }) {
  if (forCompany) {
    return {
      subject: `[マイページ 警報] ${siteName}: 確認コードの失敗がサイト全体の上限を超えました`,
      text: `サイト: ${siteName}\nURL: ${url}\nkintone: ${domain}\n\n直近 1 時間の確認コードの照合の失敗が、サイト全体の上限(LIMIT_CODE_FAILS_PER_SITE_HOUR)を超えました。確認コードでのログインを止めています(失敗が減れば自動で戻ります)。\n多数のアドレスにばらした総当たりの可能性があります。保管庫の D1(ops_log・rate_events)と Worker のログを確認してください。\n\n管理者の通知先が設定されていれば、契約者にも知らせています。`,
    };
  }
  const M = {
    ja: { subject: `【KINTAUROS マイページ】${siteName}: 確認コードでのログインを一時的に止めています`, text: `${siteName} のマイページ(${url})で、確認コードの入力の失敗がこの 1 時間に多数ありました。メンバーのメールアドレスを使った不正なログインの試みの可能性があるため、確認コードでのログインを一時的に止めています。\n\n・止まっているもの: メールの確認コードでのログイン(失敗が減ると 1 時間ほどで自動的に戻ります)\n・そのまま使えるもの: Google・LINE でのログイン、ログイン済みのメンバーの画面\n\nこの通知は KINTAUROS にも届いています。お手数ですが、心当たりのない場合や続く場合は KINTAUROS のお問い合わせ窓口へご連絡ください。\n\n--\nこの通知の宛先は、マイページ プラグインの設定画面「ドメイン全体」の「管理者の通知先」で変更できます。このメールは自動送信しています。返信しても届きません。` },
    en: { subject: `[KINTAUROS My Page] ${siteName}: sign-in with verification codes is temporarily stopped`, text: `On the member page of ${siteName} (${url}), there were many failed verification code entries in the last hour. Because this may be an attempt to sign in with members' email addresses without permission, sign-in with verification codes is temporarily stopped.\n\n- Stopped: sign-in with email verification codes (it resumes automatically within about an hour once the failures decrease)\n- Still available: sign-in with Google and LINE, and member pages for members who are already signed in\n\nKINTAUROS has also received this notice. If you do not recognize this or it continues, please contact KINTAUROS support.\n\n--\nYou can change the recipient of this notice in "Administrator notifications" on the "Whole domain" tab of the My Page plug-in settings. This message was sent automatically. Replies are not delivered.` },
    zh: { subject: `【KINTAUROS 我的页面】${siteName}: 已暂时停止使用验证码登录`, text: `${siteName} 的会员页面(${url})在过去 1 小时内出现了大量验证码输入失败。由于这可能是有人使用会员的邮箱地址进行非法登录的尝试，已暂时停止使用验证码登录。\n\n・已停止: 使用邮件验证码登录(失败减少后约 1 小时内会自动恢复)\n・仍可使用: 使用 Google・LINE 登录，以及已登录会员的页面\n\nKINTAUROS 也已收到此通知。如果您没有头绪或情况持续，请联系 KINTAUROS 的咨询窗口。\n\n--\n此通知的收件人可以在我的页面插件设置画面「整个域名」的「管理员通知地址」中更改。本邮件为自动发送。回复本邮件不会送达。` },
    'zh-TW': { subject: `【KINTAUROS 我的頁面】${siteName}: 已暫時停止使用驗證碼登入`, text: `${siteName} 的會員頁面(${url})在過去 1 小時內出現了大量驗證碼輸入失敗。由於這可能是有人使用會員的電子郵件地址進行非法登入的嘗試，已暫時停止使用驗證碼登入。\n\n・已停止: 使用電子郵件驗證碼登入(失敗減少後約 1 小時內會自動恢復)\n・仍可使用: 使用 Google・LINE 登入，以及已登入會員的頁面\n\nKINTAUROS 也已收到此通知。若您沒有頭緒或情況持續，請聯絡 KINTAUROS 的諮詢窗口。\n\n--\n此通知的收件人可以在我的頁面外掛程式設定畫面「整個網域」的「管理員通知地址」中變更。本郵件為自動發送。回覆本郵件不會送達。` },
  };
  return M[lang] || M.ja;
}

// 来店チェックイン: 来店回数は記録できたが、来店ログに追加できなかった(トークンの権限・フィールドの設定の変更など)。
//   管理者の通知先(ドメイン全体の設定の notifyEmail)に、サイトごとに UTC の 1 時間に 1 回まで知らせる。本文に会員・店舗・位置を入れない
export async function alertCheckinLog(env, site) {
  if (!(await firstInHour(env, site, 'checkin_log'))) return;
  if (!env.RESEND_API_KEY || !site.settings.notifyEmail) return;
  const m = checkinLogMail(site.settings.lang || 'ja', { siteName: site.settings.name || site.slug, url: siteUrlOf(env, site) });
  await sendEmail(env, { to: site.settings.notifyEmail, subject: m.subject, text: m.text, from: env.MAIL_FROM || 'KINTAUROS マイページ <noreply@kintauros.com>' }, { logTo: false });
}
export function checkinLogMail(lang, { siteName, url }) {
  const M = {
    ja: { subject: `【KINTAUROS マイページ】${siteName}: 来店ログに記録できませんでした`, text: `${siteName} のマイページ(${url})の来店チェックインで、来店回数は記録できましたが、来店ログのアプリへの追加に失敗しました。\n\n次の点をご確認ください。\n・来店ログのアプリの API トークンが有効で、「レコード追加」だけにチェックが付いていること\n・設定で選んだ来店ログのフィールドが、アプリに残っていること(フィールドコードを変えていないこと)\n・「受付キー」以外のフィールドに「値の重複を禁止する」や必須の設定が無いこと\n\n失敗が続く間、この通知は 1 時間に 1 回まで送ります。\n\n--\nこの通知の宛先は、マイページ プラグインの設定画面「ドメイン全体」の「管理者の通知先」で変更できます。このメールは自動送信しています。返信しても届きません。` },
    en: { subject: `[KINTAUROS My Page] ${siteName}: a visit could not be added to the visit log`, text: `In the visit check-in of the member page of ${siteName} (${url}), the visit count was recorded, but adding a record to the visit log app failed.\n\nPlease check the following.\n- The API token of the visit log app is valid and only "Add records" is selected\n- The visit log fields selected in the settings still exist in the app (their field codes have not been changed)\n- No field other than the receipt key prohibits duplicate values or is required\n\nWhile the failures continue, this notice is sent at most once an hour.\n\n--\nYou can change the recipient of this notice in "Administrator notifications" on the "Whole domain" tab of the My Page plug-in settings. This message was sent automatically. Replies are not delivered.` },
    zh: { subject: `【KINTAUROS 我的页面】${siteName}: 未能记录到来店日志`, text: `${siteName} 的会员页面(${url})的来店签到中，来店次数已记录，但向来店日志应用添加记录失败。\n\n请确认以下几点。\n・来店日志应用的 API 令牌有效，且只勾选了「添加记录」\n・设置中选择的来店日志字段仍保留在应用中(字段代码未被更改)\n・除「受理键」以外的字段没有设置「禁止重复值」或必填\n\n失败持续期间，此通知每小时最多发送 1 次。\n\n--\n此通知的收件人可以在我的页面插件设置画面「整个域名」的「管理员通知地址」中更改。本邮件为自动发送。回复本邮件不会送达。` },
    'zh-TW': { subject: `【KINTAUROS 我的頁面】${siteName}: 未能記錄到來店記錄`, text: `${siteName} 的會員頁面(${url})的來店簽到中，來店次數已記錄，但向來店記錄應用程式新增記錄失敗。\n\n請確認以下幾點。\n・來店記錄應用程式的 API 權杖有效，且只勾選了「新增記錄」\n・設定中選擇的來店記錄欄位仍保留在應用程式中(欄位代碼未被變更)\n・除「受理鍵」以外的欄位沒有設定「禁止重複值」或必填\n\n失敗持續期間，此通知每小時最多發送 1 次。\n\n--\n此通知的收件人可以在我的頁面外掛程式設定畫面「整個網域」的「管理員通知地址」中變更。本郵件為自動發送。回覆本郵件不會送達。` },
  };
  return M[lang] || M.ja;
}
