/**
 * The pages of Connect: GET /connect (the page the gateway
 * opens in the person's browser) and GET /connect/signin (the page the emailed link opens, the token in
 * the #fragment). Both are the same static document and ONE inline script; `data-mode` says which page.
 *
 * Why a route handler and not a React page. The page is a thin client of the JSON routes in
 * connect-signin.ts (start, link, complete, status), which only a script can call, and everything the
 * person sees is a few lines. As a route handler the CSP is exactly ours: the script is pinned by its
 * SHA-256 (page-shell.ts), there is no Next runtime, no third party, no Referer. Same pattern as the
 * recovery pages (recovery-page.ts), which need no script at all.
 *
 * Without JavaScript the person gets one clear message (the <noscript> block): the email sign-in is
 * a JSON conversation and cannot work as a plain form. The final step ("Connect") IS a plain form post.
 *
 * Every value that comes from the server or the URL (email, account name, the code) is put on the page
 * with textContent or setAttribute, NEVER as HTML: the script contains no innerHTML, outerHTML,
 * insertAdjacentHTML, document.write or eval, and a test pins that.
 *
 * The texts are in the script (the `T` table and `say`). Wording: wording-recommendation.md where it has a text
 * (items 52, 53, 57, 61, 62, 66, 87, 92, 94, 102, 103 and the name and waiting-list proposals of 4.9), drafts
 * elsewhere (listed in the work report).
 */
import { escapeHtml, shell } from './page-shell';
import { SUPPORT_SHORT, isOneCompany } from '../config';
import { emailDeliversToRecipient } from '../email';
import type { NextResponse } from 'next/server';

/** The script. Plain ES2017 in one string: no backtick and no dollar-brace inside (String.raw). */
export const CONNECT_SCRIPT = String.raw`(function () {
  'use strict';
  var app = document.getElementById('app');
  var MODE = app.getAttribute('data-mode');
  var query = new URLSearchParams(location.search);
  var gateway = { port: query.get('port'), state: query.get('state'), code_challenge: query.get('code_challenge') };
  var polling = null;
  /* true once a start in THIS page load was answered ok: a status of "none" after it means the browser dropped the cookie */
  var startedHere = false;

  /* ---- texts ---- */
  var T = {
    title: 'Connect this computer to your Suveren account',
    fromGateway: 'This page opens from your gateway. Press Connect on the gateway page.',
    emailLead: 'Enter your email address. We send you a link. Open the link in this browser.',
    emailLabel: 'Email address',
    send: 'Send the link',
    sentTitle: 'We sent you a link',
    sentLink: 'Open the link in this browser. This page goes on by itself. The link works for 10 minutes.',
    sentCode: 'Or type the 6-digit code from the email.',
    codeLabel: 'Code from the email',
    codeButton: 'Continue',
    spam: 'Nothing there? Look in your spam folder.',
    other: 'Use another email address',
    nameTitle: 'What is your name?',
    nameHint: 'This is how you appear in Suveren.',
    nameLabel: 'Your name',
    inviteLabel: 'Invite code',
    inviteHint: 'Leave it empty if you have none. Then you go on the waiting list.',
    waitTitle: 'You are not invited yet',
    activeTitle: 'Your account is now active', // approved 2026-11-30
    activeBody: 'Send a new code to sign in.', // approved 2026-11-30
    activeGateway: 'Press Connect on the gateway page to sign in.', // approved 2026-11-30
    sendNew: 'Send a new code', // approved 2026-11-30
    linkTitle: 'Sign in to connect your computer',
    linkLead: 'Press the button to go on.',
    signIn: 'Sign in',
    otherDeviceTitle: 'Type this code on your computer',
    otherDeviceBody: 'You opened the link in another browser or on another device. Go back to the window where you started to connect, and type this code there. Only type it where you started. Never tell it to anyone.',
    askTitle: 'Connect this computer to your account?',
    askBody: 'Your gateway on this computer then belongs to this account. Press Connect only if you just pressed Connect in your own gateway.',
    askPort: 'The gateway that asked is on port ',
    connect: 'Connect',
    doneTitle: 'Done',
    done: 'Done. You can close this tab and go back to the gateway.',
    failTitle: 'This did not work',
    again: 'Start again',
    start: 'Starting...',
    cookieLost: 'This browser did not keep your sign-in. Go back to the browser where you pressed Connect.', // approved 2026-12-30
    noNetwork: 'Cannot reach ' + location.hostname + '. Check your internet connection and try again.'
  };

  /* ---- every refusal code of connect-signin.ts and connect.ts, in plain words ---- */
  function wait(sec) {
    var n = Number(sec);
    if (!isFinite(n) || n <= 0) return 'a little while';
    if (n <= 90) return 'a minute';
    if (n < 5400) return Math.ceil(n / 60) + ' minutes';
    return Math.ceil(n / 3600) + ' hours';
  }
  function say(e, step) {
    var code = e && e.code;
    switch (code) {
      case 'MALFORMED':
        if (step === 'start' && e.message && /^email/.test(e.message)) return 'That does not look like an email address. Check it and try again.';
        if (step === 'name') return 'The name or the invite code does not work. Check them and try again.';
        return 'This did not work. Start again from the gateway page.';
      case 'CROSS_SITE': return 'Request refused. Open the gateway page in your own browser and try again.';
      case 'RATE_LIMITED':
        /* at the start step it means: no email was sent (per-address or per-caller limit; says nothing about an account) */
        if (step === 'start') return 'We could not send another email right now. Try again in ' + wait(e.retry_after) + '.'; // approved 2026-11-30
        return 'Too many tries. Try again in ' + wait(e.retry_after) + '.';
      case 'MAIL_NOT_SENT': return 'We could not send the email. Nothing changed. Try again later.';
      case 'LINK_INVALID': return 'This link no longer works. Start again from the gateway page.';
      case 'LINK_EXPIRED': return 'This link has run out. It works for 10 minutes. Start again from the gateway page.';
      case 'REQUEST_USED': return 'This sign-in was already used. Start again from the gateway page.';
      case 'REQUEST_EXPIRED': return 'This sign-in took too long and has run out. Start again from the gateway page.';
      case 'BROWSER_MISMATCH': return 'You started in another browser. Use the window where you started, or start again from the gateway page.';
      case 'NO_REQUEST': return 'No sign-in was started in this browser. Press Connect on the gateway page.';
      case 'CODE_INVALID': return 'That code is not right. ' + (typeof e.attempts_left === 'number' ? (e.attempts_left === 1 ? 'You have 1 try left.' : 'You have ' + e.attempts_left + ' tries left.') : 'Try again.');
      case 'CODE_ATTEMPTS_EXCEEDED': return 'Too many wrong codes. Use the link in the email, or start again from the gateway page.';
      case 'REGISTRATION_CLOSED': return 'This server does not create new accounts. Nothing was created.';
      case 'REGISTRATION_DECLINED': return 'This email address cannot get an account here.';
      case 'INVITE_INVALID': return 'This invite code does not work. Check it, or leave it empty to go on the waiting list.';
      case 'ACCOUNT_SUSPENDED': return 'This account is suspended. Contact ${SUPPORT_SHORT}.';
      case 'CONNECT_SIGNIN_REQUIRED': return 'Your sign-in has run out. Start again from the gateway page.';
      case 'CSRF_INVALID': return 'This did not work. Nothing changed. Start again from the gateway page.';
      default: return 'This did not work. Nothing was changed. Try again.';
    }
  }

  /* ---- DOM helpers: text only, never HTML ---- */
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) el.setAttribute(k, attrs[k]);
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined || c === false) continue;
      el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }
  function show(children, focusHeading) {
    stopPolling();
    while (app.firstChild) app.removeChild(app.firstChild);
    var card = h('div', { class: 'card' });
    for (var i = 0; i < children.length; i++) if (children[i]) card.appendChild(children[i]);
    app.appendChild(card);
    /* the Connect step puts focus on the heading: Enter must not press Connect by reflex */
    var first = focusHeading ? card.querySelector('h1') : card.querySelector('input, button');
    if (first) first.focus();
  }
  function note(kind, text) { return h('p', { class: kind, role: kind === 'err' ? 'alert' : 'status' }, text); }
  function field(id, label, attrs, hint) {
    var input = h('input', Object.assign({ id: id, name: id }, attrs));
    return { box: h('div', { class: 'field' }, h('label', { for: id }, label), input, hint ? h('p', { class: 'hint' }, hint) : null), input: input };
  }
  function stopPolling() { if (polling) { clearInterval(polling); polling = null; } }

  /* ---- the JSON routes ---- */
  function post(path, body) {
    return fetch(path, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', referrerPolicy: 'same-origin',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().then(function (j) { return { ok: r.ok, status: r.status, json: j }; }, function () { return { ok: false, status: r.status, json: null }; });
    });
  }
  function errorOf(res) {
    var list = res && res.json && res.json.errors;
    return (list && list[0]) || { code: 'UNKNOWN' };
  }

  /* ---- views ---- */
  function viewMessage(title, text, kind, retry) {
    show([h('h1', null, title), note(kind || 'err', text), retry ? h('button', { type: 'button', id: 'again' }, T.again) : null]);
    var b = document.getElementById('again');
    if (b) b.addEventListener('click', function () { viewEmail(''); });
  }
  function gatewayOk() {
    return /^\d{4,5}$/.test(gateway.port || '') && /^[A-Za-z0-9_-]{16,128}$/.test(gateway.state || '') && /^[A-Za-z0-9_-]{43}$/.test(gateway.code_challenge || '');
  }
  function canRetry() { return MODE === 'connect' && gatewayOk(); }

  function viewEmail(prefill, error) {
    if (!gatewayOk()) { viewMessage(T.title, T.fromGateway, 'ok', false); return; }
    var f = field('email', T.emailLabel, { type: 'email', autocomplete: 'email', required: 'required', maxlength: '254', value: prefill || '' });
    var btn = h('button', { type: 'submit' }, T.send);
    var form = h('form', { novalidate: 'novalidate' }, f.box, btn);
    show([h('h1', null, T.title), h('p', null, T.emailLead), error ? note('err', error) : null, form]);
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      btn.disabled = true;
      post('/api/connect/signin/start', { email: f.input.value, port: gateway.port, state: gateway.state, code_challenge: gateway.code_challenge }).then(function (res) {
        if (res.ok) { startedHere = true; loadStatus(); return; }
        viewEmail(f.input.value, say(errorOf(res), 'start'));
      }, function () { viewEmail(f.input.value, T.noNetwork); });
    });
  }

  function viewWaiting(s, error) {
    var f = field('code', T.codeLabel, { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '6', pattern: '[0-9]{6}' });
    var btn = h('button', { type: 'submit' }, T.codeButton);
    var form = h('form', { novalidate: 'novalidate' }, f.box, btn);
    var other = h('button', { type: 'button', id: 'other' }, T.other);
    show([
      h('h1', null, T.sentTitle),
      h('p', null, 'We wrote to ', h('strong', null, s.email), '.'),
      h('p', null, T.sentLink),
      h('p', null, T.sentCode),
      error ? note('err', error) : null,
      form,
      h('p', { class: 'hint' }, T.spam),
      canRetry() ? other : null
    ]);
    if (canRetry()) other.addEventListener('click', function () { viewEmail(''); });
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var code = f.input.value.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(code)) { viewWaiting(s, 'Type the 6 digits from the email.'); return; }
      btn.disabled = true;
      complete({ code: code }, s.email, function (msg) { viewWaiting(s, msg); });
    });
    polling = setInterval(function () { poll(s); }, 3000);
  }

  /* the request this page shows, so the server answers about IT (not an earlier Connect in this browser) */
  function myRequest() { return MODE === 'connect' && gatewayOk() ? { port: gateway.port, state: gateway.state, code_challenge: gateway.code_challenge } : {}; }

  function poll(was) {
    post('/api/connect/signin/status', myRequest()).then(function (res) {
      if (!res.ok || !res.json) return;
      var j = res.json;
      if (j.stage === 'signed_in') viewAsk(j);
      else if (j.stage === 'again') viewAgain(j);
      else if (j.stage === 'done') viewMessage(T.doneTitle, T.done, 'ok', false);
      else if (j.stage === 'waitlisted') viewWaitlisted(j);
      else if (j.stage === 'none') {
        if (canRetry()) viewEmail('', 'This sign-in has run out. Enter your email address to start again.');
        else viewMessage(T.title, say({ code: 'REQUEST_EXPIRED' }), 'err', false);
      }
    }, function () { /* the next poll tries again; nothing on the page claims more than it knows */ });
  }

  function loadStatus() {
    post('/api/connect/signin/status', myRequest()).then(function (res) {
      if (!res.ok || !res.json) { viewMessage(T.failTitle, say(errorOf(res)), 'err', canRetry()); return; }
      var j = res.json;
      if (j.stage === 'waiting') viewWaiting(j);
      else if (j.stage === 'signed_in') viewAsk(j);
      else if (j.stage === 'again') viewAgain(j);
      else if (j.stage === 'done') viewMessage(T.doneTitle, T.done, 'ok', false);
      else if (j.stage === 'waitlisted') viewWaitlisted(j);
      /* started in this page load and the server sees no request from this browser: its cookie was not kept; say so, never a silent reset */
      else if (j.stage === 'none' && startedHere) viewEmail('', T.cookieLost);
      else viewEmail('');
    }, function () { viewMessage(T.failTitle, T.noNetwork, 'err', false); });
  }

  /* the name (and the invite code), asked once, after the click, for an address with no account yet */
  function viewName(retrySend, email, error, keep) {
    var name = field('name', T.nameLabel, { type: 'text', autocomplete: 'name', required: 'required', maxlength: '80', value: (keep && keep.name) || '' }, T.nameHint);
    var invite = field('invite', T.inviteLabel, { type: 'text', autocomplete: 'off', maxlength: '64', value: (keep && keep.invite) || '' }, T.inviteHint);
    var btn = h('button', { type: 'submit' }, T.codeButton);
    var form = h('form', { novalidate: 'novalidate' }, name.box, invite.box, btn);
    show([h('h1', null, T.nameTitle), error ? note('err', error) : null, form]);
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var n = name.input.value.trim();
      var keepNow = { name: name.input.value, invite: invite.input.value };
      if (!n) { viewName(retrySend, email, 'Type your name.', keepNow); return; }
      if (n.length > 80) { viewName(retrySend, email, 'Use at most 80 characters.', keepNow); return; }
      btn.disabled = true;
      retrySend({ name: n, invite_code: invite.input.value.trim() || undefined }, function (msg) { viewName(retrySend, email, msg, keepNow); });
    });
  }

  function viewWaitlist(email) {
    show([
      h('h1', null, T.waitTitle),
      email
        ? h('p', null, 'Your address ', h('strong', null, email), ' is on the waiting list. We will write to you when you can connect.')
        : h('p', null, 'Your address is on the waiting list. We will write to you when you can connect.')
    ]);
    /* the request that ended here is over; the page only watches whether the account became active (an admin approved it) */
    if (canRetry()) polling = setInterval(pollWaitlist, 5000);
  }
  function pollWaitlist() {
    post('/api/connect/signin/status', myRequest()).then(function (res) {
      if (!res.ok || !res.json) return;
      var j = res.json;
      if (j.stage === 'waitlisted' && !j.active) return; /* still waiting: the page stays as it is */
      if (j.stage === 'none') { stopPolling(); return; } /* the old request ran out: a reload starts fresh */
      if (j.stage === 'waitlisted') viewWaitlisted(j);
      else if (j.stage === 'signed_in') viewAsk(j);
      else if (j.stage === 'again') viewAgain(j);
      else if (j.stage === 'done') viewMessage(T.doneTitle, T.done, 'ok', false);
    }, function () { /* the next poll tries again */ });
  }

  /* this browser's sign-in ended on the waiting list (status "waitlisted"): never wait on that request again */
  function viewWaitlisted(j) {
    if (!j.active) { viewWaitlist(j.email); return; }
    if (!canRetry()) { viewMessage(T.activeTitle, T.activeGateway, 'ok', false); return; }
    var btn = h('button', { type: 'button' }, T.sendNew);
    show([h('h1', null, T.activeTitle), h('p', null, h('strong', null, j.email)), h('p', null, T.activeBody), btn]);
    btn.addEventListener('click', function () {
      btn.disabled = true;
      post('/api/connect/signin/start', { email: j.email, port: gateway.port, state: gateway.state, code_challenge: gateway.code_challenge }).then(function (res) {
        if (res.ok) { startedHere = true; loadStatus(); return; }
        viewEmail(j.email, say(errorOf(res), 'start'));
      }, function () { viewEmail(j.email, T.noNetwork); });
    });
  }

  /* the form that connects: a plain post, no script needed to send it */
  function viewAsk(j) {
    var acct = j.account || {};
    var form = h('form', { method: 'post', action: '/api/connect/authorize' });
    ['port', 'state', 'code_challenge', 'csrf'].forEach(function (k) { form.appendChild(h('input', { type: 'hidden', name: k, value: String(j[k]) })); });
    form.appendChild(h('button', { type: 'submit' }, T.connect));
    show([
      h('h1', { tabindex: '-1' }, T.askTitle),
      h('p', null, h('strong', null, acct.name || ''), ' (' + (acct.email || '') + ')'),
      h('p', null, T.askPort, h('strong', null, String(j.port)), '.'),
      h('p', null, T.askBody),
      form
    ], true);
  }

  /* still signed in for Connect, and the gateway asked again (a new request): one click. The button first binds the
     sign-in to THIS request (/continue, with the session's token), then sends the same plain Connect form. */
  function viewAgain(j) {
    var acct = j.account || {};
    var btn = h('button', { type: 'button' }, T.connect);
    show([
      h('h1', { tabindex: '-1' }, T.askTitle),
      h('p', null, h('strong', null, acct.name || ''), ' (' + (acct.email || '') + ')'),
      h('p', null, T.askPort, h('strong', null, String(gateway.port)), '.'),
      h('p', null, T.askBody),
      btn
    ], true);
    btn.addEventListener('click', function () {
      btn.disabled = true;
      post('/api/connect/signin/continue', { port: gateway.port, state: gateway.state, code_challenge: gateway.code_challenge, csrf: j.csrf }).then(function (res) {
        if (!res.ok || !res.json || !res.json.signed_in) { viewMessage(T.failTitle, say(errorOf(res)), 'err', canRetry()); return; }
        var form = h('form', { method: 'post', action: '/api/connect/authorize' });
        ['port', 'state', 'code_challenge', 'csrf'].forEach(function (k) { form.appendChild(h('input', { type: 'hidden', name: k, value: String(res.json[k]) })); });
        document.body.appendChild(form);
        form.submit();
      }, function () { viewMessage(T.failTitle, T.noNetwork, 'err', false); btn.disabled = false; });
    });
  }

  /* ---- complete: by the link token or by the code; one place for every outcome ---- */
  var lastBody = null;
  function complete(body, email, onFixable) {
    lastBody = body;
    var send = function (extra, onFix) {
      var b = Object.assign({}, lastBody, extra || {});
      post('/api/connect/signin/complete', b).then(function (res) {
        if (res.ok && res.json && res.json.signed_in) { viewAsk(res.json); return; }
        var e = errorOf(res);
        if (e.code === 'NAME_REQUIRED') { viewName(function (more, fix) { send(more, fix); }, email, null, null); return; }
        if (e.code === 'INVITE_INVALID' || (e.code === 'MALFORMED' && extra)) { (onFix || onFixable)(say(e, 'name')); return; }
        if (e.code === 'APPROVAL_REQUIRED' || e.code === 'WAITLISTED') { viewWaitlist(email); return; }
        if (e.code === 'CODE_INVALID') { onFixable(say(e)); return; }
        if (e.code === 'RATE_LIMITED' && body.code) { onFixable(say(e)); return; }
        viewMessage(T.failTitle, say(e), 'err', canRetry());
      }, function () { (onFix || onFixable)(T.noNetwork); });
    };
    send(null, null);
  }

  /* ---- the page the emailed link opens: /connect/signin#t=<token> ---- */
  function runLink() {
    var m = /(?:^|[#&])t=([A-Za-z0-9_-]{20,128})/.exec(location.hash);
    if (!m) { viewMessage(T.failTitle, say({ code: 'LINK_INVALID' }), 'err', false); return; }
    var token = m[1];
    post('/api/connect/signin/link', { token: token }).then(function (res) {
      if (!res.ok || !res.json) { viewMessage(T.failTitle, say(errorOf(res)), 'err', false); return; }
      if (!res.json.bound) {
        show([h('h1', null, T.otherDeviceTitle), h('p', { class: 'code' }, String(res.json.code)), h('p', null, T.otherDeviceBody)]);
        return;
      }
      /* who is signing in: the status of THIS browser's request names the address, if it is still open */
      post('/api/connect/signin/status', {}).then(function (st) {
        var email = st.ok && st.json && st.json.stage === 'waiting' ? st.json.email : '';
        var btn = h('button', { type: 'button' }, T.signIn);
        show([h('h1', null, T.linkTitle), email ? h('p', null, 'Sign in as ', h('strong', null, email), '.') : null, h('p', null, T.linkLead), btn]);
        btn.addEventListener('click', function () {
          btn.disabled = true;
          complete({ token: token }, email, function (msg) { viewMessage(T.failTitle, msg, 'err', false); });
        });
      }, function () { viewMessage(T.failTitle, T.noNetwork, 'err', false); });
    }, function () { viewMessage(T.failTitle, T.noNetwork, 'err', false); });
  }

  if (MODE === 'signin') runLink(); else loadStatus();
})();
`;

/**
 * Self-hosted: the code field also takes the one-time code the administrator made (lib/member-signin-code.ts). The
 * page then says so (texts approved by the owner, 2026-12-11). suveren.ai gets CONNECT_SCRIPT unchanged, byte for byte. Each pair replaces one exact text of
 * CONNECT_SCRIPT; a text that is not found exactly once throws when the page is built, so a later edit of the script
 * cannot silently drop a replacement (a test renders every variant).
 */
const SELF_HOSTED_WITH_EMAIL: [string, string][] = [
  ["sentCode: 'Or type the 6-digit code from the email.'",
    "sentCode: 'Or type the 6-digit code from the email, or the sign-in code from your administrator.'"],
  ["codeLabel: 'Code from the email'", "codeLabel: 'Code from the email or from your administrator'"],
  ["return 'Too many wrong codes. Use the link in the email, or start again from the gateway page.';",
    "return 'Too many wrong codes. Use the link in the email, or ask your administrator for a new code.';"],
];
/** No email on this server (EMAIL_TRANSPORT none or console): the administrator's code is the only way. */
const SELF_HOSTED_NO_EMAIL: [string, string][] = [
  ["emailLead: 'Enter your email address. We send you a link. Open the link in this browser.'",
    "emailLead: 'Enter your email address. Then type the sign-in code your administrator gave you.'"],
  ["send: 'Send the link'", "send: 'Continue'"],
  ["sentTitle: 'We sent you a link'", "sentTitle: 'Type your sign-in code'"],
  ["sentLink: 'Open the link in this browser. This page goes on by itself. The link works for 10 minutes.'",
    "sentLink: 'Your administrator gives you this 6-digit code. It works once.'"],
  ["sentCode: 'Or type the 6-digit code from the email.'", "sentCode: 'Type it below within 10 minutes.'"],
  ["codeLabel: 'Code from the email'", "codeLabel: 'Sign-in code'"],
  ["spam: 'Nothing there? Look in your spam folder.'", "spam: 'No code? Ask your administrator for one.'"],
  ["h('p', null, 'We wrote to ', h('strong', null, s.email), '.'),",
    "h('p', null, 'You sign in as ', h('strong', null, s.email), '.'),"],
  ["'Type the 6 digits from the email.'", "'Type the 6 digits of the code.'"],
  ["return 'Too many wrong codes. Use the link in the email, or start again from the gateway page.';",
    "return 'Too many wrong codes. Ask your administrator for a new code.';"],
];

export function withTexts(script: string, pairs: [string, string][]): string {
  let out = script;
  for (const [from, to] of pairs) {
    if (out.split(from).length !== 2) throw new Error(`connect page: text not found exactly once: ${from}`);
    out = out.replace(from, () => to);
  }
  return out;
}

let selfHostedScripts: { email: string; noEmail: string } | null = null;

/** The page script for this server: CONNECT_SCRIPT on suveren.ai; the self-hosted wording otherwise. */
export function connectScript(): string {
  if (!isOneCompany) return CONNECT_SCRIPT;
  selfHostedScripts ??= {
    email: withTexts(CONNECT_SCRIPT, SELF_HOSTED_WITH_EMAIL),
    noEmail: withTexts(CONNECT_SCRIPT, SELF_HOSTED_NO_EMAIL),
  };
  return emailDeliversToRecipient() ? selfHostedScripts.email : selfHostedScripts.noEmail;
}

const NOSCRIPT = `<noscript><div class="card"><h1>Connect this computer to your Suveren account</h1><p class="err">This page needs JavaScript to sign you in by email. Turn JavaScript on for this site, then reload the page. Nothing changed.</p></div></noscript>`;

/** `mode`: 'connect' is the page the gateway opens; 'signin' is the page the mailed link opens. */
export function connectPage(mode: 'connect' | 'signin'): NextResponse {
  return shell(`<div id="app" data-mode="${escapeHtml(mode)}"></div>${NOSCRIPT}`, {
    tab: mode === 'connect' ? 'Connect this computer' : 'Sign in to connect',
    script: connectScript(),
  });
}

/** A browser form post says it wants a page; a script or a gateway does not. */
export function wantsHtml(request: Request): boolean {
  return (request.headers.get('accept') ?? '').toLowerCase().includes('text/html');
}

const REFUSAL_TEXT: Record<string, string> = {
  CROSS_SITE: 'Request refused. Open the gateway page in your own browser and try again.',
  CSRF_INVALID: 'This did not work. Nothing changed. Start again from the gateway page.',
  CONNECT_SIGNIN_REQUIRED: 'Your sign-in has run out. Start again from the gateway page.',
};

/** The page for a refusal of POST /api/connect/authorize that comes before the redirect point (a browser, not a gateway). */
export function connectRefusalPage(status: number, code: string): NextResponse {
  const text = REFUSAL_TEXT[code] ?? 'This did not work. Nothing was changed. Start again from the gateway page.';
  return shell(`<div class="card"><h1>This did not work</h1><p class="err" role="alert">${escapeHtml(text)}</p></div>`, {
    status,
    tab: 'Connect this computer',
    headers: { 'X-Connect-Error': /^[A-Z][A-Z0-9_]{1,63}$/.test(code) ? code : 'ERROR' },
  });
}
