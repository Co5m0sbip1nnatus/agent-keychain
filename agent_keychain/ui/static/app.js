/* Agent Keychain local UI. All log and key text reaches the page through
   textContent (never innerHTML): hosts and labels in the audit log are chosen
   by whatever the agent called, so they are untrusted. */
(function () {
  'use strict';

  var TOKEN_KEY = 'agent-keychain-ui-token';
  var token = '';
  var m = /(?:^|[#&])t=([^&]+)/.exec(location.hash);
  try {
    if (m) {
      token = decodeURIComponent(m[1]);
      sessionStorage.setItem(TOKEN_KEY, token);
      history.replaceState(null, '', location.pathname);
    } else {
      token = sessionStorage.getItem(TOKEN_KEY) || '';
    }
  } catch (e) { if (m) { token = decodeURIComponent(m[1]); } }

  var state = {
    tab: 'keys', info: null, keys: [], sel: null, panel: 'detail', confirm: null,
    events: [], summary: { week: 0, blocked: 0, hosts: 0, callers: 0 },
    monKey: '', blockedOnly: false, ev: null, addError: '', busy: false, fatal: '',
    waiting: ''   // what a Touch ID prompt is currently being answered for
  };
  var main = document.getElementById('main');

  function h(tag, props) {
    var el = document.createElement(tag), i, k;
    props = props || {};
    for (k in props) {
      if (!Object.prototype.hasOwnProperty.call(props, k) || props[k] == null) { continue; }
      if (k === 'class') { el.className = props[k]; }
      else if (k === 'text') { el.textContent = props[k]; }
      else if (k.slice(0, 2) === 'on') { el.addEventListener(k.slice(2), props[k]); }
      else if (props[k] === true) { el.setAttribute(k, ''); }
      else if (props[k] !== false) { el.setAttribute(k, String(props[k])); }
    }
    for (i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null || c === false) { continue; }
      el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }

  function api(method, path, body) {
    var opts = { method: method, headers: { 'X-AK-Token': token }, cache: 'no-store' };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) {
          var err = new Error(data.error || ('Request failed (' + res.status + ')'));
          err.status = res.status;
          throw err;
        }
        return data;
      });
    });
  }

  // An approved change the helper has not finished applying: say so, show
  // what the helper reports, and claim neither success nor failure.
  function stillApplying(d) {
    if (!d || !d.pending) { return false; }
    state.busy = false; state.waiting = ''; state.confirm = null;
    toast(d.message || 'Approved; still being applied.');
    refresh();
    return true;
  }

  var toastTimer = null;
  function toast(msg) {
    var el = document.getElementById('toast');
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.hidden = true; }, 2400);
  }

  function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }

  function ago(seconds) {
    if (!seconds) { return 'Never'; }
    var d = Math.max(0, Date.now() / 1000 - seconds);
    if (d < 60) { return 'Just now'; }
    if (d < 3600) { return Math.floor(d / 60) + ' min ago'; }
    if (d < 86400) { return plural(Math.floor(d / 3600), 'hour') + ' ago'; }
    return plural(Math.floor(d / 86400), 'day') + ' ago';
  }

  function when(iso) {
    var t = new Date(iso);
    if (isNaN(t.getTime())) { return iso || ''; }
    // Fixed locales: the labels are English, so a system-locale time ("오후 08:19") would mix languages.
    var hm = t.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
    var today = new Date(); today.setHours(0, 0, 0, 0);
    var day = new Date(t); day.setHours(0, 0, 0, 0);
    var diff = Math.round((today - day) / 86400000);
    if (diff === 0) { return 'Today ' + hm; }
    if (diff === 1) { return 'Yesterday ' + hm; }
    return t.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) + ', ' + hm;
  }

  var WHY = {
    'host not in allowed domains': 'The destination is not one of this key’s allowed domains, so the key was not sent.',
    'no allowed domains': 'This key has no allowed domains, so it cannot be sent anywhere.',
    'method not in scope': 'This key is limited to other HTTP methods.',
    'path not in scope': 'This key is limited to other URL paths.',
    'awaiting approval': 'This key needs your approval and none was open at the time.',
    'rate limit exceeded': 'The key was used more often than its rate limit allows.',
    'credential disabled': 'The key was disabled at the time.',
    'credential not found': 'No key with this name exists.',
    'non-https url': 'Keys are only sent over HTTPS.',
    'audit log not writable': 'The request could not be logged, so it was refused.'
  };
  function why(e) {
    if (e.decision !== 'blocked') {
      return e.reason && e.reason !== 'ok'
        ? 'The request passed every check and the key was attached, but the call itself failed.'
        : 'The request passed every check and the key was attached.';
    }
    var r = e.reason || '';
    if (WHY[r]) { return WHY[r]; }
    if (r.indexOf('secret in request') === 0) { return 'The request itself contained what looks like another secret.'; }
    if (r.indexOf('redirect blocked') === 0) { return 'The server tried to redirect the request elsewhere; redirects are never followed with a key attached.'; }
    return 'The request was refused by policy.';
  }
  function outcome(e) {
    if (e.decision === 'blocked') { return e.reason || 'Blocked'; }
    if (e.status != null) { return 'Status ' + e.status; }
    return e.reason || 'Allowed';
  }
  function evId(e) { return [e.ts, e.credential, e.host, e.method, e.decision, e.reason].join('|'); }

  function selected() {
    var i;
    for (i = 0; i < state.keys.length; i++) { if (state.keys[i].name === state.sel) { return state.keys[i]; } }
    return null;
  }
  function readOnly() { return !!(state.info && state.info.read_only); }
  function touchId() { return (state.info && state.info.touch_id) || { supported: false, enabled: false, reason: '' }; }
  function pending() { return (state.info && state.info.pending) || []; }

  // ---- data -------------------------------------------------------------
  function loadKeys() {
    return api('GET', '/api/keys').then(function (d) {
      state.keys = d.keys;
      if (state.sel && !selected()) { state.sel = null; }
    });
  }
  function loadState() {
    return api('GET', '/api/state').then(function (info) { state.info = info; });
  }
  function loadEvents() {
    var q = '?limit=300' + (state.monKey ? '&credential=' + encodeURIComponent(state.monKey) : '') +
            (state.blockedOnly ? '&blocked=1' : '');
    return api('GET', '/api/events' + q).then(function (d) { state.events = d.events; state.summary = d.summary; });
  }
  var lastShown = '';
  function renderIfChanged() {
    // A background refresh that changed nothing must not rebuild the page:
    // that would drop keyboard focus and hover every few seconds.
    var sig = JSON.stringify([state.keys, state.events, state.summary, touchId(), pending(), state.waiting]);
    if (sig === lastShown && main.firstChild) { return; }
    lastShown = sig;
    render();
  }
  function refresh() {
    return Promise.all([loadState(), loadKeys(), loadEvents()]).then(function () {
      if (state.fatal) { state.fatal = ''; lastShown = ''; }
      renderIfChanged();
    }, function (err) {
      state.signedOut = err.status === 401;
      state.fatal = err.status === 401
        ? 'This window is not signed in. Start the app again with: agent-keychain ui'
        : 'Agent Keychain is not answering. Start it again with: agent-keychain ui';
      render();
    });
  }

  // ---- actions ----------------------------------------------------------
  function fail(err) { state.busy = false; toast(err.message); render(); }

  // In helper mode a change that gives access (adding a key, switching one
  // back on, deleting, loosening approval) is answered by the system's Touch
  // ID / password prompt; the request waits for it. `approving()` says whether
  // that applies, `ask()` shows what the prompt is for.
  function approving() { return touchId().supported; }
  function ask(what) {
    state.busy = true;
    state.waiting = approving() ? 'Confirm with Touch ID or your Mac password to ' + what + '.' : '';
    render();
  }
  function done() { state.busy = false; state.waiting = ''; }
  // 428 = approval is not set up on this Mac yet: set it up, then repeat.
  function needsSetup(err, retry) {
    if (err.status !== 428) { return false; }
    done();
    setUpThen(retry);
    return true;
  }

  function setDisabled(key, disabled) {
    if (disabled) { state.busy = true; } else { ask('switch ' + key.name + ' back on'); }
    api('PUT', '/api/keys/' + encodeURIComponent(key.name) + '/disabled', { disabled: disabled })
      .then(function (d) { if (stillApplying(d)) { return; } done(); toast(key.name + (disabled ? ' disabled' : ' enabled')); return refresh(); },
        function (err) {
          if (needsSetup(err, function () { setDisabled(key, disabled); })) { return; }
          done(); fail(err); refresh();
        });
  }
  var MODE_TEXT = { 'off': 'Not required', 'window': 'Your approval, once per 30 minutes', 'per-request': 'Your approval for every request' };

  // Making a key stricter applies at once. Making it looser is answered by the
  // system's Touch ID prompt, which this request waits for.
  function setApproval(key, mode) {
    var looser = { 'off': 0, 'window': 1, 'per-request': 2 }[mode] < { 'off': 0, 'window': 1, 'per-request': 2 }[key.approval_mode];
    state.busy = true;
    state.waiting = looser ? 'Confirm with Touch ID or your Mac password to change ' + key.name + '.' : '';
    render();
    api('PUT', '/api/keys/' + encodeURIComponent(key.name) + '/approval', { mode: mode }).then(function (d) {
      if (stillApplying(d)) { return; }
      state.busy = false; state.waiting = '';
      toast(key.name + ': ' + MODE_TEXT[mode].toLowerCase());
      return refresh();
    }, function (err) {
      if (needsSetup(err, function () { setApproval(key, mode); })) { return; }
      state.waiting = ''; fail(err); refresh();
    });
  }
  // First use: set up Touch ID approval for this Mac (macOS asks for the
  // administrator password once), then apply what was asked for.
  function setUpThen(next) {
    state.busy = true;
    state.waiting = 'Enter your administrator password to set up approval on this Mac.';
    render();
    api('POST', '/api/touch-id/enable').then(function (d) {
      state.busy = false; state.waiting = '';
      state.info.touch_id = d.touch_id;
      if (d.touch_id.enabled) { next(); } else { toast(d.touch_id.reason || 'Approval was not set up'); render(); }
    }, function (err) { state.waiting = ''; fail(err); });
  }
  function decide(item, approve) {
    state.busy = true;
    state.waiting = approve ? 'Confirm with Touch ID or your Mac password.' : '';
    render();
    api('POST', '/api/approvals/' + encodeURIComponent(item.id) + '/' + (approve ? 'approve' : 'deny')).then(function () {
      state.busy = false; state.waiting = '';
      toast(approve ? 'Approved' : 'Denied');
      return refresh();
    }, function (err) { state.waiting = ''; fail(err); refresh(); });
  }

  function deleteKey(key) {
    if (state.confirm !== key.name) { state.confirm = key.name; render(); return; }
    ask('delete ' + key.name);
    api('DELETE', '/api/keys/' + encodeURIComponent(key.name))
      .then(function (d) { if (stillApplying(d)) { return; } done(); state.confirm = null; state.sel = null; toast(key.name + ' deleted'); return refresh(); },
        function (err) {
          if (needsSetup(err, function () { deleteKey(key); })) { return; }
          done(); state.confirm = null; fail(err); refresh();
        });
  }
  function addKey(form) {
    var domains = form.domains.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
    var body = { name: form.name.value.trim(), service_type: form.service.value.trim().toLowerCase(),
                 secret: form.secret.value, allowed_domains: domains };
    state.busy = true;
    var note = document.getElementById('add-wait');
    if (note) { note.hidden = !approving(); }
    api('POST', '/api/keys', body).then(function (d) {
      form.secret.value = '';
      if (d.pending) { state.addError = ''; state.panel = 'detail'; stillApplying(d); return; }
      state.busy = false; state.addError = ''; state.panel = 'detail'; state.sel = d.key.name;
      toast(d.key.name + ' added');
      return refresh();
    }, function (err) {
      if (note) { note.hidden = true; }
      if (err.status === 428) {
        // set approval up (administrator password, once), then submit the same form again
        state.busy = false;
        api('POST', '/api/touch-id/enable').then(function (d) {
          state.info.touch_id = d.touch_id;
          if (d.touch_id.enabled) { addKey(form); return; }
          throw new Error(d.touch_id.reason || 'Approval was not set up');
        }).catch(function (e) {
          state.addError = e.message;
          var p2 = document.getElementById('add-error');
          if (p2) { p2.textContent = e.message; p2.hidden = false; }
          var b2 = document.getElementById('add-submit');
          if (b2) { b2.disabled = false; }
        });
        return;
      }
      state.busy = false; state.addError = err.message;
      var p = document.getElementById('add-error');
      if (p) { p.textContent = err.message; p.hidden = false; }
      var b = document.getElementById('add-submit');
      if (b) { b.disabled = false; }
    });
  }

  // ---- views ------------------------------------------------------------
  function kv(label, value, mono) {
    return h('div', { class: 'kv' }, h('span', { text: label }),
             h('span', { class: (mono ? 'mono ' : '') + 'wrap', text: value }));
  }
  function emptyBlock(title, body) {
    return h('div', { class: 'empty' }, h('strong', { text: title }), h('span', { class: 'muted', text: body }));
  }
  function list(values, none) { return values && values.length ? values.join(', ') : none; }
  function domainsText(k) {
    if (k.allowed_domains.indexOf('*') !== -1) { return 'Any host'; }
    return list(k.allowed_domains, 'None, blocked everywhere');
  }

  function keyRow(k) {
    var on = state.panel === 'detail' && state.sel === k.name;
    return h('tr', { class: on ? 'on' : null },
      h('td', {}, h('button', { class: 'row-btn mono', 'aria-pressed': on ? 'true' : 'false', text: k.name,
        onclick: function () { state.sel = k.name; state.panel = 'detail'; state.confirm = null; render(); } })),
      h('td', { text: k.service_type }),
      h('td', { class: 'mono muted wrap', text: domainsText(k) }),
      h('td', { class: 'right num', text: String(k.week) }),
      h('td', { class: 'muted', text: ago(k.last_used) }),
      h('td', {}, h('span', { class: 'status' }, h('span', { class: 'dot' + (k.disabled ? '' : ' ok'), 'aria-hidden': 'true' }),
        k.disabled ? 'Disabled' : 'Active')));
  }

  function keyPanel(k) {
    var ro = readOnly();
    return h('aside', { class: 'panel', 'aria-label': 'Key settings' },
      h('div', { class: 'panel-head' },
        h('div', {}, h('h2', { class: 'mono wrap', text: k.name }),
          h('span', { class: 'muted', text: k.service_type + ' · ' + k.auth_type })),
        h('button', { class: 'icon-btn', 'aria-label': 'Close settings', text: '×',
          onclick: function () { state.panel = null; state.confirm = null; render(); } })),
      h('div', { class: 'group' },
        h('span', { class: 'label', text: 'Usage, 7 days' }),
        h('div', { class: 'figures' },
          h('div', { class: 'figure' }, h('b', { text: String(k.week) }), h('span', { text: 'requests' })),
          h('div', { class: 'figure' }, h('b', { class: k.blocked ? 'is-bad' : null, text: String(k.blocked) }),
            h('span', { text: 'blocked' })))),
      h('div', { class: 'group' },
        h('span', { class: 'label', text: 'Access' }),
        kv('Secret', 'Stored, never shown'),
        kv('Domains', domainsText(k), true),
        kv('Methods', list(k.allowed_methods, 'Any')),
        kv('Paths', list(k.allowed_paths, 'Any'), k.allowed_paths.length > 0),
        kv('Rate limit', k.rate_limit_per_min ? k.rate_limit_per_min + ' per minute' : 'Unlimited'),
        kv('Approval', MODE_TEXT[k.approval_mode] || 'Not required'),
        kv('Last used', ago(k.last_used))),
      h('div', { class: 'group' },
        h('span', { class: 'label', text: 'Controls' }),
        h('div', { class: 'switch-row' },
          h('span', { id: 'lbl-off', text: 'Disable this key' }),
          h('button', { class: 'switch', role: 'switch', 'aria-checked': k.disabled ? 'true' : 'false',
            'aria-labelledby': 'lbl-off', disabled: ro,
            onclick: function () { setDisabled(k, !k.disabled); } })),
        approvalControls(k)),
      ro ? h('p', { class: 'note', text: state.info.read_only_reason }) : null,
      h('div', { class: 'panel-foot' },
        h('button', { class: 'btn', text: 'View Activity', onclick: function () {
          state.tab = 'mon'; state.monKey = k.name; state.blockedOnly = false; state.ev = null; loadEvents().then(render, fail); render();
        } }),
        h('button', { class: 'btn danger', disabled: ro,
          text: state.confirm === k.name ? 'Click Again to Delete' : 'Delete Key',
          onclick: function () { deleteKey(k); } })));
  }

  // Per key: does using it need a fingerprint, and how often.
  function approvalControls(k) {
    var t = touchId(), on = k.approval_mode !== 'off';
    var locked = state.busy || !t.supported;          // not set up yet is fine: the first click sets it up
    function change(mode) {
      if (t.enabled) { setApproval(k, mode); } else { setUpThen(function () { setApproval(k, mode); }); }
    }
    function seg(label, mode) {
      return h('button', { text: label, 'aria-pressed': k.approval_mode === mode ? 'true' : 'false', disabled: locked,
        onclick: function () { if (k.approval_mode !== mode) { change(mode); } } });
    }
    var parts = [
      h('div', { class: 'switch-row gap-top' },
        h('span', { id: 'lbl-touch', text: 'Require my approval to use' }),
        h('button', { class: 'switch', role: 'switch', 'aria-checked': on ? 'true' : 'false',
          'aria-labelledby': 'lbl-touch', disabled: locked,
          onclick: function () { change(on ? 'off' : 'per-request'); } }))
    ];
    if (on) {
      parts.push(h('div', { class: 'seg gap-top', role: 'group', 'aria-label': 'How often' },
        seg('Every request', 'per-request'), seg('Every 30 minutes', 'window')));
    }
    if (!t.enabled && t.reason) { parts.push(h('p', { class: 'note gap-top', text: t.reason })); }
    else if (on) { parts.push(h('p', { class: 'note gap-top', text: 'Requests with this key wait until you approve them here with Touch ID or your Mac password. Turning this off asks for the same.' })); }
    var box = h('div', {});
    parts.forEach(function (p) { box.appendChild(p); });
    return box;
  }

  // Approvals an agent (or a change) is waiting on. The text is the helper's
  // own description of exactly what a fingerprint would approve.
  function pendingBar() {
    var items = pending();
    if (!items.length && !state.waiting) { return null; }
    var bar = h('div', { class: 'pending', role: 'region', 'aria-label': 'Waiting for approval' });
    if (state.waiting) { bar.appendChild(h('div', { class: 'pending-item' }, h('span', { class: 'grow', text: state.waiting }))); }
    items.forEach(function (item) {
      bar.appendChild(h('div', { class: 'pending-item' },
        h('div', { class: 'grow pending-text' },
          h('strong', { text: (item.credential || 'A key') + ' is waiting for approval' }),
          h('span', { class: 'mono muted wrap', text: item.summary })),
        h('button', { class: 'btn', text: 'Deny', disabled: state.busy, onclick: function () { decide(item, false); } }),
        h('button', { class: 'btn primary', text: 'Approve', disabled: state.busy || !touchId().supported,
          title: touchId().enabled ? null : touchId().reason,
          onclick: function () {
            if (touchId().enabled) { decide(item, true); } else { setUpThen(function () { decide(item, true); }); }
          } })));
    });
    return bar;
  }

  function addPanel() {
    var form = h('form', { class: 'panel form', 'aria-label': 'Add key', autocomplete: 'off',
      onsubmit: function (ev) {
        ev.preventDefault();
        document.getElementById('add-submit').disabled = true;
        addKey(form.elements);
      } },
      h('h2', { text: 'New key' }),
      h('label', {}, 'Name', h('input', { class: 'field mono', name: 'name', type: 'text', required: true,
        placeholder: 'github-personal', spellcheck: 'false' })),
      h('label', {}, 'Service', h('input', { class: 'field', name: 'service', type: 'text', required: true,
        placeholder: 'github', list: 'services', spellcheck: 'false' })),
      h('datalist', { id: 'services' },
        h('option', { value: 'github' }), h('option', { value: 'openai' }), h('option', { value: 'anthropic' }),
        h('option', { value: 'aws' }), h('option', { value: 'stripe' })),
      h('label', {}, 'Secret', h('input', { class: 'field', name: 'secret', type: 'password', required: true,
        placeholder: 'Paste once', autocomplete: 'new-password' })),
      h('label', {}, 'Allowed domain', h('input', { class: 'field mono', name: 'domains', type: 'text',
        placeholder: 'Filled in for known services', spellcheck: 'false' })),
      h('p', { class: 'note', text: 'The secret goes straight to the vault and is never shown again. A key can only be sent to its allowed domains.' }),
      h('p', { class: 'note', id: 'add-wait', hidden: true, text: 'Confirm with Touch ID or your Mac password to add this key. The first time, macOS asks for your administrator password.' }),
      h('p', { class: 'error', id: 'add-error', hidden: !state.addError, text: state.addError }),
      h('div', { class: 'panel-foot end' },
        h('button', { class: 'btn', type: 'button', text: 'Cancel',
          onclick: function () { state.panel = null; state.addError = ''; render(); } }),
        h('button', { class: 'btn primary', type: 'submit', id: 'add-submit', text: 'Add Key' })));
    return form;
  }

  function keysView() {
    var ro = readOnly(), k = selected();
    var side = state.panel === 'add' ? addPanel() : (state.panel === 'detail' && k ? keyPanel(k) : null);
    return h('div', { class: 'split' },
      h('section', { class: 'list' },
        h('div', { class: 'bar' },
          h('h1', { text: 'Keys' }),
          h('span', { class: 'muted grow', text: plural(state.keys.length, 'key') }),
          h('button', { class: 'btn primary', text: 'Add Key', disabled: ro, title: ro ? state.info.read_only_reason : null,
            onclick: function () { state.panel = 'add'; state.addError = ''; state.confirm = null; render(); } })),
        state.keys.length ? h('div', { class: 'scroll-x' },
          h('table', { class: 'keys-table' },
            h('thead', {}, h('tr', {},
              h('th', { scope: 'col', text: 'Name' }), h('th', { scope: 'col', text: 'Service' }),
              h('th', { scope: 'col', text: 'Allowed domains' }), h('th', { scope: 'col', class: 'right', text: '7 days' }),
              h('th', { scope: 'col', text: 'Last used' }), h('th', { scope: 'col', text: 'Status' }))),
            h('tbody', {}, state.keys.map(keyRow).reduce(function (f, r) { f.appendChild(r); return f; },
              document.createDocumentFragment()))))
          : emptyBlock('No keys yet', 'Add a key to keep it out of your agent’s reach.')),
      side);
  }

  function eventRow(e) {
    var bad = e.decision === 'blocked', on = state.ev === evId(e);
    return h('tr', { class: on ? 'on' : null },
      h('td', {}, h('button', { class: 'row-btn muted nowrap num', 'aria-pressed': on ? 'true' : 'false', text: when(e.ts),
        onclick: function () { state.ev = evId(e); render(); } })),
      h('td', { class: 'mono wrap', text: e.credential }),
      h('td', { class: 'mono wrap', text: e.host }),
      h('td', { class: 'mono', text: e.method }),
      h('td', {}, h('span', { class: 'status' + (bad ? ' is-bad' : '') },
        h('span', { class: 'dot ' + (bad ? 'bad' : 'plain'), 'aria-hidden': 'true' }), bad ? 'Blocked' : 'Allowed')),
      h('td', { class: 'mono muted wrap', text: e.actor || '—' }));
  }

  function eventPanel(e) {
    var bad = e.decision === 'blocked';
    return h('aside', { class: 'panel', 'aria-label': 'Request detail' },
      h('div', { class: 'panel-head' },
        h('div', {}, h('h2', { class: bad ? 'is-bad' : null, text: bad ? 'Blocked' : 'Allowed' }),
          h('span', { class: 'muted', text: why(e) })),
        h('button', { class: 'icon-btn', 'aria-label': 'Close detail', text: '×',
          onclick: function () { state.ev = null; render(); } })),
      h('div', { class: 'group' },
        kv('Time', when(e.ts)), kv('Key', e.credential, true), kv('Destination', e.host, true),
        kv('Method', e.method, true), kv('Outcome', outcome(e)), kv('Caller', e.actor || 'Not reported', !!e.actor)),
      h('p', { class: 'note', text: 'Caller is what the process reported about itself, not a verified identity. Secret values, full URLs and request bodies are never logged.' }),
      h('div', { class: 'panel-foot' },
        h('button', { class: 'btn', text: 'Open Key', onclick: function () {
          state.tab = 'keys'; state.sel = e.credential; state.panel = 'detail'; render();
        } })));
  }

  function monView() {
    var s = state.summary, i, ev = null;
    for (i = 0; i < state.events.length; i++) { if (evId(state.events[i]) === state.ev) { ev = state.events[i]; break; } }
    var select = h('select', { class: 'field', 'aria-label': 'Key',
      onchange: function () { state.monKey = select.value; state.ev = null; loadEvents().then(render, fail); } },
      h('option', { value: '', text: 'All keys' }));
    state.keys.forEach(function (k) { select.appendChild(h('option', { value: k.name, text: k.name })); });
    if (state.monKey && !selectHas(select, state.monKey)) { select.appendChild(h('option', { value: state.monKey, text: state.monKey })); }
    select.value = state.monKey;
    function seg(label, blocked) {
      return h('button', { 'aria-pressed': state.blockedOnly === blocked ? 'true' : 'false', text: label,
        onclick: function () { state.blockedOnly = blocked; state.ev = null; loadEvents().then(render, fail); } });
    }
    var rows = document.createDocumentFragment();
    state.events.forEach(function (e) { rows.appendChild(eventRow(e)); });
    return h('div', { class: 'split' },
      h('section', { class: 'list' },
        h('div', { class: 'bar' },
          h('h1', { class: 'grow', text: 'Monitoring' }), select,
          h('div', { class: 'seg', role: 'group', 'aria-label': 'Result filter' }, seg('All', false), seg('Blocked', true))),
        h('div', { class: 'stats' },
          h('div', { class: 'stat' }, h('span', { text: 'Requests, 7 days' }), h('b', { text: String(s.week) })),
          h('div', { class: 'stat' }, h('span', { text: 'Blocked' }), h('b', { class: s.blocked ? 'is-bad' : null, text: String(s.blocked) })),
          h('div', { class: 'stat' }, h('span', { text: 'Destinations' }), h('b', { text: String(s.hosts) })),
          h('div', { class: 'stat' }, h('span', { text: 'Callers' }), h('b', { text: String(s.callers) }))),
        state.events.length ? h('div', { class: 'scroll-x' },
          h('table', { class: 'events-table' },
            h('thead', {}, h('tr', {},
              h('th', { scope: 'col', text: 'Time' }), h('th', { scope: 'col', text: 'Key' }),
              h('th', { scope: 'col', text: 'Destination' }), h('th', { scope: 'col', text: 'Method' }),
              h('th', { scope: 'col', text: 'Result' }), h('th', { scope: 'col', text: 'Caller' }))),
            h('tbody', {}, rows)))
          : emptyBlock('Nothing to show', state.blockedOnly || state.monKey ? 'No activity matches this filter.' : 'Requests made with your keys will appear here.')),
      ev ? eventPanel(ev) : null);
  }
  function selectHas(select, value) {
    var i;
    for (i = 0; i < select.options.length; i++) { if (select.options[i].value === value) { return true; } }
    return false;
  }

  function render() {
    document.getElementById('tab-keys').setAttribute('aria-pressed', state.tab === 'keys' ? 'true' : 'false');
    document.getElementById('tab-mon').setAttribute('aria-pressed', state.tab === 'mon' ? 'true' : 'false');
    document.getElementById('count-keys').textContent = state.fatal ? '' : String(state.keys.length);
    var blocked = state.keys.reduce(function (n, k) { return n + k.blocked; }, 0);
    document.getElementById('count-blocked').textContent = blocked ? String(blocked) : '';
    var foot = document.getElementById('side-foot');
    foot.textContent = '';
    if (state.info) {
      foot.appendChild(document.createTextNode(state.info.backend + ' · Local only'));
      foot.appendChild(h('br'));
      foot.appendChild(document.createTextNode((state.info.read_only ? 'Read-only · ' : '') + 'v' + state.info.version));
    }
    main.textContent = '';
    if (state.fatal) { main.appendChild(emptyBlock('Not connected', state.fatal)); return; }
    var bar = pendingBar();
    if (bar) { main.appendChild(bar); }
    main.appendChild(state.tab === 'keys' ? keysView() : monView());
  }

  function typing() {
    var el = document.activeElement;
    return !!el && main.contains(el) && (el.tagName === 'INPUT' || el.tagName === 'SELECT');
  }

  document.getElementById('tab-keys').addEventListener('click', function () { state.tab = 'keys'; render(); });
  document.getElementById('tab-mon').addEventListener('click', function () { state.tab = 'mon'; render(); });

  if (!token) {
    state.fatal = 'This window is not signed in. Start the app with: agent-keychain ui';
    render();
    return;
  }
  function start() {
    return api('GET', '/api/state').then(function (info) {
      state.info = info;
      return refresh();
    }, function (err) {
      state.signedOut = err.status === 401;
      state.fatal = err.status === 401
        ? 'This window is not signed in. Start the app again with: agent-keychain ui'
        : 'Agent Keychain is not answering. Start it again with: agent-keychain ui';
      render();
    });
  }
  start();
  setInterval(function () {
    // Only a rejected token is final; an unreachable server is retried.
    if (state.signedOut || state.busy || state.panel === 'add' || typing() || document.hidden) { return; }
    if (state.info) { refresh(); } else { start(); }
  }, 5000);
}());
