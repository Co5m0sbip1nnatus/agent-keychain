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
    addError: '', busy: false, fatal: '', copies: {}, status: null, removal: null,
    mon: { ret: { open: false, info: null, pick: undefined, preview: null }, range: '7d', key: '', session: '', result: '', q: '', from: null, to: null, limit: 200, view: 'req', sel: null,
      tech: false, filters: false, searching: false, cues: false, showControl: false, confirm: null, open: {}, openDays: {}, data: null, stale: '' },
    waiting: '',  // what a Touch ID prompt is currently being answered for
    setup: null,  // first-run set-up as the server sees it
    wiz: { step: 0, busy: false, msg: '', chosen: '', findings: null, picked: {}, edits: {}, results: {}, origin: {}, left: [] }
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
      if (Array.isArray(c)) { c.forEach(function (x) { if (x) { el.appendChild(x); } }); continue; }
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
  var lastShown = '';
  function renderIfChanged() {
    // A background refresh that changed nothing must not rebuild the page:
    // that would drop keyboard focus and hover every few seconds.
    var sig = JSON.stringify([state.keys, state.mon.data, state.mon.stale, touchId(), pending(), state.waiting, state.setup, state.status]);
    if (sig === lastShown && main.firstChild) { return; }
    lastShown = sig;
    render();
  }
  function loadStatus() { return api('GET', '/api/status').then(function (d) { state.status = d; }, function () { /* shown as unknown */ }); }
  function refresh() {
    return Promise.all([loadState(), loadKeys(), loadEvents(), loadSetup(), loadStatus()]).then(function () {
      if (state.fatal) { state.fatal = ''; lastShown = ''; }
      renderIfChanged();
    }, function (err) {
      state.signedOut = err.status === 401;
      if (err.status === 401) {
        state.fatal = 'This window is not signed in. Close it and open Agent Keychain again.';
        render();
        return;
      }
      // The app answered but could not get the keys: if that is because the
      // vault is down, say so on the Status page, with what to do about it.
      return loadStatus().then(function () {
        var hp = state.status && state.status.helper;
        if (hp && !hp.answering) { state.fatal = ''; state.tab = 'status'; render(); return; }
        state.fatal = 'Agent Keychain is not answering. Close this window and open the app again.';
        render();
      });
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
  // Where, how and how often a key may be used: one rule edited at a time.
  // Taking away applies at once; allowing more is approved by the human.
  var RULES = {
    allowed_domains: { hint: 'Host names, separated by commas. A domain also covers its subdomains. Adding one needs your approval; removing one applies at once.',
      text: function (k) { return k.allowed_domains.join(', '); }, placeholder: 'api.github.com, uploads.github.com',
      parse: function (v) { return splitList(v).map(function (x) { return x.toLowerCase(); }); } },
    allowed_methods: { hint: 'Such as GET, POST. Leave empty for any method. Allowing more needs your approval.',
      text: function (k) { return k.allowed_methods.join(', '); }, placeholder: 'GET, POST',
      parse: function (v) { return splitList(v).map(function (x) { return x.toUpperCase(); }); } },
    allowed_paths: { hint: 'Such as /repos/*. Leave empty for any path. Allowing more needs your approval.',
      text: function (k) { return k.allowed_paths.join(', '); }, placeholder: '/repos/*',
      parse: function (v) { return splitList(v); } },
    rate_limit_per_min: { hint: 'Requests a minute. Leave empty for no limit. Raising or removing a limit needs your approval.',
      text: function (k) { return k.rate_limit_per_min ? String(k.rate_limit_per_min) : ''; }, placeholder: '60',
      parse: function (v) { v = v.trim(); return v === '' ? null : /^[0-9]+$/.test(v) ? parseInt(v, 10) : NaN; } }
  };
  function splitList(v) { return v.split(',').map(function (x) { return x.trim(); }).filter(Boolean); }
  function rule(k, ro, field, label, shown, mono) {
    var editing = state.editing && state.editing.key === k.name && state.editing.field === field, spec = RULES[field];
    if (!editing) {
      return h('div', { class: 'kv' }, h('span', { text: label }),
        h('span', { class: 'kv-edit' }, h('span', { class: (mono ? 'mono ' : '') + 'wrap', text: shown }),
          ro ? null : h('button', { class: 'link', type: 'button', disabled: state.busy, text: 'Edit',
            'aria-label': 'Edit ' + label.toLowerCase() + ' of ' + k.name,
            onclick: function () { state.editing = { key: k.name, field: field, error: '' }; render(); } })));
    }
    var input = h('input', { class: 'field' + (field === 'rate_limit_per_min' ? '' : ' mono'), type: 'text', value: spec.text(k),
      placeholder: spec.placeholder, spellcheck: 'false', 'aria-label': label + ' of ' + k.name, disabled: state.busy,
      onkeydown: function (ev) { if (ev.key === 'Enter') { save(); } if (ev.key === 'Escape') { state.editing = null; render(); } } });
    function save() {
      var value = spec.parse(input.value), body = {};
      if (value !== null && typeof value === 'number' && isNaN(value)) { state.editing.error = 'Enter a whole number, or leave it empty.'; render(); return; }
      body[field] = value;
      state.busy = true;
      state.waiting = approving() ? 'If this allows more than before, confirm with Touch ID or your Mac password.' : '';
      render();
      api('PUT', '/api/keys/' + encodeURIComponent(k.name) + '/rules', body).then(function (d) {
        if (stillApplying(d)) { state.editing = null; return; }
        done(); state.editing = null;
        toast(k.name + ': ' + label.toLowerCase() + ' changed');
        return refresh();
      }, function (err) {
        if (needsSetup(err, save)) { return; }
        done(); state.editing.error = err.message; render();
      });
    }
    return h('div', { class: 'rule-edit' },
      h('span', { class: 'label', text: label }), input,
      h('p', { class: 'note', text: spec.hint }),
      state.editing.error ? h('p', { class: 'error', text: state.editing.error }) : null,
      h('div', { class: 'row-btns' },
        h('button', { class: 'btn primary', type: 'button', disabled: state.busy, text: 'Save', onclick: save }),
        h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Cancel', onclick: function () { state.editing = null; render(); } })));
  }
  // A new value for an existing key: what the human does after replacing the
  // key at its provider. Name, rules and history stay.
  function replaceSecret(k, ro) {
    var open = state.replacing === k.name;
    if (!open) {
      return h('button', { class: 'link', type: 'button', disabled: ro || state.busy, text: 'Replace the value…',
        onclick: function () { state.replacing = k.name; state.replaceError = ''; render(); } });
    }
    var input = h('input', { class: 'field', type: 'password', placeholder: 'Paste the new value once', autocomplete: 'new-password',
      'aria-label': 'New value for ' + k.name, disabled: state.busy });
    function submit() {
      var value = input.value;
      if (!value) { return; }
      state.replaceError = '';
      ask('replace the value of ' + k.name);
      api('PUT', '/api/keys/' + encodeURIComponent(k.name) + '/secret', { secret: value }).then(function (d) {
        input.value = '';
        if (stillApplying(d)) { state.replacing = null; return; }
        done(); state.replacing = null;
        toast(k.name + ': value replaced');
        checkCopies(k.name);                      // is the new value sitting in a file as well?
        return refresh();
      }, function (err) {
        if (needsSetup(err, submit)) { return; }
        done(); state.replaceError = err.message; render();
      });
    }
    return h('div', { class: 'replace' },
      h('p', { class: 'note', text: 'Create a new key at the service, paste it here, then revoke the old one there. The name, allowed domains and history of this key stay as they are.' }),
      input,
      state.replaceError ? h('p', { class: 'error', text: state.replaceError }) : null,
      h('div', { class: 'row-btns' },
        h('button', { class: 'btn primary', type: 'button', disabled: state.busy, text: 'Replace Value', onclick: submit }),
        h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Cancel',
          onclick: function () { state.replacing = null; state.replaceError = ''; render(); } })));
  }
  // Copies of a stored key that are still in the user's files: found on
  // request (and once, right after a key is added by hand), removed one at a time.
  var CHECKED = 'dotenv and shell start-up files in your home folder';
  function checkCopies(name) {
    var c = state.copies[name] = state.copies[name] || {};
    c.busy = true; c.error = ''; c.done = '';
    render();
    return api('POST', '/api/copies/check', { name: name }).then(function (d) {
      c.busy = false; c.result = d; render();
    }, function (err) { c.busy = false; c.error = err.message; render(); });
  }
  function removeCopy(name, copy) {
    var c = state.copies[name];
    c.busy = true; c.error = ''; render();
    api('POST', '/api/copies/' + encodeURIComponent(copy.id) + '/remove').then(function (d) {
      c.busy = false; c.confirm = null;
      c.result.copies = c.result.copies.filter(function (x) { return x.id !== copy.id; });
      c.done = 'Removed from ' + d.source + '. Restart apps and terminals that use this file.' +
        (d.tracked ? ' This file is in git: earlier commits may still contain the key. Replace it at its provider.' : '');
      render();
    }, function (err) { c.busy = false; c.confirm = null; c.error = err.message; render(); });
  }
  function copiesGroup(k) {
    var c = state.copies[k.name] || {}, r = c.result, body = [];
    if (r && r.copies.length) {
      body.push(h('p', { class: 'note warn', text: 'This key is still in ' + plural(r.copies.length, 'place') + ' in your files. An agent can read it there.' }));
      r.copies.forEach(function (x) {
        var asking = c.confirm === x.id;
        body.push(h('div', { class: 'copy-row' },
          h('span', { class: 'mono wrap', text: x.source + ':' + x.line }),
          h('span', { class: 'note', text: x.variable + (x.tracked ? ' · file is in git' : '') }),
          !x.fixable ? h('span', { class: 'note', text: x.why_not })
            : asking ? h('div', {},
                h('p', { class: 'note', text: 'The value on that line becomes ' + r.marker + '. Programs that read this file stop working until they use Agent Keychain. There is no undo.' }),
                h('div', { class: 'row-btns' },
                  h('button', { class: 'btn danger', type: 'button', disabled: c.busy, text: 'Remove from file', onclick: function () { removeCopy(k.name, x); } }),
                  h('button', { class: 'btn', type: 'button', disabled: c.busy, text: 'Cancel', onclick: function () { c.confirm = null; render(); } })))
            : h('button', { class: 'link strong', type: 'button', disabled: c.busy, text: 'Remove from file…',
                'aria-label': 'Remove this key from ' + x.source, onclick: function () { c.confirm = x.id; render(); } })));
      });
    } else if (r) {
      body.push(h('p', { class: 'note', text: 'No match in the ' + plural(r.checked, 'file') + ' checked.' }));
    }
    if (r) {
      // what a result does and does not cover, whether or not it found anything
      body.push(h('p', { class: 'note', text: 'Checked: ' + CHECKED + '.' +
        (r.complete ? '' : ' Not all of them could be checked, so there may be more.') +
        ' Other places, such as history and backups, are not checked.' }));
    }
    if (r && r.unread.length) {
      body.push(h('p', { class: 'note', text: 'Could not be read: ' + r.unread.join(', ') +
        (r.unread_count > r.unread.length ? ' and ' + (r.unread_count - r.unread.length) + ' more' : '') }));
    }
    if (c.done) { body.push(h('p', { class: 'note ok', text: c.done })); }
    if (c.error) { body.push(h('p', { class: 'error', text: c.error })); }
    body.push(h('button', { class: 'link', type: 'button', disabled: c.busy, text: c.busy ? 'Checking…' : r ? 'Check again' : 'Check for copies in my files',
      onclick: function () { checkCopies(k.name); } }));
    return h('div', { class: 'group' }, h('span', { class: 'label', text: 'Copies outside the vault' }), body);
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
      checkCopies(d.key.name);                    // stored is half of it: is it still in a file?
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
        replaceSecret(k, ro),
        rule(k, ro, 'allowed_domains', 'Domains', domainsText(k), true),
        rule(k, ro, 'allowed_methods', 'Methods', list(k.allowed_methods, 'Any')),
        rule(k, ro, 'allowed_paths', 'Paths', list(k.allowed_paths, 'Any'), k.allowed_paths.length > 0),
        rule(k, ro, 'rate_limit_per_min', 'Rate limit', k.rate_limit_per_min ? k.rate_limit_per_min + ' per minute' : 'Unlimited'),
        kv('Approval', MODE_TEXT[k.approval_mode] || 'Not required'),
        kv('Last used', ago(k.last_used))),
      h('div', { class: 'group' },
        h('span', { class: 'label', text: 'Controls' }),
        // On means the key can be used: the usual state. Switching it off is
        // immediate; switching it back on gives access back, so it is approved.
        h('div', { class: 'switch-row' },
          h('span', { id: 'lbl-on', text: 'Allow requests with this key' }),
          h('button', { class: 'switch', role: 'switch', 'aria-checked': k.disabled ? 'false' : 'true',
            'aria-labelledby': 'lbl-on', disabled: ro || state.busy,
            onclick: function () { setDisabled(k, !k.disabled); } })),
        k.disabled ? h('p', { class: 'note', text: 'Requests with this key are blocked. Switching it back on needs your approval.' }) : null,
        approvalControls(k)),
      copiesGroup(k),
      ro ? h('p', { class: 'note', text: state.info.read_only_reason }) : null,
      h('div', { class: 'panel-foot' },
        h('button', { class: 'btn', text: 'View Activity', onclick: function () {
          state.tab = 'mon'; state.mon.view = 'req'; monSet({ key: k.name, session: '', result: '', q: '', from: null, to: null });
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
      h('label', {}, 'Allowed domains', h('input', { class: 'field mono', name: 'domains', type: 'text',
        placeholder: 'Filled in for known services', spellcheck: 'false' })),
      h('p', { class: 'note', text: 'Separate several domains with commas.' }),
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

  // ---- monitoring -----------------------------------------------------------
  // One calm list by default: when, which key went where, the result; under
  // it, which session and the reason the agent gave. Everything else is one
  // click away. What macOS observed and what the agent said are never mixed.
  var RANGE_LABEL = { '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days', 'all': 'All recorded' };
  var RESULT_LABEL = { allowed: 'Allowed', blocked: 'Blocked', unknown: 'Outcome not recorded' };
  var REASON = {
    'host not in allowed domains': ['Domain not allowed', 'This key does not allow requests to {host}. The key was not sent.'],
    'no allowed domains': ['No domains allowed', 'This key has no allowed domains, so it cannot be sent anywhere.'],
    'method not in scope': ['Method not allowed', 'This key does not allow {method} requests. The key was not sent.'],
    'path not in scope': ['Path not allowed', 'The requested path was outside this key’s rules. The path itself is not stored.'],
    'awaiting approval': ['Approval required', 'This key needs your approval and none was open at the time. The key was not sent.'],
    'rate limit exceeded': ['Rate limit reached', 'This key had reached its request limit. The key was not sent.'],
    'credential disabled': ['Key disabled', 'This key was disabled at the time. The key was not sent.'],
    'credential not found': ['No such key', 'No key with this name exists.'],
    'non-https url': ['Not HTTPS', 'Keys are only sent over HTTPS. The key was not sent.'],
    'audit log not writable': ['Could not be logged', 'The request could not be logged, so it was refused.']
  };
  function reasonOf(e) {
    var r = e.reason || '', hit = REASON[r];
    if (!hit && r.indexOf('secret in request') === 0) { hit = ['Possible secret in request', 'The request appeared to contain another secret, so it was stopped before this key was sent.']; }
    if (!hit && r.indexOf('redirect blocked') >= 0) { hit = ['Redirect refused', 'The key was sent to {host}. Its redirect was not followed with the key.']; }
    if (!hit && /approval|approved/.test(r)) { hit = ['Approval not completed', 'Approval was required and was not given in time. The key was not sent.']; }
    if (!hit) { hit = [r ? r.charAt(0).toUpperCase() + r.slice(1) : 'Blocked', 'The request was refused by this key’s rules.']; }
    return { label: hit[0], text: hit[1].replace('{host}', e.host || 'that host').replace('{method}', e.method || 'such') };
  }
  function clock(iso) {
    var t = new Date(iso);
    return isNaN(t.getTime()) ? '' : t.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  }
  function dayOf(iso) {
    var t = new Date(iso);
    if (isNaN(t.getTime())) { return 'Undated'; }
    var today = new Date(); today.setHours(0, 0, 0, 0);
    var day = new Date(t); day.setHours(0, 0, 0, 0);
    var diff = Math.round((today - day) / 86400000);
    return diff === 0 ? 'Today' : diff === 1 ? 'Yesterday' : t.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  }
  function dayKey(iso) {
    var t = new Date(iso);
    return isNaN(t.getTime()) ? 'undated' : t.getFullYear() + '-' + t.getMonth() + '-' + t.getDate();
  }
  function dayLabel(iso) {
    var t = new Date(iso), label = dayOf(iso);
    if (isNaN(t.getTime()) || t.getFullYear() === new Date().getFullYear()) { return label; }
    return label + ', ' + t.getFullYear();
  }
  function exact(iso) {
    var t = new Date(iso);
    if (isNaN(t.getTime())) { return iso || ''; }
    return t.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) + ' · ' +
      t.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' });
  }
  // Agent · project, plus the start time only when two sessions would read the same.
  function sessionName(s, full) {
    if (!s) { return 'Unknown'; }
    var parts = [s.agent || 'Unknown'];
    if (s.project) { parts.push(s.project); }
    if (s.started && (full || s.ambiguous)) {
      parts.push((full ? 'started ' : '') + (dayOf(s.started) === 'Today' ? clock(s.started) : when(s.started)));
    }
    return parts.join(' · ');
  }
  function saysLine(e) {
    if (e.purpose_state === 'given') { return 'Agent says: ' + e.purpose; }
    return e.purpose_state === 'gateway' ? 'Reason unavailable' : 'No reason supplied by agent';
  }
  function mon() { return state.mon; }
  function monData() { return state.mon.data || { summary: { allowed: 0, blocked: 0, unknown: 0 }, buckets: [], cues: [], rows: [], shown: 0, total: 0, sessions: [], reports: [], report_count: 0, analysis: { sessions: [], reasons: [], keys: [], pairs: [] }, keys: [] }; }
  function monQuery() {
    var m = state.mon, q = ['range=' + m.range, 'limit=' + m.limit];
    ['key', 'session', 'result', 'q'].forEach(function (k) { if (m[k]) { q.push(k + '=' + encodeURIComponent(m[k])); } });
    if (m.from != null) { q.push('from=' + m.from, 'to=' + m.to); }
    return '?' + q.join('&');
  }
  // How long audit records are kept. Shown in Monitoring; shortening it deletes
  // records, so it is confirmed here and (with the helper) approved by the human.
  var KEEP = [[null, 'Never delete'], [30, '30 days'], [90, '90 days'], [180, '180 days'], [365, '1 year']];
  function keepText(days) {
    var i;
    for (i = 0; i < KEEP.length; i++) { if (KEEP[i][0] === days) { return KEEP[i][1]; } }
    return days + ' days';
  }
  function loadRetention() {
    return api('GET', '/api/retention').then(function (d) { state.mon.ret.info = d; }, function () { /* the page works without it */ });
  }
  function pickRetention(days) {
    var r = state.mon.ret, cur = r.info ? r.info.days : null;
    r.pick = days; r.preview = null;
    if (days === cur) { r.pick = undefined; render(); return; }
    if (days === null || (cur !== null && days > cur)) { saveRetention(days); return; }     // keeps more: nothing is lost
    render();
    api('GET', '/api/retention?preview=' + days).then(function (d) {
      if (r.pick === days) { r.preview = d.would_remove || 0; render(); }
    }, function () { /* the confirmation still names the date */ });
  }
  function saveRetention(days) {
    var r = state.mon.ret, cur = r.info ? r.info.days : null;
    var shorter = days !== null && (cur === null || days < cur);
    if (shorter && r.info && r.info.protected) { ask('delete audit records older than ' + keepText(days)); }
    else { state.busy = true; render(); }
    api('PUT', '/api/retention', { days: days }).then(function (d) {
      if (stillApplying(d)) { return; }
      done(); r.info = d; r.pick = undefined; r.preview = null;
      toast(days === null ? 'Audit records are never deleted' : 'Audit records are kept for ' + keepText(days));
      return loadEvents().then(render, fail);
    }, function (err) {
      if (needsSetup(err, function () { saveRetention(days); })) { return; }
      done(); r.pick = undefined; r.preview = null; fail(err); render();
    });
  }
  function monRetention() {
    var r = state.mon.ret, info = r.info || {}, cur = info.days == null ? null : info.days;
    var picking = r.pick !== undefined && r.pick !== cur, body = [];
    var options = KEEP.slice();
    if (cur !== null && !KEEP.some(function (o) { return o[0] === cur; })) { options.push([cur, cur + ' days']); }
    var sel = h('select', { class: 'field', 'aria-label': 'Keep audit records for', disabled: state.busy || !info.supported,
      onchange: function () { pickRetention(sel.value === '' ? null : parseInt(sel.value, 10)); } },
      options.map(function (o) { return h('option', { value: o[0] === null ? '' : String(o[0]), text: o[1] }); }));
    sel.value = (picking ? r.pick : cur) === null ? '' : String(picking ? r.pick : cur);
    body.push(h('label', {}, h('span', { text: 'Keep audit records for' }), sel));
    if (info.outdated) {
      body.push(h('span', { class: 'note', text: 'The installed helper is older than this app. Reinstall the helper to use this setting. Until then nothing is deleted.' }));
    } else if (!info.supported) {
      body.push(h('span', { class: 'note', text: 'Automatic removal is not available on this system. Nothing is deleted.' }));
    } else if (picking) {
      var cutoff = new Date(Date.now() - r.pick * 86400000).toISOString();
      body.push(h('span', { class: 'note warn', text: 'Records from before ' + dayLabel(cutoff) + ' will be deleted' +
        (r.preview != null ? ' (' + plural(r.preview, 'record') + ' now)' : '') + ', and older ones every day after. This can’t be undone.' }));
      body.push(h('div', { class: 'row-btns' },
        h('button', { class: 'btn danger', type: 'button', disabled: state.busy, text: 'Keep ' + keepText(r.pick) + ' and delete older',
          onclick: function () { saveRetention(r.pick); } }),
        h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Cancel',
          onclick: function () { r.pick = undefined; r.preview = null; render(); } })));
      if (info.protected) { body.push(h('span', { class: 'note', text: 'You confirm this with Touch ID or your Mac password.' })); }
    } else {
      body.push(h('span', { class: 'note', text: cur === null ? 'Nothing is deleted.' : 'Older records are removed once a day.' }));
    }
    if (info.oldest) { body.push(h('span', { class: 'note', text: 'The oldest record is from ' + dayLabel(info.oldest) + '.' })); }
    if (info.supported && !info.protected) {
      body.push(h('span', { class: 'note', text: 'Without the helper, anything running in your account can change this setting or the records themselves.' }));
    }
    return h('div', { class: 'pop right', role: 'dialog', 'aria-label': 'Audit history' }, body);
  }

  function loadEvents() {
    if (!state.mon.ret.info) { loadRetention().then(render); }
    return api('GET', '/api/monitor' + monQuery()).then(function (d) { state.mon.data = d; state.mon.stale = ''; }, function (err) {
      if (!state.mon.data) { throw err; }
      state.mon.stale = 'Couldn’t update activity. Showing what was loaded before.';   // never turn a failed load into zeros
    });
  }
  function monSet(changes) {
    var m = state.mon, k;
    for (k in changes) { if (Object.prototype.hasOwnProperty.call(changes, k)) { m[k] = changes[k]; } }
    m.sel = null; m.limit = 200;
    loadEvents().then(render, fail);
  }
  function monClear() { monSet({ key: '', session: '', result: '', q: '', from: null, to: null, showControl: false }); }
  function monFilterCount() {
    var m = state.mon;
    return (m.key ? 1 : 0) + (m.session ? 1 : 0) + (m.result ? 1 : 0) + (m.from != null ? 1 : 0) + (m.showControl ? 1 : 0);
  }
  function applyFilter(f) {
    if (!f) { return; }
    var next = { view: 'req', key: f.key || state.mon.key, session: f.session || state.mon.session,
      result: f.result || '', q: f.q || '' };
    state.mon.view = 'req';
    monSet(next);
  }
  function findRow(id) {
    var rows = monData().rows, i, j;
    for (i = 0; i < rows.length; i++) {
      if (rows[i].id === id) { return rows[i]; }
      if (rows[i].kind === 'fold') { for (j = 0; j < rows[i].events.length; j++) { if (rows[i].events[j].id === id) { return rows[i].events[j]; } } }
    }
    return null;
  }

  function monStrip() {
    var b = monData().buckets, max = 1, svg, NS = 'http://www.w3.org/2000/svg', W = 880, base = 48;
    if (!b.length) { return null; }
    b.forEach(function (x) { max = Math.max(max, x.allowed + x.blocked + x.unknown); });
    function el(name, attrs) {
      var e = document.createElementNS(NS, name), k;
      for (k in attrs) { if (Object.prototype.hasOwnProperty.call(attrs, k)) { e.setAttribute(k, attrs[k]); } }
      return e;
    }
    svg = el('svg', { viewBox: '0 0 ' + W + ' 66', preserveAspectRatio: 'none', class: 'strip-svg', role: 'img',
      'aria-label': 'Requests over time' });
    svg.appendChild(el('line', { x1: 0, x2: W, y1: base, y2: base, class: 'strip-axis' }));
    var bw = W / b.length, every = Math.max(1, Math.round(b.length / 7));
    b.forEach(function (x, i) {
      var left = i * bw + 2, w = Math.max(2, bw - 5), y = base, total = x.allowed + x.blocked + x.unknown;
      [['c-a', x.allowed], ['c-b', x.blocked], ['c-u', x.unknown]].forEach(function (p) {
        var hgt = (p[1] / max) * 44;
        y -= hgt;
        if (p[1]) { svg.appendChild(el('rect', { class: p[0], x: left, y: y, width: w, height: hgt, rx: 1.5 })); }
      });
      if (total) {
        var hit = el('rect', { class: 'strip-hit', x: i * bw, y: 0, width: bw, height: base, tabindex: 0, role: 'button',
          'aria-label': total + ' requests, ' + when(x.start) });
        var t = el('title', {});
        t.textContent = when(x.start) + ' — ' + x.allowed + ' allowed, ' + x.blocked + ' blocked' + (x.unknown ? ', ' + x.unknown + ' not recorded' : '');
        hit.appendChild(t);
        var go = function () { monSet({ from: x.from, to: x.to }); };
        hit.addEventListener('click', go);
        hit.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); go(); } });
        svg.appendChild(hit);
      }
      if (i % every === 0) {
        var label = el('text', { x: left, y: 62, class: 'strip-label' });
        var d = new Date(x.start);
        label.textContent = state.mon.range === '24h' ? clock(x.start) : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
        svg.appendChild(label);
      }
    });
    return h('div', { class: 'strip' }, svg);
  }

  // Allowed, but the request itself did not succeed. Not a colour: the vault
  // did its part; this says what happened afterwards.
  function failedLine(e) {
    if (!e.failed) { return ''; }
    return e.failure === 'refused' ? 'Destination answered HTTP ' + e.status : 'Request did not complete';
  }
  function monRow(e, inner) {
    var on = state.mon.sel === e.id, cls = e.result === 'blocked' ? ' bad' : e.result === 'unknown' ? ' unk' : '';
    var right = e.result === 'blocked' ? reasonOf(e).label : e.result === 'unknown' ? 'The key may have been sent' : failedLine(e);
    return h('button', { class: 'mrow' + (on ? ' on' : '') + (inner ? ' inner' : ''), type: 'button', 'aria-pressed': on ? 'true' : 'false',
      onclick: function () { state.mon.sel = on ? null : e.id; state.mon.tech = false; render(); } },
      h('span', { class: 't', text: clock(e.ts) }),
      h('span', { class: 'what', text: e.key + ' → ' + (e.host || '—') }),
      h('span', { class: 'res' + cls, text: RESULT_LABEL[e.result] }),
      h('span', { class: 'l2' }, h('b', { text: sessionName(e.session) }), h('span', { text: ' — ' + saysLine(e) })),
      h('span', { class: 'why', text: right }));
  }
  function monFold(f) {
    var open = !!state.mon.open[f.id];
    var head = h('button', { class: 'mrow', type: 'button', 'aria-expanded': open ? 'true' : 'false',
      onclick: function () { state.mon.open[f.id] = !open; render(); } },
      h('span', { class: 't', text: clock(f.ts) }),
      h('span', { class: 'what', text: f.key + ' → ' + plural(f.hosts, 'domain') }),
      h('span', { class: 'res bad', text: f.count + ' blocked' }),
      h('span', { class: 'l2' }, h('b', { text: sessionName(f.session) }),
        h('span', { text: ' — ' + f.count + ' requests since ' + clock(f.first) + ' · ' + (open ? 'Collapse' : 'Expand') })),
      h('span', { class: 'why', text: reasonOf(f).label }));
    if (!open) { return [head]; }
    return [head].concat(f.events.map(function (e) { return monRow(e, true); }));
  }
  function controlRow(e) {
    var text = (e.reason || 'Recorded').replace(/^./, function (c) { return c.toUpperCase(); });
    return h('div', { class: 'mrow ctl' },
      h('span', { class: 't', text: clock(e.ts) }),
      h('span', { class: 'l2', text: text + (e.key && e.key !== '-' ? ' · ' + e.key : '') }),
      h('span', { class: 'why', text: 'Recorded by vault' }));
  }
  function monList() {
    var d = monData(), out = [], days = [], byDay = {};
    d.rows.forEach(function (r) {
      var day = dayKey(r.ts);              // the full date: "Dec 10" of two different years are two days
      if (!byDay[day]) { byDay[day] = { requests: [], control: [], label: dayLabel(r.ts) }; days.push(day); }
      byDay[day][r.kind === 'control' ? 'control' : 'requests'].push(r);
    });
    days.forEach(function (day) {
      var g = byDay[day], shown = state.mon.showControl || state.mon.openDays[day];
      out.push(h('div', { class: 'dayh', text: g.label }));
      var rows = shown ? g.requests.concat(g.control).sort(function (a, b) { return a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0; }) : g.requests;
      rows.forEach(function (r) {
        if (r.kind === 'fold') { monFold(r).forEach(function (x) { out.push(x); }); }
        else if (r.kind === 'control') { out.push(controlRow(r)); }
        else { out.push(monRow(r)); }
      });
      if (g.control.length && !state.mon.showControl) {
        out.push(h('div', { class: 'quiet' }, h('span', {},
          h('span', { text: plural(g.control.length, 'approval') + ' and key changes · ' }),
          h('button', { class: 'link strong', type: 'button', text: shown ? 'Hide' : 'Show',
            onclick: function () { state.mon.openDays[day] = !shown; render(); } }))));
      }
    });
    if (!d.rows.length) {
      out.push(emptyBlock(monFilterCount() || state.mon.q ? 'No activity matches these filters' : 'No key requests recorded in this period',
        monFilterCount() || state.mon.q ? 'Clear the filters to see everything.' : 'Requests made through Agent Keychain will appear here.'));
    } else if (d.total > d.shown) {
      out.push(h('div', { class: 'quiet' },
        h('span', { text: 'Showing the latest ' + d.shown + ' of ' + d.total + (d.more ? '' : '. Narrow the time range or search to reach older ones.') }),
        d.more ? h('button', { class: 'link strong', type: 'button', text: 'Load older',
          onclick: function () { state.mon.limit += 200; loadEvents().then(render, fail); } }) : null));
    }
    var kept = state.mon.ret.info;
    if (kept && kept.days != null) {
      out.push(h('div', { class: 'quiet' }, h('span', { text: 'Records older than ' + keepText(kept.days) + ' are removed automatically.' })));
    }
    if (d.partial) {
      out.push(h('div', { class: 'quiet' }, h('span', { text: 'Only the newest records of the log are loaded here; older ones are not included in these counts.' })));
    }
    return h('div', { class: 'mrows' }, out);
  }

  function monFilters() {
    var m = state.mon, d = monData();
    function select(label, value, options, key) {
      var s = h('select', { class: 'field', 'aria-label': label, onchange: function () { var c = {}; c[key] = s.value; monSet(c); } },
        options.map(function (o) { return h('option', { value: o[0], text: o[1] }); }));
      if (value && !options.some(function (o) { return o[0] === value; })) { s.appendChild(h('option', { value: value, text: value })); }
      s.value = value;
      return h('label', {}, h('span', { text: label }), s);
    }
    var sessions = [['', 'All sessions']].concat(d.sessions.map(function (s) {
      return [s.id, sessionName(s, true) + (s.live ? ' · open now' : '') + ' (' + s.count + ')'];
    }));
    return h('div', { class: 'pop', role: 'dialog', 'aria-label': 'Filters' },
      select('Key', m.key, [['', 'All keys']].concat(d.keys.map(function (k) { return [k, k]; })), 'key'),
      select('Session', m.session, sessions, 'session'),
      select('Result', m.result, [['', 'All results'], ['allowed', 'Allowed'], ['blocked', 'Blocked'], ['unknown', 'Outcome not recorded']], 'result'),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: m.showControl,
        onchange: function (ev) { m.showControl = ev.target.checked; render(); } }), h('span', { text: 'Show approvals and key changes' })),
      m.from != null ? h('span', { class: 'note', text: 'Time: ' + when(new Date(m.from * 1000).toISOString()) + ' – ' + clock(new Date(m.to * 1000).toISOString()) }) : null,
      h('span', { class: 'note', text: 'macOS identifies the process and session. Project names and reasons are supplied by the agent.' }),
      h('button', { class: 'link', type: 'button', text: 'Clear filters', onclick: monClear }));
  }
  function monTop() {
    var m = state.mon, d = monData(), s = d.summary, n = monFilterCount();
    function v(id, text) {
      return h('button', { class: 'navlink' + (m.view === id ? ' on' : ''), type: 'button', text: text,
        onclick: function () { m.view = id; m.sel = null; render(); } });
    }
    function count(cls, n2, word) { return h('span', {}, h('i', { class: 'sw ' + cls, 'aria-hidden': 'true' }), h('span', { text: n2 + ' ' + word })); }
    var range = h('select', { class: 'field', 'aria-label': 'Time range', onchange: function () { monSet({ range: range.value, from: null, to: null }); } },
      ['24h', '7d', '30d', 'all'].map(function (r) { return h('option', { value: r, text: RANGE_LABEL[r] }); }));
    range.value = m.range;
    var cue = d.cues[0], more = d.cues.length - 1;
    var search = m.searching || m.q
      ? h('input', { class: 'field grow', type: 'search', value: m.q, placeholder: 'Search key, domain, session, reason, or request ID', 'aria-label': 'Search',
          onkeydown: function (ev) { if (ev.key === 'Enter') { monSet({ q: ev.target.value.trim() }); } if (ev.key === 'Escape') { m.searching = false; monSet({ q: '' }); } } })
      : h('button', { class: 'btn ico', type: 'button', 'aria-label': 'Search', text: '⌕', onclick: function () { m.searching = true; render(); var f = main.querySelector('input[type=search]'); if (f) { f.focus(); } } });
    return h('div', { class: 'mtop' },
      h('h1', { text: 'Monitoring' }),
      h('div', { class: 'nav' }, v('req', 'Requests'), v('an', 'Analysis'), v('rep', 'Agent reports' + (d.report_count ? ' · ' + d.report_count : ''))),
      h('div', { class: 'sum' }, count('c-a', s.allowed, 'allowed'), count('c-b', s.blocked, 'blocked'),
        count('c-u', s.unknown, s.unknown === 1 ? 'outcome not recorded' : 'outcomes not recorded'),
        h('span', { class: 'grow' }), h('span', { class: 'muted', text: m.stale || RANGE_LABEL[m.range] })),
      cue ? h('div', { class: 'cue' }, h('span', { text: cue.text + ' · ' }),
        h('button', { class: 'link strong', type: 'button', text: 'View', onclick: function () { applyFilter(cue.filter); } }),
        more > 0 ? h('button', { class: 'link', type: 'button', text: m.cues ? 'Hide' : more + ' more', onclick: function () { m.cues = !m.cues; render(); } }) : null) : null,
      m.cues ? d.cues.slice(1).map(function (c) {
        return h('div', { class: 'cue' }, h('span', { text: c.text + ' · ' }),
          h('button', { class: 'link strong', type: 'button', text: 'View', onclick: function () { applyFilter(c.filter); } }));
      }) : null,
      h('div', { class: 'tools' }, range,
        h('button', { class: 'btn', type: 'button', 'aria-expanded': m.filters ? 'true' : 'false', text: 'Filters' + (n ? ' · ' + n : ''),
          onclick: function () { m.filters = !m.filters; m.ret.open = false; render(); } }),
        search,
        h('span', { class: 'grow' }),
        h('button', { class: 'btn', type: 'button', 'aria-expanded': m.ret.open ? 'true' : 'false',
          text: 'History: ' + (m.ret.info && m.ret.info.days != null ? keepText(m.ret.info.days) : 'never deleted'),
          onclick: function () { m.ret.open = !m.ret.open; m.ret.pick = undefined; m.filters = false; if (m.ret.open) { loadRetention().then(render); } render(); } }),
        m.filters ? monFilters() : null,
        m.ret.open ? monRetention() : null),
      monStrip());
  }

  function monPanel(e) {
    var m = state.mon, title, lead, cls = '', key = null, i;
    for (i = 0; i < state.keys.length; i++) { if (state.keys[i].name === e.key) { key = state.keys[i]; } }
    if (e.result === 'blocked') { title = 'Blocked by vault'; lead = reasonOf(e).text; cls = ' bad'; }
    else if (e.result === 'unknown') { title = 'Outcome not recorded'; lead = 'The vault recorded that the key was about to be sent, but no final result was saved. The key may have been sent.'; cls = ' unk'; }
    else if (e.failure === 'refused') { title = 'Allowed, but the destination refused'; lead = 'The request passed this key’s rules and the key was sent. The destination answered with an error: HTTP ' + e.status + '.'; }
    else if (e.failed) { title = 'Allowed, but the request failed'; lead = 'The request passed this key’s rules, but it did not complete.'; }
    else { title = 'Allowed by vault'; lead = 'The request passed this key’s rules and the key was attached.' + (e.status != null ? ' The destination answered HTTP ' + e.status + '.' : ''); }
    var t = e.tech || { chain: [] };
    function kv2(label, value, mono) { return value ? [h('span', { text: label }), h('span', { class: mono ? 'mono wrap' : 'wrap', text: value })] : []; }
    var tech = [];
    t.chain.forEach(function (p, idx) {
      tech = tech.concat(kv2(idx ? 'Started by' : 'Process (macOS)', p.name + (p.pid ? ', pid ' + p.pid : ''), true));
    });
    tech = tech.concat(kv2('Session started', e.session && e.session.started ? exact(e.session.started) : ''),
      kv2('Project (agent)', t.project, true), kv2('Name supplied', t.name_supplied || 'None'),
      kv2('Logged reason', t.logged_reason, true), kv2('Method', e.method, true));
    var rid = t.rid ? [h('span', { text: 'Request ID' }), h('span', { class: 'mono wrap' }, h('span', { text: t.rid + ' ' }), copyButton(t.rid))] : [];
    return h('aside', { class: 'mpanel', 'aria-label': 'Request details' },
      h('div', {},
        h('div', { class: 'mpanel-head' }, h('h2', { class: cls.trim() || null, text: title }),
          h('button', { class: 'icon-btn', 'aria-label': 'Close details', text: '×', onclick: function () { m.sel = null; render(); } })),
        h('div', { class: 'muted lead', text: lead }),
        e.failure === 'incomplete' && e.reason ? h('div', { class: 'mono wrap lab under', text: e.reason }) : null),
      h('div', {}, h('div', { class: 'lab', text: 'Reason given by agent' }),
        e.purpose_state === 'given' ? h('div', { class: 'say', text: e.purpose })
          : h('div', { class: 'muted', text: e.purpose_state === 'gateway' ? 'The gateway does not provide an agent reason.' : 'No reason supplied by agent.' }),
        e.purpose_state === 'given' ? h('div', { class: 'lab under', text: 'Supplied by the agent; Agent Keychain cannot verify it.' }) : null),
      h('div', {}, h('div', { class: 'lab', text: 'Request' }),
        h('div', { class: 'req' }, h('span', { text: exact(e.ts) }), h('span', { class: 'mono wrap', text: e.key + ' → ' + (e.host || '—') }),
          h('span', { class: 'mono', text: e.method }), h('span', { text: sessionName(e.session, true) }),
          e.session && e.session.id ? h('button', { class: 'link strong left', type: 'button', text: 'Show this session’s activity',
            onclick: function () { monSet({ session: e.session.id }); } }) : null)),
      h('div', { class: 'acts' },
        h('button', { class: 'btn', type: 'button', text: 'Open Key', disabled: !key,
          onclick: function () { state.tab = 'keys'; state.sel = e.key; state.panel = 'detail'; render(); } }),
        key && !key.disabled && !readOnly()
          ? (m.confirm === e.key
            ? h('span', { class: 'confirm' }, h('span', { class: 'note', text: 'Requests using it will be blocked until you turn it back on.' }),
                h('button', { class: 'btn danger', type: 'button', disabled: state.busy, text: 'Disable ' + e.key,
                  onclick: function () { m.confirm = null; setDisabled(key, true); } }))
            : h('button', { class: 'btn danger', type: 'button', text: 'Disable Key', onclick: function () { m.confirm = e.key; render(); } }))
          : key && key.disabled ? h('span', { class: 'note', text: 'This key is disabled.' }) : null),
      h('div', { class: 'tech' },
        h('button', { class: 'link', type: 'button', 'aria-expanded': m.tech ? 'true' : 'false', text: 'Technical details ' + (m.tech ? '▾' : '▸'),
          onclick: function () { m.tech = !m.tech; render(); } }),
        m.tech ? h('div', { class: 'kv2' }, tech.concat(rid)) : null,
        m.tech ? h('div', { class: 'lab under', text: 'The process and its start time are what macOS showed. They identify the process that connected, not who controlled it.' }) : null));
  }

  function monBars(title, groups, empty) {
    var max = 1;
    groups.forEach(function (g) { max = Math.max(max, g.allowed + g.blocked + g.unknown); });
    return h('div', {}, h('h3', { text: title }),
      groups.length ? groups.map(function (g) {
        var total = g.allowed + g.blocked + g.unknown;
        function seg(cls, n2) { var s = h('i', { class: cls }); s.style.width = (n2 / total * 100) + '%'; return s; }
        var bar = h('span', { class: 'hbar' }, seg('c-a', g.allowed), seg('c-b', g.blocked), seg('c-u', g.unknown));
        bar.style.width = (total / max * 100) + '%';
        return h(g.filter ? 'button' : 'div', { class: 'hb', type: g.filter ? 'button' : null,
          'aria-label': g.label + ': ' + total, onclick: g.filter ? function () { applyFilter(g.filter); } : null },
          h('span', { class: 'lbl', text: g.label }), h('span', { class: 'track' }, bar), h('span', { class: 'n', text: String(total) }));
      }) : h('p', { class: 'note', text: empty }));
  }
  function monAnalysis() {
    var a = monData().analysis;
    return h('div', { class: 'agrid' },
      monBars('By session', a.sessions, 'No requests in this period.'),
      monBars('Why requests were blocked', a.reasons.map(function (g) {
        return { label: reasonOf({ reason: g.label }).label, filter: g.filter, allowed: g.allowed, blocked: g.blocked, unknown: g.unknown };
      }), 'No requests were blocked by the vault in this period.'),
      monBars('By key', a.keys, 'No requests in this period.'),
      monBars('Where each key went', a.pairs, 'No requests in this period.'));
  }
  function monReports() {
    var d = monData();
    return h('div', { class: 'mrows' },
      h('div', { class: 'repnote', text: 'These reports come from tools running with the agent. They may be incomplete and are not vault decisions.' }),
      d.reports.length ? d.reports.map(function (r) {
        return h('div', { class: 'mrow ctl rep' },
          h('span', { class: 't', text: when(r.ts) }),
          h('span', { class: 'what plain', text: (r.reason || 'Reported').replace(/^./, function (c) { return c.toUpperCase(); }) }),
          h('span', { class: 'why', text: 'Reported by agent' }),
          h('span', { class: 'l2', text: (r.key && r.key !== '-' ? r.key + ' · ' : '') + (r.host && r.host !== '-' ? r.host + ' · ' : '') + (r.observer || 'agent-side tool') }));
      }) : emptyBlock('No reports in this period', 'Reports from agent-side tools will appear here.'));
  }
  function monView() {
    var m = state.mon, sel = m.sel ? findRow(m.sel) : null;
    return h('div', { class: 'split' },
      h('section', { class: 'list mon' }, monTop(),
        m.view === 'an' ? monAnalysis() : m.view === 'rep' ? monReports()
          : [h('div', { class: 'lh' }, h('span', { text: 'Recent requests' }),
              h('span', { class: 'info', role: 'img', text: 'i', title: 'macOS identifies the process. Project names and reasons are supplied by the agent.',
                'aria-label': 'macOS identifies the process. Project names and reasons are supplied by the agent.' })), monList()]),
      sel && m.view === 'req' ? monPanel(sel) : null);
  }

  // ---- first-run set-up ---------------------------------------------------
  // Shown instead of the main window until it has been gone through once.
  // Every step can be skipped except connecting an agent: whether one is
  // connected is what the helper observed, never what this page assumes.
  var STEPS = ['Welcome', 'Approval', 'Connect an agent', 'Existing keys', 'Done'];
  function inSetup() { return !!(state.setup && (state.setup.needed || state.wiz.replay)); }
  function loadSetup() { return api('GET', '/api/setup').then(function (d) { state.setup = d; }); }
  function wizGo(step) { state.wiz.step = step; state.wiz.msg = ''; render(); }
  function wizFail(err) { state.wiz.busy = false; state.wiz.msg = err.message; render(); }

  function wizApproval() {
    state.wiz.busy = true; state.wiz.msg = 'Enter your administrator password in the system dialog.'; render();
    api('POST', '/api/touch-id/enable').then(function () { return loadSetup(); }).then(function () {
      state.wiz.busy = false; state.wiz.msg = ''; render();
    }, wizFail);
  }
  function wizConnect(agent) {
    state.wiz.busy = true; state.wiz.chosen = agent.id; state.wiz.msg = ''; render();
    api('POST', '/api/setup/connect', { agent: agent.id }).then(function (d) {
      state.setup = d.setup; state.wiz.busy = false;
      state.wiz.msg = '';
      render();
    }, wizFail);
  }
  function wizDisconnect(agent) {
    state.wiz.busy = true; state.wiz.chosen = ''; state.wiz.msg = ''; render();
    api('POST', '/api/setup/disconnect', { agent: agent.id }).then(function (d) {
      state.setup = d.setup; state.wiz.busy = false; lastShown = ''; render();
    }, wizFail);
  }
  function wizScan() {
    state.wiz.busy = true; state.wiz.msg = 'Looking through your home folder…'; render();
    api('POST', '/api/setup/scan').then(function (d) {
      var w = state.wiz;
      w.busy = false; w.msg = ''; w.findings = d.findings; w.picked = {}; w.edits = {}; w.results = {}; w.origin = {}; w.left = [];
      d.findings.forEach(function (f) {
        w.edits[f.id] = { name: f.name, service: f.service, domains: f.domains.join(', ') };
      });
      render();
    }, wizFail);
  }
  function wizImport() {
    var w = state.wiz;
    var queue = (w.findings || []).filter(function (f) { return w.picked[f.id] && w.results[f.id] !== 'Added'; });
    if (!queue.length) { return; }
    w.busy = true;
    (function next() {
      var f = queue.shift();
      if (!f) { w.busy = false; w.msg = ''; loadKeys().then(render, render); return; }
      var e = w.edits[f.id];
      w.msg = 'Confirm with Touch ID or your Mac password to add ' + e.name + '.';
      w.results[f.id] = 'Waiting for you…';
      render();
      api('POST', '/api/setup/import/' + encodeURIComponent(f.id), {
        name: e.name.trim(), service_type: e.service.trim().toLowerCase(),
        allowed_domains: e.domains.split(',').map(function (x) { return x.trim(); }).filter(Boolean),
        remove: w.remove !== false
      }).then(function (d) {
        var o = d.original || {};
        w.results[f.id] = d.pending ? 'Approved; still being applied' : 'Added';
        // two results, never one: in the vault, and whether the original is gone
        w.origin[f.id] = d.pending ? 'Still in ' + f.source + '. When the key appears under Keys, open it and use “Check for copies in my files”.' : o.removed ? 'Removed from ' + o.source + '.' + (o.tracked ? ' This file is in git: earlier commits may still contain the key. Replace it at its provider.' : '')
          : 'Still in ' + (o.source || d.still_in) + (o.why ? ': ' + o.why : '.');
        if (d.still_in && w.left.indexOf(d.still_in) < 0) { w.left.push(d.still_in); }
        next();
      }, function (err) {
        w.results[f.id] = err.message;
        if (err.status === 403 || err.status === 428) { queue.length = 0; }   // declined: do not keep prompting
        next();
      });
    }());
  }
  function wizFinish() {
    if (!state.setup.needed) { state.wiz.replay = false; state.wiz.step = 0; lastShown = ''; render(); return; }
    state.wiz.busy = true; render();
    api('POST', '/api/setup/finish').then(function (d) {
      state.setup = d.setup; state.wiz.busy = false; lastShown = '';
      return refresh();
    }, wizFail);
  }

  function spinner() { return h('span', { class: 'spin', 'aria-hidden': 'true' }); }
  // What the human does while the app waits, per agent: [text, command, text after].
  var HOW = {
    'claude-code': { start: [['Open Terminal'], ['Type', 'claude', 'and press Return']],
      restart: [['In that session, type', '/exit'], ['Run', 'claude -c', '— it reopens the same conversation']] },
    'codex': { start: [['Open Terminal'], ['Type', 'codex', 'and press Return']],
      restart: [['In that session, type', '/quit'], ['Run', 'codex resume --last', '— it reopens the same conversation']] },
    'cursor': { start: [['Quit Cursor (⌘Q)'], ['Open Cursor again and start a new chat']],
      restart: [['Quit Cursor (⌘Q)'], ['Open Cursor again']] }
  };
  function copyButton(text) {
    var b = h('button', { class: 'copy', type: 'button', text: 'Copy', 'aria-label': 'Copy ' + text, onclick: function () {
      if (navigator.clipboard) { navigator.clipboard.writeText(text).then(function () { b.textContent = 'Copied'; }, function () {}); }
    } });
    return b;
  }
  function howSteps(list) {
    return h('ol', { class: 'how-steps' }, list.map(function (x) {
      return h('li', {}, h('span', { text: x[0] + (x[1] ? ' ' : '') }),
        x[1] ? h('code', { text: x[1] }) : null,
        x[1] && x[1].charAt(0) !== '/' ? copyButton(x[1]) : null,
        x[2] ? h('span', { text: ' ' + x[2] }) : null);
    }));
  }
  // Sessions opened before the agent was set up: the only sessions ever listed.
  function restartBox(a) {
    var old = a.old_sessions || [];
    if (!old.length) { return null; }
    return h('div', { class: 'restart' },
      h('b', { text: 'Sessions to restart' }),
      h('p', { text: 'These sessions started before setup, so vault keys aren’t available in them yet.' }),
      h('ul', {}, old.map(function (x) {
        return h('li', {}, h('span', { class: 'mono wrap grow', text: x.folder || 'Unknown folder' }),
          h('span', { class: 'note nowrap', text: 'Opened ' + when(x.started) }),
          h('span', { class: 'act', text: 'Restart to use vault' }));
      })),
      h('div', { class: 'how' }, h('b', { text: 'How to restart a session' }), howSteps((HOW[a.id] || HOW.codex).restart)));
  }
  // Folders where an older Claude Code setting under our name wins over the
  // one this app made: sessions there do not reach the vault.
  function wizUnshadow(row) {
    state.wiz.busy = true; state.wiz.msg = ''; render();
    api('POST', '/api/setup/unshadow', { path: row.path }).then(function (d) {
      state.setup = d.setup; state.wiz.busy = false; lastShown = ''; toast('Removed the old setting for ' + row.folder); render();
    }, wizFail);
  }
  function shadowBox(a) {
    var rows = a.shadowed || [];
    if (!rows.length) { return null; }
    return h('div', { class: 'restart' },
      h('b', { text: rows.length === 1 ? 'One folder uses an older setting' : rows.length + ' folders use an older setting' }),
      h('p', { text: 'In ' + (rows.length === 1 ? 'this folder' : 'these folders') + ', an older ' + a.label + ' setting named agent-keychain replaces the one above, so sessions there don’t reach the vault.' }),
      h('ul', {}, rows.map(function (x) {
        return h('li', {}, h('span', { class: 'mono wrap grow', text: x.folder }),
          x.where === 'local'
            ? h('button', { class: 'link strong', type: 'button', disabled: state.wiz.busy, text: 'Remove old setting',
                'aria-label': 'Remove the old setting for ' + x.folder, onclick: function () { wizUnshadow(x); } })
            : h('span', { class: 'note', text: 'Delete the agent-keychain entry in its .mcp.json' }));
      })),
      h('p', { text: 'Then restart any session open in that folder.' }));
  }
  function attention() {
    var agents = (state.setup && state.setup.agents) || [], old = 0, waiting = 0, names = [], shadowed = 0;
    agents.forEach(function (a) {
      var n = (a.old_sessions || []).length;
      shadowed += (a.shadowed || []).length;
      old += n;
      if (n) { names.push(a.label); }
      if (a.installed && a.configured && !a.connected && !a.unseen) { waiting += 1; }
    });
    return { old: old, waiting: waiting, shadowed: shadowed, label: names.length === 1 ? names[0] + ' ' : '' };
  }
  function agentRow(a) {
    var w = state.wiz, working = w.busy && w.chosen === a.id;
    var waiting = a.installed && a.configured && !a.connected && !a.unseen && !working;
    function head(status, cls, sub, right) {
      return h('div', { class: 'wiz-row' },
        h('div', { class: 'wiz-row-text' }, h('strong', { text: a.label }),
          h('span', { class: cls, text: status }), sub ? h('span', { class: 'muted sub', text: sub }) : null),
        right);
    }
    if (!a.installed) {
      return h('div', { class: 'wiz-agent off' }, head(a.label + ' isn’t installed on this Mac.', 'muted', '',
        h('button', { class: 'btn', type: 'button', disabled: w.busy, text: 'Check again',
          onclick: function () { loadSetup().then(render, wizFail); } })));
    }
    if (working) {
      return h('div', { class: 'wiz-agent open' }, head('Setting up ' + a.label + '…', 'muted', '', spinner()));
    }
    if (a.unseen && !working) {
      // set up longer ago than audit records are kept: no connection record is left to show
      return h('div', { class: 'wiz-agent' },
        head(a.label + ' is set up.', 'muted', 'No session seen in the kept history. It is checked again when a new session starts.', null),
        shadowBox(a),
        inSetup() ? null : h('button', { class: 'link', type: 'button', disabled: w.busy, text: 'Remove from ' + a.label,
          onclick: function () { wizDisconnect(a); } }));
    }
    if (a.connected) {
      return h('div', { class: 'wiz-agent' },
        head(a.label + ' is set up.', 'ok', 'New sessions use Agent Keychain automatically in any project.',
          h('span', { class: 'badge ok', text: '✓ Set up' })),
        restartBox(a),
        shadowBox(a),
        inSetup() ? null : h('button', { class: 'link', type: 'button', disabled: w.busy, text: 'Remove from ' + a.label,
          onclick: function () { wizDisconnect(a); } }));
    }
    if (waiting) {
      return h('div', { class: 'wiz-agent open' },
        head(a.label + ' was added. One thing left to do:', 'muted', '', null),
        shadowBox(a),
        howSteps((HOW[a.id] || HOW.codex).start),
        h('div', { class: 'waiting' }, spinner(),
          h('span', { class: 'grow', text: 'Waiting for a new ' + a.label + ' session… This page continues by itself.' }),
          h('button', { class: 'btn', type: 'button', disabled: w.busy, text: 'Cancel',
            'aria-label': 'Cancel setting up ' + a.label, onclick: function () { wizDisconnect(a); } })),
        h('p', { class: 'note cancel-note', text: 'Cancel removes Agent Keychain from ' + a.label + ' again.' }));
    }
    return h('div', { class: 'wiz-agent' }, head('Not set up', 'muted', 'New sessions won’t use Agent Keychain yet.',
      h('button', { class: 'btn' + (state.setup && state.setup.connected ? '' : ' primary'), type: 'button', disabled: w.busy, text: 'Set up ' + a.label,
        onclick: function () { wizConnect(a); } })));
  }
  var GRANT_NOTE = 'Setting up an agent does not grant access to keys. Each request follows the key’s rules and approval setting.';
  // ---- status: is this installation working, and the few things to change about it ----
  function statusProblems() {
    var s = state.status, n = 0;
    if (!s) { return 0; }
    if (s.mode === 'helper' && (!s.helper || !s.helper.answering || s.helper.outdated)) { n += 1; }
    return n + (s.alerts || []).length;
  }
  function statusRow(ok, title, detail, action) {
    return h('div', { class: 'srow' },
      h('span', { class: 'dot ' + (ok === true ? 'ok' : ok === false ? 'bad' : ''), 'aria-hidden': 'true' }),
      h('div', { class: 'srow-text' }, h('strong', { text: title }), detail ? h('span', { class: 'muted', text: detail }) : null),
      action || null);
  }
  function touchOff() {
    state.busy = true; state.waiting = 'Enter your administrator password in the system dialog.'; render();
    api('POST', '/api/touch-id/disable').then(function () { done(); toast('Approval on this Mac is off'); return refresh(); },
      function (err) { done(); fail(err); });
  }
  function touchOn() {
    state.busy = true; state.waiting = 'Enter your administrator password in the system dialog.'; render();
    api('POST', '/api/touch-id/enable').then(function () { done(); toast('Approval on this Mac is on'); return refresh(); },
      function (err) { done(); fail(err); });
  }
  function revokeStandin(k) {
    state.busy = true; render();
    api('POST', '/api/standins/' + encodeURIComponent(k.handle) + '/revoke').then(function () {
      done(); toast('Stand-in key revoked'); return refresh();
    }, function (err) { done(); fail(err); });
  }
  function ackAlerts() {
    ask('mark the alerts as seen');
    api('POST', '/api/alerts/ack').then(function (d) { if (stillApplying(d)) { return; } done(); return refresh(); },
      function (err) { if (needsSetup(err, ackAlerts)) { return; } done(); fail(err); });
  }
  function removeApp() {
    var r = state.removal;
    state.busy = true; state.waiting = 'Enter your administrator password in the system dialog.'; render();
    api('POST', '/api/uninstall', { delete_keys: !!r.deleteKeys, confirm: r.typed || '' }).then(function (d) {
      done(); state.removal = { done: d };
      render();
    }, function (err) { done(); r.error = err.message; render(); });
  }
  function removalBox() {
    var r = state.removal;
    if (!r) {
      return h('button', { class: 'btn danger', type: 'button', disabled: state.busy, text: 'Remove Agent Keychain…',
        onclick: function () { state.removal = { deleteKeys: false, typed: '', error: '' }; render(); } });
    }
    var typed = h('input', { class: 'field mono', type: 'text', value: r.typed, placeholder: 'DELETE', spellcheck: 'false',
      'aria-label': 'Type DELETE to confirm', oninput: function (ev) { r.typed = ev.target.value; go.disabled = !ready(); } });
    function ready() { return !state.busy && (!r.deleteKeys || r.typed === 'DELETE'); }
    var go = h('button', { class: 'btn danger', type: 'button', disabled: !ready(),
      text: r.deleteKeys ? 'Remove and Delete Keys' : 'Remove, Keep Keys', onclick: removeApp });
    return h('div', { class: 'removal' },
      h('p', { class: 'note', text: 'This stops the vault, removes the app and its code, and takes Agent Keychain out of your agents. Agents can no longer use your keys through it.' }),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: r.deleteKeys, disabled: state.busy,
        onchange: function (ev) { r.deleteKeys = ev.target.checked; r.typed = ''; render(); } }),
        h('span', { text: 'Also delete the stored keys' })),
      r.deleteKeys
        ? h('p', { class: 'note warn', text: 'The keys cannot be shown or recovered afterwards. Make sure you can create new ones at each service. Type DELETE to confirm.' })
        : h('p', { class: 'note', text: 'The keys stay on this Mac, readable only by the vault’s own account. Installing again brings them back.' }),
      r.deleteKeys ? typed : null,
      r.error ? h('p', { class: 'error', text: r.error }) : null,
      h('div', { class: 'row-btns' }, go,
        h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Cancel', onclick: function () { state.removal = null; render(); } })));
  }
  function statusView() {
    var s = state.status, rows = [], hp = s && s.helper;
    if (state.removal && state.removal.done) {
      var d = state.removal.done;
      return h('section', { class: 'list' }, h('div', { class: 'bar' }, h('h1', { class: 'grow', text: 'Status' })),
        h('div', { class: 'status-page' },
          emptyBlock('Agent Keychain has been removed', d.keys_deleted ? 'The stored keys were deleted. You can close this window.'
            : 'The stored keys were kept. You can close this window.'),
          (d.notes || []).map(function (n) { return h('p', { class: 'note', text: n }); })));
    }
    if (!s) { rows.push(statusRow(null, 'Checking…', '')); }
    else if (s.mode !== 'helper') {
      rows.push(statusRow(null, 'Running without the vault helper', 'Keys are kept in your own account’s keychain. An agent with your permissions can reach them. Install Agent Keychain with its installer to keep them under a separate account.'));
    } else if (!hp || !hp.answering) {
      rows.push(statusRow(false, 'The vault is not running', 'Agents cannot use your keys, and nothing can be changed here until it is back.'));
      rows.push(h('ol', { class: 'how-steps' },
        h('li', {}, h('span', { text: 'Restart your Mac. The vault starts by itself.' })),
        h('li', {}, h('span', { text: 'If it is still not running, run the installer again. Your keys are kept.' }))));
      rows.push(h('button', { class: 'btn', type: 'button', text: 'Check again', onclick: function () { refresh(); } }));
    } else {
      rows.push(statusRow(true, 'The vault is running', plural(hp.keys || 0, 'key') + ' stored' + (hp.version ? ' · version ' + hp.version : '')));
      if (hp.outdated) {
        rows.push(statusRow(false, 'The vault is older than this app', 'Some settings here will not work until you run the installer again. Your keys are kept.'));
      }
      rows.push(s.approval.enabled
        ? statusRow(true, 'Approval on this Mac is on', 'Changes that allow more are confirmed with Touch ID or your Mac password.',
            h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Turn Off…', onclick: touchOff }))
        : s.approval.enrolled
          ? statusRow(false, 'Approval is set up, but this Mac’s key for it is missing', 'Nothing can be approved until it is set up again. You can set it up again, or turn it off.',
              h('span', { class: 'row-btns' },
                h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Set Up Again…', onclick: touchOn }),
                h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Turn Off…', onclick: touchOff })))
          : statusRow(null, 'Approval on this Mac is off', 'Changes that allow more cannot be made from this app until it is on.',
              s.approval.supported ? h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Turn On…', onclick: touchOn }) : null));
    }
    var out = [h('div', { class: 'sgroup' }, rows)];
    if (s && (s.unread || []).length) {
      out.push(h('p', { class: 'note', text: 'Could not be read from the vault just now: ' + s.unread.join(', ') + '.' }));
    }
    if (s && (s.alerts || []).length) {
      out.push(h('div', { class: 'sgroup' }, h('span', { class: 'label', text: 'Alerts' }),
        s.alerts.map(function (a) { return statusRow(false, a.message, (a.kind || '') + (a.ts ? ' · ' + when(new Date(a.ts * 1000).toISOString()) : '')); }),
        h('button', { class: 'btn', type: 'button', disabled: state.busy, text: 'Mark as Seen', onclick: ackAlerts })));
    }
    if (s && (s.standins || []).length) {
      out.push(h('div', { class: 'sgroup' }, h('span', { class: 'label', text: 'Stand-in keys' }),
        h('p', { class: 'note', text: 'A stand-in key was put into a file in place of a real one, so that a tool reading that file works through the vault. Revoking one stops that tool; the real key is untouched.' }),
        s.standins.map(function (k) {
          return statusRow(null, k.key + ' · ' + k.handle, (k.source || 'unknown file') + ' · ' + plural(k.today, 'request') + ' today',
            h('button', { class: 'btn danger', type: 'button', disabled: state.busy, text: 'Revoke',
              'aria-label': 'Revoke stand-in key ' + k.handle, onclick: function () { revokeStandin(k); } }));
        })));
    }
    if (s && s.removable) {
      out.push(h('div', { class: 'sgroup' }, h('span', { class: 'label', text: 'Remove' }), removalBox()));
    }
    return h('section', { class: 'list' }, h('div', { class: 'bar' }, h('h1', { class: 'grow', text: 'Status' })),
      h('div', { class: 'status-page' }, out,
        state.waiting && state.tab === 'status' ? h('p', { class: 'note', role: 'status', text: state.waiting }) : null));
  }
  function agentsView() {
    var s = state.setup || { agents: [] };
    return h('section', { class: 'list' },
      h('div', { class: 'bar' }, h('h1', { class: 'grow', text: 'Agents' })),
      h('div', { class: 'agents-page' },
        h('p', { class: 'muted', text: 'Set up each agent once. New sessions in any project use Agent Keychain. Key requests still follow each key’s rules and approval setting.' }),
        h('div', { class: 'wiz-agents' }, s.agents.map(agentRow)),
        state.wiz.msg ? h('p', { class: 'error', role: 'status', text: state.wiz.msg }) : null));
  }
  function restartNotice() {
    var n = attention();
    if (!n.old && n.shadowed) {
      return h('div', { class: 'notice', role: 'status' }, h('span', { class: 'dot', 'aria-hidden': 'true' }),
        h('span', { text: 'In ' + plural(n.shadowed, 'folder') + ', an older setting keeps sessions from reaching the vault.' }),
        h('button', { class: 'link', type: 'button', text: 'View in Agents', onclick: function () { state.tab = 'agents'; render(); } }));
    }
    if (!n.old) { return null; }
    return h('div', { class: 'notice', role: 'status' }, h('span', { class: 'dot', 'aria-hidden': 'true' }),
      h('span', { text: plural(n.old, n.label + 'session') + (n.old === 1 ? ' needs' : ' need') + ' restarting to use vault keys.' }),
      h('button', { class: 'link', type: 'button', text: 'View in Agents', onclick: function () { state.tab = 'agents'; render(); } }));
  }
  function findingRow(f) {
    var w = state.wiz, e = w.edits[f.id], result = w.results[f.id];
    function field(key, cls, placeholder) {
      return h('input', { class: 'field ' + cls, type: 'text', value: e[key], placeholder: placeholder,
        spellcheck: 'false', disabled: result === 'Added', 'aria-label': placeholder + ' for ' + f.key,
        oninput: function (ev) { e[key] = ev.target.value; } });
    }
    return h('div', { class: 'wiz-find' },
      h('input', { type: 'checkbox', checked: !!w.picked[f.id], disabled: w.busy || result === 'Added' || f.exists,
        'aria-label': 'Add ' + f.key,
        onchange: function (ev) { w.picked[f.id] = ev.target.checked; render(); } }),
      h('div', { class: 'wiz-find-main' },
        h('div', { class: 'wiz-find-head' },
          h('strong', { class: 'mono', text: f.key }),
          h('span', { class: 'muted', text: f.source })),
        h('div', { class: 'wiz-find-fields' },
          field('name', 'mono', 'name'), field('service', '', 'service'), field('domains', 'mono', 'allowed domain')),
        f.exists && !result ? h('span', { class: 'note', text: 'A key with this name is already in the vault.' }) : null,
        result ? h('span', { class: result === 'Added' ? 'note ok' : 'note', text: result }) : null,
        w.origin && w.origin[f.id] ? h('span', { class: w.origin[f.id].indexOf('Removed') === 0 ? 'note ok' : 'note warn', text: w.origin[f.id] }) : null));
  }

  var wizNav = { back: null, forward: null };
  var wizShown = -1;
  function setupView() {
    var w = state.wiz, s = state.setup, body = [];
    var title = '', lead = '', back = null, skip = null, primary = null, forward = null;
    function to(step) { return function () { wizGo(step); }; }
    if (w.step === 0) {
      title = 'Welcome to Agent Keychain';
      lead = 'Store API keys in a separate vault on this Mac. Agents can request approved uses of vault keys without reading their values, and you can see every request they make.';
      body.push(h('p', { class: 'wiz-status ' + (s.helper.answering ? 'ok' : 'error') },
        h('span', { class: 'dot ' + (s.helper.answering ? 'ok' : ''), 'aria-hidden': 'true' }),
        h('span', { text: s.helper.answering ? 'The vault is running.' : 'The vault is not answering. Run the installer again, then reopen this app.' })));
      if (s.helper.answering) { forward = to(1); }
      primary = { text: 'Get Started', fn: to(1), disabled: !s.helper.answering };
    } else if (w.step === 1) {
      title = 'Approve changes yourself';
      lead = 'Adding a key, or loosening how one may be used, has to be confirmed by you with Touch ID or your Mac password. An agent cannot do that for you.';
      back = to(0); forward = to(2);
      if (s.approval.enabled) {
        body.push(h('p', { class: 'wiz-status ok' }, h('span', { class: 'dot ok', 'aria-hidden': 'true' }), h('span', { text: 'Approval is set up on this Mac.' })));
        primary = { text: 'Continue', fn: to(2) };
      } else if (!s.approval.supported) {
        body.push(h('p', { class: 'note', text: s.approval.reason || 'Not available on this Mac.' }));
        primary = { text: 'Continue', fn: to(2) };
      } else {
        body.push(h('p', { class: 'note', text: 'Setting this up asks for your administrator password once.' }));
        skip = to(2);
        primary = { text: 'Set Up', fn: wizApproval };
      }
    } else if (w.step === 2) {
      title = 'Set up your AI agent';
      lead = 'Set up an agent once on this Mac. Every new session uses Agent Keychain automatically, in any project.';
      body.push(h('div', { class: 'wiz-agents' }, s.agents.map(agentRow)));
      body.push(h('p', { class: 'note', text: GRANT_NOTE }));
      back = to(1);
      if (s.connected) { forward = to(3); }
      primary = { text: 'Continue', fn: to(3), disabled: !s.connected };
    } else if (w.step === 3) {
      title = 'Bring in keys you already have';
      lead = 'Agent Keychain can look for keys in your shell start-up files and in .env files under your home folder. You choose which ones to add. Their values are never shown.';
      back = to(2); forward = to(4);
      var picked = (w.findings || []).filter(function (f) { return w.picked[f.id] && w.results[f.id] !== 'Added'; }).length;
      if (w.findings === null) {
        body.push(h('p', { class: 'note', text: 'macOS may ask whether this app may look in Documents, Desktop or Downloads.' }));
        if (s.approval.supported && !s.approval.enabled) {
          body.push(h('p', { class: 'note', text: 'Before adding keys, you’ll set up approval and confirm each key.' }));
        }
        skip = to(4);
        primary = { text: 'Search This Mac', fn: wizScan };
      } else if (!w.findings.length) {
        body.push(h('p', { class: 'note', text: 'No keys were found in the usual places. You can add keys by hand later.' }));
        primary = { text: 'Continue', fn: to(4) };
      } else {
        body.push(h('div', { class: 'wiz-list' }, w.findings.map(findingRow)));
        body.push(h('label', { class: 'chk' },
          h('input', { type: 'checkbox', checked: w.remove !== false, disabled: w.busy,
            onchange: function (ev) { w.remove = ev.target.checked; render(); } }),
          h('span', { text: 'Take each key out of its file once it is in the vault' })));
        body.push(h('p', { class: 'note', text: w.remove !== false
          ? 'The value in the file is replaced with moved-to-agent-keychain. Programs that read that file stop working until they use Agent Keychain. No backup is kept, and there is no undo.'
          : 'The keys stay readable in their files, where an agent can read them. The vault protects only what is not also somewhere else.' }));
        if (w.left.length) {
          body.push(h('p', { class: 'error', text: 'The keys you added are still in ' + w.left.join(', ') + '. An agent can read them there. Remove them from those files, and replace them at the service if an agent may already have seen them.' }));
        }
        // the button says both things it will do: the removal is asked for, not assumed
        if (picked) { skip = to(4); primary = { text: 'Add ' + plural(picked, 'Key') + (w.remove !== false ? ' and Remove from Files' : ''), fn: wizImport }; }
        else { primary = { text: 'Continue', fn: to(4) }; }
      }
    } else {
      title = 'You are set';
      lead = 'Keys you add appear under Keys. Every request an agent makes with them appears under Monitoring, including the ones that were refused.';
      var note = attention(), added = Object.keys(w.results).filter(function (k) { return w.results[k] === 'Added'; }).length;
      var lines = s.agents.filter(function (a) { return a.connected; }).map(function (a) { return [true, a.label + ' verified']; });
      lines.push([added > 0, added ? plural(added, 'key') + ' added' : 'No keys added yet. Add one under Keys.']);
      if (note.old) { lines.push([false, plural(note.old, 'older session') + ' to restart (see Agents)']); }
      body.push(h('div', { class: 'summary' }, lines.map(function (x) {
        return h('div', {}, h('span', { class: 'dot ' + (x[0] ? 'ok' : ''), 'aria-hidden': 'true' }), h('span', { text: x[1] }));
      })));
      back = to(3);
      primary = { text: 'Open Agent Keychain', fn: wizFinish };
    }
    if (w.busy) { back = null; forward = null; }
    wizNav = { back: back, forward: forward };

    var icon = document.querySelector('.brand svg').cloneNode(true);
    var dots = STEPS.map(function (name, i) {
      return h('span', { class: 'wiz-dot' + (i === w.step ? ' on' : i < w.step ? ' past' : '') });
    });
    var entering = wizShown !== w.step;
    wizShown = w.step;
    return h('section', { class: 'wiz', 'aria-label': 'Set-up' },
      h('div', { class: 'wiz-card' },
        h('div', { class: 'wiz-pane' + (entering ? ' enter' : '') },
          h('div', { class: 'wiz-icon', 'aria-hidden': 'true' }, icon),
          h('h1', { text: title }),
          h('p', { class: 'wiz-lead', text: lead }),
          h('div', { class: 'wiz-body' }, body),
          w.msg ? h('p', { class: 'note wiz-msg', role: 'status', text: w.msg }) : null),
        h('div', { class: 'wiz-foot' },
          h('div', { class: 'wiz-foot-side' },
            h('button', { class: 'btn ghost' + (w.step ? '' : ' unseen'), type: 'button', text: '‹  Back', disabled: !back,
              onclick: back || function () {} })),
          h('div', { class: 'wiz-dots', role: 'img', 'aria-label': 'Step ' + (w.step + 1) + ' of ' + STEPS.length + ': ' + STEPS[w.step] }, dots),
          h('div', { class: 'wiz-foot-side end' },
            skip ? h('button', { class: 'btn ghost', type: 'button', text: 'Later', disabled: w.busy, onclick: skip }) : null,
            h('button', { class: 'btn primary', type: 'button', text: primary.text + (primary.fn === wizFinish ? '' : '  ›'),
              disabled: w.busy || !!primary.disabled, onclick: primary.fn })))));
  }

  function render() {
    document.querySelector('.app').classList.toggle('in-setup', inSetup() && !state.fatal);
    if (inSetup() && !state.fatal) { main.textContent = ''; main.appendChild(setupView()); return; }
    document.getElementById('tab-keys').setAttribute('aria-pressed', state.tab === 'keys' ? 'true' : 'false');
    document.getElementById('tab-mon').setAttribute('aria-pressed', state.tab === 'mon' ? 'true' : 'false');
    document.getElementById('tab-agents').setAttribute('aria-pressed', state.tab === 'agents' ? 'true' : 'false');
    document.getElementById('tab-status').setAttribute('aria-pressed', state.tab === 'status' ? 'true' : 'false');
    var problems = statusProblems(), sbadge = document.getElementById('count-status');
    sbadge.textContent = problems ? String(problems) : '';
    sbadge.className = 'count bad';
    var need = attention(), badge = document.getElementById('count-agents');
    badge.textContent = need.old + need.waiting + need.shadowed ? String(need.old + need.waiting + need.shadowed) : '';
    badge.className = 'count warn';
    var foot = document.getElementById('side-foot');
    foot.textContent = '';
    if (state.info) {
      foot.appendChild(document.createTextNode(state.info.backend + ' · Local only'));
      foot.appendChild(h('br'));
      foot.appendChild(document.createTextNode((state.info.read_only ? 'Read-only · ' : '') + 'v' + state.info.version));
      if (state.setup) {
        foot.appendChild(h('br'));
        foot.appendChild(h('button', { class: 'link', type: 'button', text: 'Set-up guide',
          onclick: function () { state.wiz.replay = true; state.wiz.step = 0; state.wiz.msg = ''; render(); } }));
      }
    }
    main.textContent = '';
    if (state.fatal) { main.appendChild(emptyBlock('Not connected', state.fatal)); return; }
    var old = state.tab === 'keys' ? restartNotice() : null;
    if (old) { main.appendChild(old); }
    var bar = pendingBar();
    if (bar) { main.appendChild(bar); }
    main.appendChild(state.tab === 'keys' ? keysView() : state.tab === 'agents' ? agentsView()
      : state.tab === 'status' ? statusView() : monView());
  }

  function typing() {
    var el = document.activeElement;
    return !!el && main.contains(el) && (el.tagName === 'INPUT' || el.tagName === 'SELECT');
  }

  document.addEventListener('keydown', function (ev) {
    // the set-up steps also turn with the arrow keys, wherever turning is allowed
    if (!inSetup() || state.fatal || ev.metaKey || ev.ctrlKey || ev.altKey) { return; }
    var el = document.activeElement;
    if (el && (el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA')) { return; }
    if (ev.key === 'ArrowLeft' && wizNav.back) { ev.preventDefault(); wizNav.back(); }
    if (ev.key === 'ArrowRight' && wizNav.forward) { ev.preventDefault(); wizNav.forward(); }
  });

  document.getElementById('tab-keys').addEventListener('click', function () { state.tab = 'keys'; render(); });
  document.getElementById('tab-mon').addEventListener('click', function () { state.tab = 'mon'; render(); });
  document.getElementById('tab-agents').addEventListener('click', function () { state.tab = 'agents'; state.wiz.msg = ''; render(); });
  document.getElementById('tab-status').addEventListener('click', function () { state.tab = 'status'; render(); loadStatus().then(render); });

  if (!token) {
    state.fatal = 'This window is not signed in. Close it and open Agent Keychain again.';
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
        ? 'This window is not signed in. Close it and open Agent Keychain again.'
        : 'Agent Keychain is not answering. Close this window and open the app again.';
      render();
    });
  }
  start();
  setInterval(function () {
    // Only a rejected token is final; an unreachable server is retried.
    if (state.signedOut || state.busy || state.panel === 'add' || typing() || document.hidden) { return; }
    if (inSetup()) { return; }
    if (state.info) { refresh(); } else { start(); }
  }, 5000);
  setInterval(function () {
    // while the human restarts their agent, watch for the vault to see it
    if (!inSetup() || state.wiz.step !== 2 || state.wiz.busy || state.signedOut) { return; }
    loadSetup().then(renderIfChanged, function () {});
  }, 2000);
}());
