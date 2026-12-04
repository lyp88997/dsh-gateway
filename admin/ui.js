
(function () {
  'use strict';
  var TABS = [
    { id: 'overview', name: '概览' },
    { id: 'routes', name: '路由' },
    { id: 'upgrade', name: '升级' },
    { id: 'logs', name: '日志' },
    { id: 'security', name: '安全' }
  ];
  var S = {
    tab: (location.hash || '').replace('#', '') || 'overview',
    state: null, ps: null, versions: null, upg: null,
    logs: { source: 'req', lines: [] },
    logAuto: true, upgSince: 0, upgLines: [], busy: false, boot: null, sec: null
  };

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function el(tag, attrs, html) {
    var a = '';
    Object.keys(attrs || {}).forEach(function (k) {
      if (attrs[k] === false || attrs[k] == null) return;
      a += ' ' + k + (attrs[k] === true ? '' : '="' + esc(attrs[k]) + '"');
    });
    return '<' + tag + a + '>' + (html || '') + '</' + tag + '>';
  }
  function bytes(n) {
    n = Number(n) || 0;
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
    return n + ' B';
  }
  function ago(sec) {
    sec = Math.max(0, Math.round(Number(sec) || 0));
    if (sec < 60) return sec + ' 秒';
    if (sec < 3600) return Math.round(sec / 60) + ' 分钟';
    if (sec < 86400) return (sec / 3600).toFixed(1) + ' 小时';
    return Math.round(sec / 86400) + ' 天';
  }
  function getJson(url) {
    return fetch(url, { cache: 'no-store', headers: { accept: 'application/json' } })
      .then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });
  }
  function postJson(url, body) {
    return fetch(url, {
      method: 'POST', cache: 'no-store',
      headers: { 'content-type': 'application/json', 'x-admin-action': '1' },
      body: JSON.stringify(body || {})
    }).then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });
  }

  function toast(msg, kind) {
    var box = document.getElementById('toasts');
    var d = document.createElement('div');
    d.className = 'toast ' + (kind || '');
    d.textContent = msg;
    box.appendChild(d);
    setTimeout(function () { d.style.opacity = '0'; d.style.transition = 'opacity .3s'; }, 3200);
    setTimeout(function () { if (d.parentNode) d.parentNode.removeChild(d); }, 3600);
  }
  function modal(title, bodyHtml, okText, onOk, danger) {
    var mask = document.createElement('div');
    mask.className = 'mask';
    mask.innerHTML = '<div class="modal"><h3>' + esc(title) + '</h3><div class="mbody">' + bodyHtml + '</div>' +
      '<div class="row" style="justify-content:flex-end;margin-top:16px">' +
      '<button class="ghost" data-m="cancel">取消</button>' +
      '<button class="' + (danger ? 'danger' : 'primary') + '" data-m="ok">' + esc(okText || '确定') + '</button></div></div>';
    document.body.appendChild(mask);
    function close() { if (mask.parentNode) mask.parentNode.removeChild(mask); }
    mask.addEventListener('click', function (e) {
      var t = e.target;
      if (t === mask || t.getAttribute('data-m') === 'cancel') close();
      if (t.getAttribute('data-m') === 'ok') { close(); onOk && onOk(); }
    });
  }

  // ---------------------------------------------------------------- layout
  function statusPill() {
    var token = S.boot && S.boot.token;
    var cls = S.busy ? 'wait' : (token ? 'on' : 'off');
    var text = S.busy ? '正在重启' : (token ? 'DSH 在线' : 'DSH 未就绪');
    var ver = S.state && S.state.dshVersion ? ' · ' + esc(S.state.dshVersion) : '';
    return '<span class="pill"><span class="dot ' + cls + '"></span>' + text + ver + '</span>';
  }
  function layout() {
    var nav = TABS.map(function (t) {
      return '<button data-tab="' + t.id + '" class="' + (S.tab === t.id ? 'on' : '') + '">' + t.name + '</button>';
    }).join('');
    document.getElementById('root').innerHTML =
      '<header class="top"><div class="top-in">' +
      '<div class="brand"><span class="logo">DSH</span>网关控制台</div>' +
      '<span class="host">' + esc(window.__ADMIN__.host) + '</span>' +
      '<span class="spacer"></span>' +
      '<span id="statuspill">' + statusPill() + '</span>' +
      '<button class="primary" data-act="restart">重启 DSH</button>' +
      '<a class="pill" href="/" target="_blank" rel="noreferrer">打开站点 ↗</a>' +
      '</div></header>' +
      '<div class="wrap"><nav class="tabs">' + nav + '</nav><main id="view"></main></div>';
    render();
  }

  function render() {
    var v = document.getElementById('view');
    if (!v) return;
    if (S.tab === 'routes') renderRoutes(v);
    else if (S.tab === 'upgrade') renderUpgrade(v);
    else if (S.tab === 'logs') renderLogs(v);
    else if (S.tab === 'security') renderSecurity(v);
    else renderOverview(v);
  }

  // ---------------------------------------------------------------- overview
  function renderOverview(v) {
    var st = S.state || {};
    var ps = S.ps || {};
    var mem = ps.mem || {};
    var token = S.boot && S.boot.token;
    var cards = [
      ['DSH 进程', token ? '在线' : (S.busy ? '重启中' : '未就绪'),
        'pid ' + ((ps.launcher && ps.launcher.dsh) || st.dshPid || '-') + '，端口 ' + esc(st.dsh || '')],
      ['DSH 版本', esc(st.dshVersion || '-'), '根目录 package.json'],
      ['容器 CPU 上限', esc(ps.cpuMax || '-'), '宿主负载 ' + ((ps.loadavg || []).slice(0, 3).join(' / ') || '-')],
    ];
    var procs = (ps.procs || []).slice(0, 10).map(function (p) {
      return '<tr><td class="mono">' + esc(p.pid) + '</td><td class="mono">' + (Number(p.pct) || 0).toFixed(1) + '%</td>' +
        '<td class="mono">' + esc(p.rssMB) + ' MB</td><td class="mono">' + esc(p.comm) + '</td></tr>';
    }).join('');
    var routes = (st.routes || []).map(function (r) {
      return '<tr><td class="mono">' + esc(r.host) + '</td><td class="mono">' + esc(r.target) + '</td>' +
        '<td>' + esc(r.auth) + '</td><td>' + (r.ws ? '是' : '否') + '</td><td>' + esc(r.note) + '</td></tr>';
    }).join('');
    v.innerHTML =
      '<div class="grid g4">' + cards.map(function (c) {
        return '<div class="card stat"><div class="k">' + c[0] + '</div><div class="v">' + c[1] + '</div>' +
          '<div class="s">' + c[2] + '</div></div>';
      }).join('') + '</div>' +
      '<div class="grid g2 sec">' +
      '<div class="card"><h2>服务器进程</h2><p class="hint">按近 0.4 秒 CPU 占用排序；loadavg 是宿主机的口径。</p>' +
      '<div class="tbl-wrap"><table><thead><tr><th>PID</th><th>CPU</th><th>内存</th><th>进程</th></tr></thead><tbody>' +
      (procs || '<tr><td colspan="4" class="empty">暂无数据</td></tr>') + '</tbody></table></div>' +
      '<div class="row" style="margin-top:12px"><button class="sm" data-act="refresh">刷新</button>' +
      '<span class="hint" style="margin:0">' + (ps.launcher ? 'launcher pid ' + esc(ps.launcher.pid) + ' · komari pid ' + esc(ps.launcher.komari || '-') : '') + '</span></div></div>' +
      '<div class="card"><h2>转发规则</h2><p class="hint">表里没有的域名一律回 dsh（安全默认）。</p>' +
      '<div class="tbl-wrap"><table><thead><tr><th>域名</th><th>后端</th><th>鉴权</th><th>WS</th><th>备注</th></tr></thead><tbody>' +
      (routes || '<tr><td colspan="5" class="empty">暂无</td></tr>') + '</tbody></table></div></div>' +
      '</div>';
  }

  // ---------------------------------------------------------------- routes
  // Rows are cards, not table cells: on a phone a five-column table squeezes every
  // input down to a few characters ("free-c", "127.0."). Labels sit above the fields
  // and the grid collapses to two columns under 720px.
  function authOptions(cur) {
    return ['dsh', 'gate', 'none'].map(function (a) {
      return '<option value="' + a + '"' + (cur === a ? ' selected' : '') + '>' + a + '</option>';
    }).join('');
  }
  function routeRow(r, i) {
    r = r || {};
    return '<div class="rt" data-row="' + i + '">' +
      '<label class="fld f-host"><span>域名</span>' +
      '<input type="text" data-f="host" value="' + esc(r.host || '') + '" placeholder="new.example.com"></label>' +
      '<label class="fld f-target"><span>后端</span>' +
      '<input type="text" data-f="target" value="' + esc(r.target || '127.0.0.1:3080') + '"></label>' +
      '<label class="fld f-auth"><span>鉴权</span><select data-f="auth">' + authOptions(r.auth || 'dsh') + '</select></label>' +
      '<label class="fld f-ws"><span>WS</span><input type="checkbox" data-f="ws"' + (r.ws ? ' checked' : '') + '></label>' +
      '<label class="fld f-note"><span>备注</span>' +
      '<input type="text" data-f="note" value="' + esc(r.note || '') + '"></label>' +
      '<button class="sm ghost f-del" data-act="delrow" data-i="' + i + '">删除</button></div>';
  }
  function renderRoutes(v) {
    var rows = ((S.state && S.state.routes) || []).map(routeRow).join('');
    v.innerHTML =
      '<div class="card"><h2>按域名转发</h2>' +
      '<p class="hint">保存后立刻生效，不用重启。后端只能是 127.0.0.1:PORT，且不能用公网端口；指向 dsh 端口的条目一律走 dsh 登录态。</p>' +
      '<div id="rt">' + (rows || '<p class="empty">还没有路由，点下面「添加一行」</p>') + '</div>' +
      '<div class="row" style="margin-top:14px">' +
      '<button class="sm" data-act="addrow">添加一行</button>' +
      '<button class="primary" data-act="save">保存并生效</button>' +
      '<button data-act="probe">探测后端</button>' +
      '<button class="ghost" data-act="reset">从备份恢复</button>' +
      '<span id="rmsg" class="hint" style="margin:0"></span></div></div>';
  }
  function collectRoutes() {
    var out = [];
    document.querySelectorAll('#rt [data-row]').forEach(function (tr) {
      var o = {};
      tr.querySelectorAll('[data-f]').forEach(function (inp) {
        var f = inp.getAttribute('data-f');
        o[f] = inp.type === 'checkbox' ? inp.checked : inp.value.trim();
      });
      if (o.host) out.push(o);
    });
    return { version: 1, default: 'dsh', routes: out };
  }
  function say(msg, bad) {
    var n = document.getElementById('rmsg');
    if (n) { n.textContent = msg; n.style.color = bad ? 'var(--bad)' : 'var(--dim)'; }
    else toast(msg, bad ? 'bad' : '');
  }

  // ---------------------------------------------------------------- upgrade
  function renderUpgrade(v) {
    var st = S.state || {};
    var vs = S.versions || {};
    var up = S.upg || { phase: 'idle' };
    var tags = vs.tags || {};
    var chips = ['latest', 'next', 'alpha'].map(function (k) {
      if (!tags[k]) return '';
      var on = up.to === tags[k];
      return '<span class="chip' + (on ? ' on' : '') + '" data-act="pick" data-v="' + esc(tags[k]) + '">' +
        k + ' ' + esc(tags[k]) + '</span>';
    }).join(' ');
    var opts = (vs.versions || []).map(function (x) {
      return '<option value="' + esc(x.v) + '"' + (up.to === x.v ? ' selected' : '') + '>' + esc(x.v) +
        (x.at ? '  · ' + esc(String(x.at).slice(0, 10)) : '') + '</option>';
    }).join('');
    var steps = ['preparing', 'stopping', 'installing', 'verifying', 'starting', 'done'];
    var order = steps.indexOf(up.phase);
    var stepHtml = steps.map(function (s, i) {
      var cls = 'step';
      if (up.phase === 'failed') cls += (i <= Math.max(0, order) ? ' bad' : '');
      else if (up.phase === 'done') cls += ' ok';
      else if (i === order) cls += ' on';
      else if (i < order) cls += ' ok';
      var name = { preparing: '准备', stopping: '停服务', installing: '安装', verifying: '校验', starting: '启动', done: '完成' }[s];
      return '<span class="' + cls + '">' + name + '</span>';
    }).join('');
    var busy = up.busy || up.phase === 'installing' || up.phase === 'stopping' || up.phase === 'starting' || up.phase === 'verifying';
    var log = (S.upgLines || []).map(function (l) {
      var cls = /FAILED|failed|MISSING|WARNING/.test(l) ? 'l-warn' : (/^\$ /.test(l) ? 'l-dim' : '');
      return '<span class="' + cls + '">' + esc(l) + '</span>';
    }).join('\n');
    v.innerHTML =
      '<div class="grid g2">' +
      '<div class="card"><h2>当前版本</h2><p class="hint">运行中的 DSH 来自根目录 package.json。</p>' +
      '<div class="ver">' + esc(st.dshVersion || '-') + '</div>' +
      '<p class="hint" style="margin-top:10px">升级会改写 /package.json 并执行 npm install，然后重启 DSH；期间站点不可用，最坏约 10 分钟。</p>' +
      '<div class="warnbox">本网关不提供回滚：升级失败时新版本会留在磁盘上，页面会给出失败原因和日志。要换回去只能手动改回版本号再升一次。</div>' +
      '</div>' +
      '<div class="card"><h2>选择目标版本</h2><p class="hint">版本列表来自容器自己查询 npm（npmmirror 优先）。</p>' +
      '<div class="row" style="margin-bottom:10px">' + (chips || '<span class="hint">标签读取中…</span>') + '</div>' +
      '<select id="verpick"' + (busy ? ' disabled' : '') + ' style="margin-bottom:12px">' + (opts || '<option>版本列表不可用</option>') + '</select>' +
      '<div class="row"><button class="primary" data-act="upgrade"' + (busy ? ' disabled' : '') + '>开始升级</button>' +
      '<button class="sm" data-act="reloadVersions"' + (busy ? ' disabled' : '') + '>重新读取版本</button></div>' +
      '<p class="hint" style="margin:10px 0 0">' + (vs.error ? '版本接口错误：' + esc(vs.error) : '') + '</p></div>' +
      '</div>' +
      '<div class="card sec"><h2>升级进度</h2><div class="steps">' + stepHtml + '</div>' +
      '<pre class="log" id="uplog">' + (log || '（还没有升级记录）') + '</pre>' +
      (up.error ? '<p class="hint" style="color:var(--bad);margin-top:10px">失败：' + esc(up.error) + '</p>' : '') +
      '</div>';
    var sel = document.getElementById('verpick');
    if (sel) sel.addEventListener('change', function () { S.pick = sel.value; });
  }

  // ---------------------------------------------------------------- logs
  function renderLogs(v) {
    var srcs = [['req', '请求日志'], ['dsh', 'DSH 日志'], ['upgrade', '升级日志']];
    var lines = (S.logs.lines || []).map(function (l) {
      var cls = /fail|error|uncaught| 50[0-9] /.test(String(l)) ? 'l-err' : '';
      return '<span class="' + cls + '">' + esc(l) + '</span>';
    }).join('\n');
    v.innerHTML =
      '<div class="card"><div class="row" style="justify-content:space-between">' +
      '<div class="row">' + srcs.map(function (s) {
        return '<button class="sm' + (S.logs.source === s[0] ? ' primary' : '') + '" data-act="src" data-v="' + s[0] + '">' + s[1] + '</button>';
      }).join('') + '</div>' +
      '<div class="row"><label class="hint" style="margin:0"><input type="checkbox" id="auto"' + (S.logAuto ? ' checked' : '') +
      '> 自动刷新</label><button class="sm" data-act="refreshlogs">刷新</button></div></div>' +
      '<pre class="log" style="margin-top:12px" id="logbox">' + (lines || '（空）') + '</pre></div>';
    var chk = document.getElementById('auto');
    if (chk) chk.addEventListener('change', function () { S.logAuto = chk.checked; if (chk.checked) loadLogs(); });
  }

  // ---------------------------------------------------------------- data
  function boot() {
    return getJson('/__boot').then(function (r) { S.boot = r.body || {}; }).catch(function () { S.boot = {}; });
  }
  function loadState() {
    return getJson('/__admin/state').then(function (r) {
      if (r.body && r.body.ok) {
        S.state = r.body;
        if (!S.pick && r.body.routes && r.body.routes.length) S.pick = '';
      }
    });
  }
  function loadPs() { return getJson('/__admin/ps').then(function (r) { if (r.body) S.ps = r.body; }).catch(function () {}); }
  function loadVersions() {
    return getJson('/__admin/versions').then(function (r) { if (r.body) S.versions = r.body; }).catch(function () { S.versions = { error: '读取失败' }; });
  }
  function loadUpgrade() {
    return getJson('/__admin/upgrade/status?since=' + S.upgSince).then(function (r) {
      if (!r.body || !r.body.ok) return;
      var b = r.body;
      S.upg = b;
      if (b.lines && b.lines.length) S.upgLines = (S.upgLines || []).concat(b.lines).slice(-400);
      S.upgSince = b.since;
      if (b.busy) setTimeout(pollUpgrade, 2000);
    }).catch(function () {});
  }
  function pollUpgrade() {
    loadUpgrade().then(function () {
      if (S.tab === 'upgrade') render();
    });
  }
  function loadLogs() {
    var src = S.logs.source;
    return getJson('/__admin/logs?source=' + encodeURIComponent(src) + '&lines=300').then(function (r) {
      if (r.body && r.body.lines) {
        S.logs.lines = r.body.lines;
        var box = document.getElementById('logbox');
        if (box) { box.innerHTML = S.logs.lines.map(function (l) {
          var cls = /fail|error|uncaught| 50[0-9] /.test(String(l)) ? 'l-err' : '';
          return '<span class="' + cls + '">' + esc(l) + '</span>';
        }).join('\n'); box.scrollTop = box.scrollHeight; }
      }
    }).catch(function () {});
  }

  // ---------------------------------------------------------------- actions
  function doRestart() {
    modal('重启 DSH', '<p>重启会轮换登录 token：当前浏览器会自动跳到新地址，其它设备需要重新登录一次。</p>' +
      '<p>正在安装插件时不要重启，dshmarket 会把该操作标为已取消。</p>', '立即重启', function () {
      postJson('/__admin/restart').then(function (r) {
        if (r.status === 202) { startRestartWatch(); } else { toast('重启失败：' + (r.body.reason || r.status), 'bad'); }
      }).catch(function (e) { toast('请求失败：' + e, 'bad'); });
    }, true);
  }
  function startRestartWatch() {
    S.busy = true;
    var ev = document.createElement('div');
    ev.className = 'mask';
    ev.innerHTML = '<div class="modal"><h3>正在重启 DSH</h3>' +
      '<p id="rm">已停止 dsh，正在拉起新进程。这个页面由网关提供，所以刷新不会断。</p>' +
      '<div class="steps"><span class="step on" id="rs">等待启动令牌…</span></div>' +
      '<pre class="log" id="rl" style="max-height:200px">等待中</pre>' +
      '<div class="row" style="justify-content:flex-end;margin-top:14px"><button class="ghost" data-m="cancel">关闭</button>' +
      '<button class="primary" data-m="open" disabled>打开站点</button></div></div>';
    document.body.appendChild(ev);
    var t0 = Date.now();
    function close() { if (ev.parentNode) ev.parentNode.removeChild(ev); }
    ev.addEventListener('click', function (e) {
      var m = e.target.getAttribute('data-m');
      if (m === 'cancel' || e.target === ev) close();
      if (m === 'open' && ev.__token) location.href = '/?token=' + encodeURIComponent(ev.__token);
    });
    (function tick() {
      getJson('/__boot').then(function (r) {
        var j = r.body || {};
        var secs = Math.round((Date.now() - t0) / 1000);
        if (j.token) {
          S.busy = false;
          ev.__token = j.token;
          document.getElementById('rm').textContent = '已就绪，用时 ' + secs + ' 秒。';
          var rs = document.getElementById('rs');
          rs.className = 'step ok'; rs.textContent = '完成';
          var btn = ev.querySelector('[data-m="open"]');
          btn.disabled = false;
          loadState().then(render);
          return;
        }
        document.getElementById('rs').textContent = '等待启动令牌… ' + secs + 's';
        document.getElementById('rl').textContent = 'dsh 还在初始化（冷启动通常 2-7 分钟）。\n' +
          (j.pid ? 'launcher pid ' + j.pid : 'launcher 未响应') + '\n刷新页面不会中断重启。';
        setTimeout(tick, 3000);
      }).catch(function () { setTimeout(tick, 4000); });
    })();
  }
  function doUpgrade() {
    var sel = document.getElementById('verpick');
    var v = (sel && sel.value) || S.pick || '';
    if (!v) return toast('先选择一个版本', 'warn');
    modal('升级 DSH 到 ' + v, '<p>将执行：改写 /package.json → 停止 DSH → npm install → 校验 → 启动。整个站点会在期间不可用。</p>' +
      '<p>没有回滚：失败后需要手动改回版本号再升一次。确认继续？</p>', '开始升级', function () {
      postJson('/__admin/upgrade', { version: v }).then(function (r) {
        if (r.status === 202) {
          S.upgLines = [];
          S.upgSince = 0;
          S.tab = 'upgrade';
          location.hash = '#upgrade';
          toast('已开始升级，进度会实时显示', 'ok');
          pollUpgrade();
        } else toast('无法开始：' + (r.body.error || r.status), 'bad');
      }).catch(function (e) { toast('请求失败：' + e, 'bad'); });
    }, true);
  }


  // ---------------------------------------------------------------- security
  // Everything here rides the gate session that is already open, so there is no
  // second password to remember. The server re-checks the current password and a
  // fresh TOTP code on every write; this pane only collects them.
  function renderSecurity(v) {
    var q = S.sec && S.sec.qr;
    v.innerHTML =
      '<div class="card"><h2>登录凭据</h2>' +
      '<p class="hint">改的是网关自己的访问密码和动态口令，不是 DSH 的。保存后立刻生效，其它已登录的设备会在下一次请求时退出。</p>' +
      '<div class="row" style="flex-wrap:wrap;gap:12px">' +
      '<label class="fld" style="min-width:230px"><span>当前访问密码</span>' +
      '<input type="password" id="curpw" autocomplete="current-password"></label>' +
      '<label class="fld" style="min-width:170px"><span>当前动态口令</span>' +
      '<input type="text" id="curcode" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="123456"></label>' +
      '</div>' +
      '<div class="row" style="flex-wrap:wrap;gap:12px;margin-top:12px">' +
      '<label class="fld" style="min-width:230px"><span>新访问密码（至少 12 位）</span>' +
      '<input type="password" id="newpw" autocomplete="new-password"></label>' +
      '<label class="fld" style="min-width:230px"><span>再输一次</span>' +
      '<input type="password" id="newpw2" autocomplete="new-password"></label>' +
      '</div>' +
      '<label class="fld" style="margin-top:12px"><span>同时更换动态口令</span>' +
      '<input type="checkbox" id="rotate"></label>' +
      '<div class="row" style="margin-top:14px">' +
      '<button class="primary" data-act="savecred">保存</button>' +
      '<span id="smsg" class="hint" style="margin:0"></span></div>' +
      (q
        ? '<div style="margin-top:20px"><p class="hint">新的动态口令已经生效。用验证器扫这个码，或者手动输入下面的密钥；旧口令当场作废。</p>' +
          '<div style="background:#fff;padding:10px;border-radius:8px;display:inline-block;line-height:0">' + q.svg + '</div>' +
          '<p class="mono" style="word-break:break-all;margin-top:10px">' + esc(q.secret) + '</p></div>'
        : '') +
      '</div>';
  }

  function secSay(msg, bad) {
    var n = document.getElementById('smsg');
    if (n) { n.textContent = msg; n.style.color = bad ? 'var(--bad)' : 'var(--dim)'; }
    else toast(msg, bad ? 'bad' : '');
  }

  function saveCredentials() {
    var g = function (id) { var n = document.getElementById(id); return n ? n.value : ''; };
    var curpw = g('curpw');
    var curcode = g('curcode').replace(/\s/g, '');
    var newpw = g('newpw');
    var newpw2 = g('newpw2');
    var rot = document.getElementById('rotate');
    if (newpw.length < 12) return secSay('新密码至少 12 位', true);
    if (newpw !== newpw2) return secSay('两次输入的新密码不一致', true);
    secSay('保存中…');
    postJson('/__admin/credentials', {
      currentPassword: curpw,
      currentCode: curcode,
      newPassword: newpw,
      rotateTotp: !!(rot && rot.checked)
    }).then(function (r) {
      if (r.status !== 200) return secSay('失败：' + (r.body.error || r.status), true);
      S.sec = { qr: r.body.qrSvg ? { svg: r.body.qrSvg, secret: r.body.secret } : null };
      render();
      toast(r.body.totpChanged ? '密码和动态口令都已更换' : '访问密码已更换', 'ok');
    }).catch(function (err) { secSay('请求失败：' + err, true); });
  }

  function bindActions() {
    document.addEventListener('click', function (e) {
      var t = e.target.closest ? e.target.closest('[data-act]') : null;
      var tabBtn = e.target.closest ? e.target.closest('[data-tab]') : null;
      if (tabBtn) {
        S.tab = tabBtn.getAttribute('data-tab');
        location.hash = '#' + S.tab;
        layout();
        if (S.tab === 'logs') loadLogs();
        if (S.tab === 'upgrade') { if (!S.versions) loadVersions().then(render); else render(); loadUpgrade(); }
        return;
      }
      if (!t) return;
      var act = t.getAttribute('data-act');
      if (act === 'restart') return doRestart();
      if (act === 'savecred') return saveCredentials();
      if (act === 'refresh') {
        Promise.all([loadState(), loadPs(), boot()]).then(render);
        return;
      }
      if (act === 'addrow') {
        var tb = document.getElementById('rt');
        var empty = tb.querySelector('.empty');
        if (empty) tb.innerHTML = '';
        var i = tb.querySelectorAll('[data-row]').length;
        var box = document.createElement('div');
        box.innerHTML = routeRow({ host: '', target: '127.0.0.1:3080', auth: 'dsh', ws: true, note: '' }, i);
        tb.appendChild(box.firstChild);
        return;
      }
      if (act === 'delrow') {
        var row = t.closest('[data-row]');
        if (row) row.parentNode.removeChild(row);
        return;
      }
      if (act === 'save') {
        var obj = collectRoutes();
        if (!obj.routes.length) return say('至少保留一行', true);
        say('保存中…');
        postJson('/__admin/save', obj).then(function (r) {
          if (r.status === 200) { say('已保存 ' + (r.body.routes || 0) + ' 条，立即生效'); toast('路由已生效', 'ok'); loadState().then(render); }
          else say('失败：' + (r.body.error || r.status), true);
        }).catch(function (err) { say('请求失败：' + err, true); });
        return;
      }
      if (act === 'probe') {
        say('探测中…');
        postJson('/__admin/probe', { routes: collectRoutes().routes }).then(function (r) {
          if (r.status !== 200) return say('失败：' + (r.body.error || r.status), true);
          var txt = (r.body.results || []).map(function (x) {
            return x.host + ' → ' + x.target + ' ' + (x.ok ? 'OK ' + x.rttMs + 'ms' : 'FAIL ' + (x.error || ''));
          }).join(' · ');
          say(txt);
        }).catch(function (err) { say('请求失败：' + err, true); });
        return;
      }
      if (act === 'reset') {
        modal('从备份恢复路由表', '<p>这会用上一次保存前的备份覆盖当前表，立即生效。</p>', '恢复', function () {
          postJson('/__admin/reset').then(function (r) {
            if (r.status === 200) { toast('已恢复', 'ok'); loadState().then(render); }
            else toast('失败：' + (r.body.error || r.status), 'bad');
          });
        });
        return;
      }
      if (act === 'reloadVersions') { S.versions = null; loadVersions().then(render); return; }
      if (act === 'upgrade') return doUpgrade();
      if (act === 'pick') {
        var sel = document.getElementById('verpick');
        if (sel) sel.value = t.getAttribute('data-v');
        return;
      }
      if (act === 'src') { S.logs.source = t.getAttribute('data-v'); loadLogs().then(render); return; }
      if (act === 'refreshlogs') { loadLogs(); return; }
    });
    document.addEventListener('change', function (e) {
      if (e.target.id === 'verpick') S.pick = e.target.value;
    });
  }

  function start() {
    layout();
    bindActions();
    boot().then(function () {
      loadState().then(function () {
        document.getElementById('statuspill').innerHTML = statusPill();
        render();
      });
    });
    loadPs().then(render);
    setInterval(function () {
      boot().then(function () {
        var n = document.getElementById('statuspill');
        if (n) n.innerHTML = statusPill();
      });
      if (S.tab === 'overview') { loadPs().then(function () { if (S.tab === 'overview') render(); }); }
      if (S.tab === 'logs' && S.logAuto) loadLogs();
    }, 5000);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
