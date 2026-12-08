// ------------------------------------------------------------------ dsh upgrade
// The launcher owns the dsh child, so it can do a version bump without any shell:
// rewrite /package.json, run npm, sanity-check the new tree with --dump-config, start
// it and wait for the launch token. There is deliberately NO rollback: the user asked
// for the smaller footprint, so a failed upgrade stays visible in the log instead of
// silently reinstalling the old tree.
const REGISTRY_HOSTS = ['registry.npmmirror.com', 'registry.npmjs.org'];
const UPGRADE_LOG = path.join(ROOT, 'upgrade.log');
const UPGRADE_STATE = path.join(ROOT, 'upgrade.state.json');
let upgradeLogWrites = 0;
const NPM_CMD = process.env.LAUNCH_NPM || 'npm';
const UPGRADE_READY_MS = Number(process.env.LAUNCH_UPGRADE_READY_MS || 300000);
let upgradeMode = false;
let upgradeState = {
  phase: 'idle', from: '', to: '', error: '', failedAt: '', note: '',
  startedAt: 0, endedAt: 0, lines: [], base: 0, pid: 0, npmPid: 0,
};
let upgradeVersions = { at: 0, json: null, error: '' };

function currentDshVersion() {
  try {
    const p = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    const d = p && p.dependencies && p.dependencies['@deepseek-ai/dsh'];
    return d ? String(d) : '';
  } catch (e) { return ''; }
}
function installedDshVersion() {
  try {
    const p = JSON.parse(fs.readFileSync(path.join(ROOT, 'node_modules', '@deepseek-ai', 'dsh', 'package.json'), 'utf8'));
    return p && p.version ? String(p.version) : '';
  } catch (e) { return ''; }
}
let runningVersionProbe = { at: 0, v: '', busy: false };
function runningDshVersion() {
  if (runningVersionProbe.v && Date.now() - runningVersionProbe.at < 60 * 1000) return runningVersionProbe.v;
  if (!runningVersionProbe.busy && fs.existsSync(BIN)) {
    runningVersionProbe.busy = true;
    try {
      const c = spawn(process.execPath, [BIN, '--version'], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      const guard = setTimeout(() => { try { c.kill('SIGKILL'); } catch (e) {} }, 4000);
      if (guard.unref) guard.unref();
      c.stdout.on('data', (d) => { out += d.toString('utf8'); });
      c.on('close', () => { clearTimeout(guard); runningVersionProbe = { at: Date.now(), v: out.trim().split(/\s+/).pop() || '', busy: false }; });
      c.on('error', () => { runningVersionProbe.busy = false; });
    } catch (e) { runningVersionProbe.busy = false; }
  }
  return runningVersionProbe.v || installedDshVersion();
}
function displayDshVersion() {
  return runningDshVersion() || installedDshVersion() || currentDshVersion();
}

function upgLog(line) {
  const s = String(line == null ? '' : line).replace(/[\r\n]+$/, '');
  if (!s) return;
  upgradeState.lines.push(s);
  if (upgradeState.lines.length > 800) {
    const drop = upgradeState.lines.length - 800;
    upgradeState.lines.splice(0, drop);
    upgradeState.base = (upgradeState.base || 0) + drop;
  }
  try { fs.appendFileSync(UPGRADE_LOG, s + String.fromCharCode(10)); } catch (e) {}
  if (++upgradeLogWrites % 200 === 0) {
    try {
      const st = fs.statSync(UPGRADE_LOG);
      if (st.size > 2 * 1024 * 1024) {
        const text = fs.readFileSync(UPGRADE_LOG, 'utf8');
        fs.writeFileSync(UPGRADE_LOG, text.slice(-512 * 1024));
      }
    } catch (e) {}
  }
}

function upgPhase(phase, note) {
  upgradeState.phase = phase;
  upgradeState.note = String(note || '');
  upgLog('[' + phase + '] ' + (note || ''));
  saveUpgradeState();
}

function upgFail(msg) {
  const at = upgradeState.phase;
  upgradeState.phase = 'failed';
  upgradeState.failedAt = at === 'failed' ? (upgradeState.failedAt || 'preparing') : at;
  upgradeState.error = String(msg || 'failed');
  upgradeState.endedAt = Date.now();
  upgLog('FAILED: ' + upgradeState.error);
  saveUpgradeState();
  const back = upgradeState.from;
  if (back) {
    try {
      if (currentDshVersion() !== back) { writeManifest(back); upgLog('package.json restored to ' + back); }
    } catch (e) { upgLog('cannot restore package.json: ' + e.message); }
  }
}

function pidAlive(p) {
  const n = Number(p) || 0;
  if (n <= 0) return false;
  try { return fs.existsSync('/proc/' + n); } catch (e) { return false; }
}
function upgradeBusy() {
  return upgradeState.phase !== 'idle' && upgradeState.phase !== 'done' && upgradeState.phase !== 'failed';
}
function upgradeProcessAlive() {
  if (!upgradeBusy()) return false;
  if (upgradeState.pid === process.pid) return true;
  return pidAlive(upgradeState.pid) || pidAlive(upgradeState.npmPid);
}
function saveUpgradeState() {
  try {
    const tmp = UPGRADE_STATE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({
      phase: upgradeState.phase, from: upgradeState.from, to: upgradeState.to,
      error: upgradeState.error, failedAt: upgradeState.failedAt || '',
      startedAt: upgradeState.startedAt || 0, endedAt: upgradeState.endedAt || 0,
      pid: process.pid, npmPid: upgradeState.npmPid || 0,
    }));
    fs.renameSync(tmp, UPGRADE_STATE);
  } catch (e) {}
}
function loadUpgradeState() {
  let o = null;
  try { o = JSON.parse(fs.readFileSync(UPGRADE_STATE, 'utf8')); } catch (e) { return; }
  if (!o || !o.phase) return;
  upgradeState.phase = o.phase;
  upgradeState.from = o.from || '';
  upgradeState.to = o.to || '';
  upgradeState.error = o.error || '';
  upgradeState.failedAt = o.failedAt || '';
  upgradeState.startedAt = o.startedAt || 0;
  upgradeState.endedAt = o.endedAt || 0;
  upgradeState.pid = o.pid || 0;
  upgradeState.npmPid = o.npmPid || 0;
  if (!upgradeBusy()) return;
  if (o.pid !== process.pid) {
    const alive = pidAlive(o.npmPid) || pidAlive(o.pid);
    if (!alive) {
      upgradeState.phase = 'failed';
      upgradeState.error = 'interrupted: launcher restarted mid-upgrade';
      upgradeState.failedAt = o.phase;
      upgradeState.endedAt = Date.now();
      upgLog('FAILED: ' + upgradeState.error + ' (was ' + o.phase + ')');
      saveUpgradeState();
    } else {
      upgLog('WARNING: upgrade (' + o.phase + ') still running from pid ' + o.pid + ', npm pid ' + o.npmPid);
    }
  }
}
function abortUpgrade() {
  if (!upgradeBusy()) return { ok: false, reason: 'no upgrade is running' };
  const n = upgradeState.npmPid;
  upgLog('abort requested by admin');
  if (pidAlive(n)) { try { process.kill(n, 'SIGKILL'); } catch (e) {} }
  upgFail('aborted by admin');
  return { ok: true, aborted: true, npmPid: n || 0 };
}

// Plain HTTPS here: the panel's registry is reachable from the container but not
// always from the browser, and the abbreviated npm doc keeps the payload small.
function httpsJson(host, pathname, cb) {
  const req2 = https.get({
    host: host, path: pathname, timeout: 20000,
    headers: { accept: 'application/vnd.npm.install-v1+json, application/json', 'user-agent': 'dsh-gateway' },
  }, (ur) => {
    if (ur.statusCode !== 200) { ur.resume(); return cb(new Error('HTTP ' + ur.statusCode + ' from ' + host)); }
    const parts = []; let total = 0;
    ur.on('data', (d) => { total += d.length; if (total <= 8 * 1024 * 1024) parts.push(d); });
    ur.on('end', () => {
      try { cb(null, JSON.parse(Buffer.concat(parts).toString('utf8'))); }
      catch (e) { cb(new Error('bad JSON from ' + host)); }
    });
    ur.on('error', cb);
  });
  req2.on('timeout', () => req2.destroy(new Error('timeout talking to ' + host)));
  req2.on('error', cb);
}

function fetchVersions(refresh, cb) {
  if (!refresh && upgradeVersions.json && Date.now() - upgradeVersions.at < 10 * 60 * 1000) {
    return cb(null, upgradeVersions.json);
  }
  let i = 0;
  const tryNext = (lastErr) => {
    if (i >= REGISTRY_HOSTS.length) {
      if (upgradeVersions.json) {
        return cb(null, Object.assign({}, upgradeVersions.json, { stale: true, error: lastErr ? lastErr.message : '' }));
      }
      return cb(lastErr || new Error('no registry reachable'));
    }
    httpsJson(REGISTRY_HOSTS[i++], '/@deepseek-ai/dsh', (err, doc) => {
      if (err) return tryNext(err);
      const tags = doc && doc['dist-tags'] ? doc['dist-tags'] : {};
      const times = (doc && doc.time) || {};
      const keys = Object.keys((doc && doc.versions) || {});
      if (!keys.length) return tryNext(new Error('registry returned no versions'));
      keys.sort((a, b) => {
        const ta = Date.parse(times[a] || 0) || 0;
        const tb = Date.parse(times[b] || 0) || 0;
        return tb - ta;
      });
      const list = keys.slice(0, 60).map((v) => ({ v: v, at: times[v] || '', tag: '' }));
      const seen = {};
      list.forEach((x) => { seen[x.v] = true; });
      Object.keys(tags).forEach((k) => {
        const v = tags[k];
        if (!v) return;
        const hit = list.find((x) => x.v === v);
        if (hit) { hit.tag = hit.tag ? hit.tag + ',' + k : k; return; }
        if (seen[v]) return;
        list.unshift({ v: v, at: times[v] || '', tag: k });
        seen[v] = true;
      });
      const out = {
        current: currentDshVersion(),
        installed: installedDshVersion(),
        running: runningDshVersion(),
        tags: tags,
        versions: list,
        total: keys.length,
        fetchedAt: new Date().toISOString(),
      };
      upgradeVersions = { at: Date.now(), json: out, error: '' };
      cb(null, out);
    });
  };
  tryNext(null);
}

function npmSpawn(args, opts) {
  const cmd = String(NPM_CMD);
  if (/\.js$/.test(cmd)) return spawn(process.execPath, [cmd].concat(args), opts);
  return spawn(cmd, args, Object.assign({ shell: process.platform === 'win32' }, opts));
}

function tailLines(text, n) {
  const arr = String(text || '').split(String.fromCharCode(10));
  return arr.slice(Math.max(0, arr.length - n)).join(String.fromCharCode(10));
}

function runStep(title, args, timeoutMs, cb) {
  upgLog('$ ' + (args.exe ? args.exe + ' ' : 'npm ') + args.argv.join(' '));
  let child = null;
  try {
    child = args.exe ? spawn(args.exe, args.argv, { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] })
      : npmSpawn(args.argv, { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) { return cb(e); }
  if (args.onSpawn) { try { args.onSpawn(child); } catch (e) {} }
  let out = '';
  let pend = '';
  let flushTimer = null;
  const flush = () => {
    flushTimer = null;
    if (!pend) return;
    const text = pend;
    pend = '';
    tailLines(text, 40).split(String.fromCharCode(10)).forEach((l) => { if (l.trim()) upgLog(l); });
  };
  const onData = (d) => {
    const text = d.toString('utf8');
    out = (out + text).slice(-200000);
    if (args.quiet) return;
    pend = (pend + text).slice(-8000);
    if (!flushTimer) flushTimer = setTimeout(flush, 300);
  };
  if (child.stdout) child.stdout.on('data', onData);
  if (child.stderr) child.stderr.on('data', onData);
  let done = false;
  const finish = (err, code) => {
    if (done) return; done = true;
    clearTimeout(timer);
    if (flushTimer) clearTimeout(flushTimer);
    flush();
    cb(err, { code: code, out: out });
  };
  const timer = setTimeout(() => {
    upgLog(title + ': timeout after ' + Math.round(timeoutMs / 1000) + 's, killing');
    try { child.kill('SIGKILL'); } catch (e) {}
    finish(new Error('timeout'));
  }, timeoutMs);
  if (timer.unref) timer.unref();
  child.on('error', (e) => finish(e));
  child.on('exit', (code) => {
    if (code === 0) finish(null, code); else finish(new Error(title + ' exited ' + code), code);
  });
}

function writeManifest(target) {
  const file = path.join(ROOT, 'package.json');
  const p = JSON.parse(fs.readFileSync(file, 'utf8'));
  p.dependencies = p.dependencies || {};
  p.dependencies['@deepseek-ai/dsh'] = target;
  const text = JSON.stringify(p, null, 2) + String.fromCharCode(10);
  JSON.parse(text); // never write something we cannot read back
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, text);
  fs.renameSync(tmp, file);
  upgLog('package.json -> @deepseek-ai/dsh ' + target);
}

function stopDshForUpgrade(cb) {
  if (!dshChild) return cb();
  const target = dshChild;
  lastToken = '';
  upgLog('stopping dsh pid ' + target.pid);
  let settled = false;
  const done = () => { if (settled) return; settled = true; cb(); };
  target.once('exit', done);
  try { target.kill('SIGTERM'); } catch (e) {}
  const t = setTimeout(() => {
    if (dshChild === target) { upgLog('dsh did not stop in 10s, SIGKILL'); try { target.kill('SIGKILL'); } catch (e) {} }
  }, 10000);
  if (t.unref) t.unref();
  const g = setTimeout(done, 20000);
  if (g.unref) g.unref();
}

function startAndWait(cb) {
  lastToken = '';
  startDsh();
  const t0 = Date.now();
  const tick = () => {
    if (lastToken) {
      upgradeState.phase = 'done';
      upgradeState.endedAt = Date.now();
      upgradeState.npmPid = 0;
      upgLog('dsh ready after ' + Math.round((Date.now() - t0) / 1000) + 's');
      saveUpgradeState();
      return cb(null);
    }
    if (Date.now() - t0 > UPGRADE_READY_MS) {
      return cb(new Error('dsh did not produce a launch token in ' + Math.round(UPGRADE_READY_MS / 1000) + 's; check /dsh.log'));
    }
    setTimeout(tick, 3000);
  };
  setTimeout(tick, 3000);
}

function runUpgrade(target) {
  upgradeState = { phase: 'preparing', from: currentDshVersion(), to: target, error: '', failedAt: '',
    startedAt: Date.now(), endedAt: 0, lines: [], base: 0, pid: process.pid, npmPid: 0, note: '' };
  upgLog('upgrade ' + upgradeState.from + ' -> ' + target);
  saveUpgradeState();
  upgradeMode = true;
  try {
    writeManifest(target);
  } catch (e) { return upgFail('cannot write package.json: ' + e.message); }

  upgPhase('stopping');
  stopDshForUpgrade(() => {
    upgPhase('installing', 'npm install');
    runStep('npm install', {
      argv: ['install', '--omit=dev', '--no-audit', '--no-fund', '--loglevel=error'],
      onSpawn: (c) => { upgradeState.npmPid = c.pid; saveUpgradeState(); },
    }, 900000, (err) => {
      upgradeState.npmPid = 0;
      if (err) return upgFail('npm install failed: ' + err.message);
      upgPhase('verifying', 'node --version + --dump-config');
      runStep('dsh --version', { exe: process.execPath, argv: [BIN, '--version'] }, 60000, (e1, r1) => {
        if (e1) upgLog('version check failed: ' + e1.message);
        else upgLog('version: ' + tailLines(r1.out, 3).trim());
        runStep('dsh --dump-config', { exe: process.execPath, argv: [BIN, '--profile', 'web', '--dump-config'], quiet: true }, 180000, (e2, r2) => {
          if (e2) upgLog('WARNING: --dump-config failed (' + e2.message + '); starting anyway');
          else {
            const txt = r2.out;
            const mods = (txt.split(String.fromCharCode(10))).filter((l) => l.indexOf('      - id: ') === 0).length;
            const hasTrusted = txt.indexOf('trustedHosts') >= 0 || txt.indexOf('remoteAccess: trusted-host') >= 0;
            upgLog('profile patch: ' + mods + ' module entries, trusted host ' + (hasTrusted ? 'present' : 'MISSING'));
            if (!hasTrusted) upgLog('WARNING: this profile lost its trusted-host patch; check $HOME/.dsh/profiles/web/cordis.patch.yml');
          }
          upgradeMode = false;
          upgPhase('starting', 'wait for launch token');
          startAndWait((err3) => {
            if (err3) return upgFail(err3.message);
            upgLog('done: now running ' + currentDshVersion());
          });
        });
      });
    });
  });
}

function upgradeStatus(since, history) {
  const want = Math.max(0, Number(since) || 0);
  const arr = upgradeState.lines;
  const base = upgradeState.base || 0;
  let from = want - base;
  if (from < 0) from = 0;
  if (from > arr.length) from = arr.length;
  const out = {
    ok: true,
    phase: upgradeState.phase,
    from: upgradeState.from,
    to: upgradeState.to,
    error: upgradeState.error,
    failedAt: upgradeState.failedAt || '',
    startedAt: upgradeState.startedAt,
    endedAt: upgradeState.endedAt,
    current: displayDshVersion(),
    requested: currentDshVersion(),
    installed: installedDshVersion(),
    running: runningDshVersion(),
    busy: upgradeBusy(),
    base: base,
    since: base + arr.length,
    nextSince: base + arr.length,
    lines: arr.slice(from),
  };
  if (history && !upgradeState.lines.length) {
    let text = '';
    try { text = fs.readFileSync(UPGRADE_LOG, 'utf8'); } catch (e) { text = ''; }
    const fileLines = text ? tailLines(text, 200).split(String.fromCharCode(10)) : [];
    while (fileLines.length && !fileLines[fileLines.length - 1].trim()) fileLines.pop();
    out.file = true;
    out.lines = fileLines;
    out.base = 0;
    out.since = 0;
    out.nextSince = 0;
  }
  return out;
}

loadUpgradeState();
