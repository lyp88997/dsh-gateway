
// ------------------------------------------------------------------ dsh upgrade
// The launcher owns the dsh child, so it can do a version bump without any shell:
// rewrite /package.json, run npm, sanity-check the new tree with --dump-config, start
// it and wait for the launch token. There is deliberately NO rollback: the user asked
// for the smaller footprint, so a failed upgrade stays visible in the log instead of
// silently reinstalling the old tree.
const REGISTRY_HOSTS = ['registry.npmmirror.com', 'registry.npmjs.org'];
const UPGRADE_LOG = path.join(ROOT, 'upgrade.log');
const NPM_CMD = process.env.LAUNCH_NPM || 'npm';
const UPGRADE_READY_MS = Number(process.env.LAUNCH_UPGRADE_READY_MS || 300000);
let upgradeMode = false;
let upgradeState = { phase: 'idle', from: '', to: '', error: '', startedAt: 0, endedAt: 0, lines: [] };
let upgradeVersions = { at: 0, json: null, error: '' };

function currentDshVersion() {
  try {
    const p = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    const d = p && p.dependencies && p.dependencies['@deepseek-ai/dsh'];
    return d ? String(d) : '';
  } catch (e) { return ''; }
}

function upgLog(line) {
  const s = String(line == null ? '' : line).replace(/[\r\n]+$/, '');
  if (!s) return;
  upgradeState.lines.push(s);
  if (upgradeState.lines.length > 800) upgradeState.lines.splice(0, upgradeState.lines.length - 800);
  try { fs.appendFileSync(UPGRADE_LOG, s + String.fromCharCode(10)); } catch (e) {}
}

function upgPhase(phase, note) {
  upgradeState.phase = phase;
  upgLog('[' + phase + '] ' + (note || ''));
}

function upgFail(msg) {
  upgradeState.phase = 'failed';
  upgradeState.error = String(msg || 'failed');
  upgradeState.endedAt = Date.now();
  upgLog('FAILED: ' + upgradeState.error);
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

function fetchVersions(cb) {
  if (upgradeVersions.json && Date.now() - upgradeVersions.at < 10 * 60 * 1000) {
    return cb(null, upgradeVersions.json);
  }
  let i = 0;
  const tryNext = (lastErr) => {
    if (i >= REGISTRY_HOSTS.length) return cb(lastErr || new Error('no registry reachable'));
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
      const out = { current: currentDshVersion(), tags: tags, versions: keys.slice(0, 40).map((v) => ({ v: v, at: times[v] || '' })) };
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
    child = args.exe ? spawn(args.exe, args.argv, { cwd: ROOT })
      : npmSpawn(args.argv, { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) { return cb(e); }
  let out = '';
  const onData = (d) => { out = (out + d.toString('utf8')).slice(-200000); tailLines(d.toString('utf8'), 40).split(String.fromCharCode(10)).forEach(upgLog); };
  if (child.stdout) child.stdout.on('data', onData);
  if (child.stderr) child.stderr.on('data', onData);
  let done = false;
  const finish = (err, code) => {
    if (done) return; done = true;
    clearTimeout(timer);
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
      upgLog('dsh ready after ' + Math.round((Date.now() - t0) / 1000) + 's');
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
  upgradeState = { phase: 'preparing', from: currentDshVersion(), to: target, error: '',
    startedAt: Date.now(), endedAt: 0, lines: [] };
  swrClear('upgrade');
  upgLog('upgrade ' + upgradeState.from + ' -> ' + target);
  upgradeMode = true;
  try {
    writeManifest(target);
  } catch (e) { return upgFail('cannot write package.json: ' + e.message); }

  upgPhase('stopping');
  stopDshForUpgrade(() => {
    upgPhase('installing', 'npm install');
    runStep('npm install', { argv: ['install', '--omit=dev', '--no-audit', '--no-fund', '--loglevel=error'] }, 900000, (err) => {
      if (err) return upgFail('npm install failed: ' + err.message);
      upgPhase('verifying', 'node --version + --dump-config');
      runStep('dsh --version', { exe: process.execPath, argv: [BIN, '--version'] }, 60000, (e1, r1) => {
        if (e1) upgLog('version check failed: ' + e1.message);
        else upgLog('version: ' + tailLines(r1.out, 3).trim());
        runStep('dsh --dump-config', { exe: process.execPath, argv: [BIN, '--profile', 'web', '--dump-config'] }, 180000, (e2, r2) => {
          if (e2) upgLog('WARNING: --dump-config failed (' + e2.message + '); starting anyway');
          else {
            const txt = r2.out;
            const hasMnemon = txt.indexOf('id: mnemon') >= 0 || txt.indexOf('name: dsh-mnemon') >= 0;
            const hasTrusted = txt.indexOf('remoteAccess: trusted-host') >= 0;
            upgLog('profile patch: mnemon ' + (hasMnemon ? 'present' : 'MISSING') + ', remoteAccess ' + (hasTrusted ? 'trusted-host' : 'MISSING'));
            if (!hasMnemon || !hasTrusted) upgLog('WARNING: profile patch looks different after the upgrade; check /.dsh/profiles/web/cordis.patch.yml');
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

function upgradeStatus(since) {
  const from = Math.max(0, Number(since) || 0);
  return {
    ok: true,
    phase: upgradeState.phase,
    from: upgradeState.from,
    to: upgradeState.to,
    error: upgradeState.error,
    startedAt: upgradeState.startedAt,
    endedAt: upgradeState.endedAt,
    current: currentDshVersion(),
    busy: upgradeState.phase !== 'idle' && upgradeState.phase !== 'done' && upgradeState.phase !== 'failed',
    since: upgradeState.lines.length,
    lines: upgradeState.lines.slice(from),
  };
}
