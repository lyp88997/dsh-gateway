  if (url.pathname === '/__admin/restart') {
    const r = restartDsh();
    audit(req, 'admin-restart', r.ok ? 'ok pid ' + r.pid : r.reason);
    return send(res, r.ok ? 202 : 409, 'application/json', JSON.stringify(Object.assign({ ok: r.ok }, r)));
  }
  if (url.pathname === '/__admin/upgrade') {
    const busy = upgradeState.phase !== 'idle' && upgradeState.phase !== 'done' && upgradeState.phase !== 'failed';
    if (busy) return send(res, 409, 'application/json', JSON.stringify({ ok: false, error: 'upgrade already running' }));
    return readBody(req, 8 * 1024, (body) => {
      let v = '';
      try { v = String((JSON.parse(body) || {}).version || ''); }
      catch (e) { return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'body is not JSON' })); }
      if (!/^[0-9A-Za-z.+-]{2,40}$/.test(v)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'bad version' }));
      }
      audit(req, 'admin-upgrade', v);
      setImmediate(() => runUpgrade(v));
      send(res, 202, 'application/json', JSON.stringify({ ok: true, version: v }));
    });
  }
