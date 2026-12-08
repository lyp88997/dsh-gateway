  if (url.pathname === '/__admin/restart') {
    const r = restartDsh();
    audit(req, 'admin-restart', r.ok ? 'ok pid ' + r.pid : r.reason);
    return send(res, r.ok ? 202 : 409, 'application/json', JSON.stringify(Object.assign({ ok: r.ok }, r)));
  }
  if (url.pathname === '/__admin/upgrade') {
    return readBody(req, 8 * 1024, (body) => {
      let o = {};
      try { o = JSON.parse(body) || {}; } catch (e) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'body is not JSON' }));
      }
      if (o.abort) {
        const r = abortUpgrade();
        audit(req, 'admin-upgrade-abort', r.ok ? 'ok' : r.reason);
        return send(res, r.ok ? 202 : 409, 'application/json', JSON.stringify(r));
      }
      if (upgradeBusy()) {
        const alive = upgradeProcessAlive();
        if (!(o.force && !alive)) {
          return send(res, 409, 'application/json', JSON.stringify({
            ok: false, error: upgradeState.phase + ' still running', phase: upgradeState.phase, alive: alive,
          }));
        }
        upgLog('WARNING: stale upgrade state (' + upgradeState.phase + ') cleared by force');
        upgradeState.phase = 'failed';
        upgradeState.error = 'stale state cleared by force';
        upgradeState.endedAt = Date.now();
        saveUpgradeState();
      }
      const v = String(o.version || '');
      if (!/^[0-9A-Za-z.+-]{2,40}$/.test(v)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'bad version' }));
      }
      audit(req, 'admin-upgrade', v);
      setImmediate(() => runUpgrade(v));
      send(res, 202, 'application/json', JSON.stringify({ ok: true, version: v }));
    });
  }
  if (url.pathname === '/__admin/credentials') {
    return readBody(req, 8 * 1024, (body) => {
      let o = null;
      try { o = JSON.parse(body) || {}; } catch (e) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'body is not JSON' }));
      }
      const curPass = String(o.currentPassword || '');
      const curCode = String(o.currentCode || '');
      const newPass = String(o.newPassword || '');
      const rotate = !!o.rotateTotp;
      if (!GATE_PASSWORD || !safeEq(curPass, GATE_PASSWORD)) {
        noteFail(clientIp(req));
        audit(req, 'admin-credential-denied', 'bad current password');
        return send(res, 403, 'application/json', JSON.stringify({ ok: false, error: '当前访问密码不正确' }));
      }
      if (!totpOk(curCode)) {
        noteFail(clientIp(req));
        audit(req, 'admin-credential-denied', 'bad current totp');
        return send(res, 403, 'application/json', JSON.stringify({ ok: false, error: '当前动态口令不正确' }));
      }
      if (newPass.length < 12 || newPass.length > 128 || hasBlank(newPass)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: '新密码至少 12 位，且不能包含空格' }));
      }
      if (safeEq(newPass, GATE_PASSWORD)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: '新密码不能与当前密码相同' }));
      }
      const nextTotp = rotate ? newTotpSecret() : TOTP_SECRET;
      const w = writeEnvValues({ LAUNCH_PASSWORD: newPass, LAUNCH_TOTP_SECRET: nextTotp });
      if (!w.ok) {
        audit(req, 'admin-credential', 'write failed: ' + w.error);
        return send(res, 500, 'application/json', JSON.stringify({ ok: false, error: '写入 .env 失败：' + w.error }));
      }
      GATE_PASSWORD = newPass;
      TOTP_SECRET = nextTotp;
      audit(req, 'admin-credential', 'password changed' + (rotate ? ' + totp rotated' : ''));
      const out = { ok: true, totpChanged: rotate };
      if (rotate) {
        out.otpauth = otpauthUri(nextTotp);
        out.secret = nextTotp;
        out.qrSvg = qrSvg(out.otpauth);
      }
      // Re-issue the caller own grant under the new fingerprint, otherwise the
      // person who just made the change would be logged out by it.
      const grant = sign({ exp: Date.now() + 12 * 3600 * 1000, ip: clientIp(req), cv: credPrint() });
      return send(res, 200, 'application/json', JSON.stringify(out), {
        'Set-Cookie': GATE_COOKIE + '=' + grant + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200',
      });
    });
  }

