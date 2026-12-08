  if (req.method === 'GET' && url.pathname === '/__admin/versions') {
    const doRefresh = url.searchParams.get('refresh') === '1';
    return fetchVersions(doRefresh, (err, doc) => {
      if (err) return send(res, 502, 'application/json', JSON.stringify({ ok: false, error: err.message }));
      send(res, 200, 'application/json', JSON.stringify(Object.assign({ ok: true }, doc)));
    });
  }
  if (req.method === 'GET' && url.pathname === '/__admin/upgrade/status') {
    return send(res, 200, 'application/json', JSON.stringify(upgradeStatus(url.searchParams.get('since'), url.searchParams.get('history') === '1')));
  }
  if (req.method === 'GET' && url.pathname === '/__admin/logs') {
    const files = { req: REQ_LOG, dsh: DSH_LOG, upgrade: UPGRADE_LOG };
    const file = files[String(url.searchParams.get('source') || 'req')];
    if (!file) return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'bad source' }));
    let text = '';
    try { text = fs.readFileSync(file, 'utf8'); } catch (e) { text = ''; }
    const n = Math.min(500, Math.max(1, Number(url.searchParams.get('lines')) || 300));
    return send(res, 200, 'application/json', JSON.stringify({
      ok: true, source: url.searchParams.get('source') || 'req',
      lines: tailLines(text, n).split(String.fromCharCode(10)),
    }));
  }
