function adminPage(base) {
  // Standalone document: the gate page carries its own design system.
  return '<!doctype html><html lang="zh-CN"><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
    '<meta name="color-scheme" content="light dark">' +
    '<meta name="robots" content="noindex,nofollow">' +
    '<title>网关控制台 · ' + escHtml(publicHost(base)) + '</title>' +
    '<style>' + ADMIN_CSS + '</style>' +
    '<body><div id="root"></div><div id="toasts" class="toasts"></div>' +
    '<script>window.__ADMIN__=' + JSON.stringify({ host: publicHost(base), dsh: INNER_HOST + ':' + INNER_PORT }) + ';</script>' +
    '<script>' + ADMIN_JS + '</script></body></html>';
}

