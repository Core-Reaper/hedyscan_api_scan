/**
 * dynamic_capture.js
 * 作者：by_皓月
 * Puppeteer无头Chrome动态抓包 + 主动触发：
 *   1) 网络层监听 fetch/xhr（含 document 类型的非GET表单提交），过滤静态资源
 *   2) evaluateOnNewDocument 注入 hook，记录 fetch/XHR/axios 的真实绝对URL（含被拦截/中止前的请求）
 *   3) 自动识别登录表单（input[type=password]），用 mock 账号密码填写并提交，触发登录接口
 *   4) 登录后遍历 hash 路由/同源导航，激发更多 XHR
 *   5) 导出 cookie，供上层做“带认证/不带认证”的未授权对比
 * 参数经 stdin 以JSON传入（避免Windows命令行编码问题）:
 *   { url, wait_ms, timeout_ms, click_selector, user_agent,
 *     mock_user, mock_pass, auto_login, route_probe, max_routes }
 * 输出: stdout 单行JSON  { ok, requests:[{url,method}], cookies:[...], login:{...}, error? }
 */
const puppeteer = require('puppeteer');

const log = (msg) => process.stderr.write('[dynamic] ' + msg + '\n');

// 静态资源后缀，抓到的请求若指向这些资源则过滤
const STATIC_EXT = /\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp4|mp3|webm|ogg|wav|avi|html?|wasm|pdf)(\?|#|$)/i;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 注入到页面上下文的 hook：记录所有 fetch / XHR / axios 的请求方法与绝对URL。
 * 网络层监听会漏掉“请求被中止/被拦截/由 service worker 代理”等情况，这里做兜底。
 */
function hookSource() {
  return `
  (function () {
    if (window.__hedy_ready) return;
    window.__hedy_ready = true;
    var list = window.__hedy_reqs = window.__hedy_reqs || [];
    function abs(u) {
      try { return new URL(String(u), location.href).href; } catch (e) { return String(u || ''); }
    }
    function push(method, url) {
      try {
        var u = abs(url);
        if (!u || !/^https?:/i.test(u)) return;
        list.push({ url: u, method: String(method || 'GET').toUpperCase() });
        if (list.length > 500) list.shift();
      } catch (e) {}
    }
    var of = window.fetch;
    if (of) {
      window.fetch = function (input, init) {
        try {
          var u = typeof input === 'string' ? input : (input && input.url);
          var m = (init && init.method) || (input && input.method) || 'GET';
          push(m, u);
        } catch (e) {}
        return of.apply(this, arguments);
      };
    }
    var oo = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      try { push(method, url); } catch (e) {}
      return oo.apply(this, arguments);
    };
    // axios 走 XHR，上面的 open 已覆盖；这里额外兜底 record 一下 axios.create 的 baseURL
    try {
      if (window.axios) window.__hedy_axios_base = window.axios.defaults && window.axios.defaults.baseURL;
    } catch (e) {}
  })();
  `;
}

/**
 * 自动登录：定位密码框 -> 填 mock 账号密码 -> 提交。
 * 在页面内直接操作，兼容 Vue/React 受控组件（用原生 setter + input/change 事件）。
 */
async function autoLogin(page, cfg) {
  const info = await page.evaluate(({ u, p }) => {
    const visible = (el) => {
      if (!el) return false;
      const st = window.getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') return false;
      const r = el.getBoundingClientRect();
      return el.offsetParent !== null && (r.width > 0 || r.height > 0);
    };
    const setVal = (el, v) => {
      try {
        const proto = Object.getPrototypeOf(el);
        const desc = Object.getOwnPropertyDescriptor(proto, 'value');
        if (desc && desc.set) desc.set.call(el, v); else el.value = v;
      } catch (e) { el.value = v; }
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      el.dispatchEvent(new Event('blur', { bubbles: true }));
    };
    const pwds = Array.from(document.querySelectorAll('input[type="password"]')).filter(visible);
    if (!pwds.length) return { attempted: false, reason: 'no-password-input' };
    const pwd = pwds[0];
    // 用户名：优先取密码框之前最近的文本输入
    const all = Array.from(document.querySelectorAll('input'));
    let user = null;
    for (let i = all.indexOf(pwd) - 1; i >= 0; i--) {
      const el = all[i];
      const t = (el.type || 'text').toLowerCase();
      if (visible(el) && ['text', 'email', 'tel', 'number', ''].indexOf(t) >= 0) { user = el; break; }
    }
    if (!user) {
      const cand = all.filter((el) => visible(el) && ['text', 'email', 'tel', ''].indexOf((el.type || 'text').toLowerCase()) >= 0);
      user = cand[0] || null;
    }
    if (user) setVal(user, u);
    setVal(pwd, p);

    // 文案判断前先去掉空白："登 录" 这类 Element/AntD 按钮会插入空格
    const norm = (t) => String(t || '').replace(/\s+/g, '').toLowerCase();
    const isLoginText = (t) => /登录|登陆|立即登录|login|signin|submit|确定|提交/.test(norm(t));
    const isLoginClass = (el) => /(?:^|[\s_-])(?:login|signin|submit|confirm)(?:[\s_-]|$)/i.test(String(el.className || '') + ' ' + String(el.id || ''));
    const form = pwd.form || pwd.closest('form');
    let clickTarget = null;
    let submitted = false;
    if (form) {
      const btn = Array.from(form.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]'))
        .filter(visible)
        .find((b) => b.type !== 'reset') || null;
      if (btn) { clickTarget = btn; btn.click(); submitted = true; }
      else if (form.requestSubmit) { form.requestSubmit(); submitted = true; }
      else { form.submit(); submitted = true; }
    }
    if (!submitted) {
      // SPA（Element/AntD 等）：密码框不在 form 内，按 class 优先、文案次之找登录按钮
      const cands = Array.from(document.querySelectorAll('button, [role="button"], .el-button, [class*=login], [class*=submit], a'))
        .filter(visible);
      clickTarget = cands.find(isLoginClass) || cands.find((b) => isLoginText(b.innerText || b.textContent || b.value || '')) || null;
      if (clickTarget) { clickTarget.click(); submitted = true; }
    }
    return {
      attempted: true,
      submitted: submitted,
      hasForm: !!form,
      userField: user ? (user.name || user.id || '') : '',
      pwdField: pwd.name || pwd.id || '',
      buttonText: clickTarget ? (clickTarget.innerText || clickTarget.value || '').trim().slice(0, 40) : ''
    };
  }, { u: cfg.mock_user || 'test', p: cfg.mock_pass || 'test123' }).catch((e) => ({ attempted: false, reason: String(e && e.message || e) }));

  if (info && info.attempted && !info.submitted) {
    // 兜底：在密码框上回车提交
    try {
      await page.focus('input[type="password"]');
      await page.keyboard.press('Enter');
      info.submitted = true;
      info.submittedByEnter = true;
    } catch (e) {}
  }
  log('自动登录: ' + JSON.stringify(info));
  return info || {};
}

/** 页面加载后等待登录表单渲染（SPA 首屏是异步挂载的） */
async function waitForLoginForm(page, timeout) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    try {
      const n = await page.evaluate(() => document.querySelectorAll('input[type="password"]').length);
      if (n > 0) return true;
    } catch (e) {}
    await sleep(400);
  }
  return false;
}

/** 登录后遍历页面的 hash 路由/同源链接，触发更多XHR */
async function probeRoutes(page, cfg) {
  const maxRoutes = Math.max(0, Number(cfg.max_routes || 0));
  if (!maxRoutes) return [];
  const routes = await page.evaluate((limit) => {
    const out = [];
    const seen = {};
    const add = (h) => {
      if (!h || out.length >= limit) return;
      if (seen[h]) return;
      seen[h] = 1;
      out.push(h);
    };
    Array.from(document.querySelectorAll('a[href]')).forEach((a) => {
      const raw = a.getAttribute('href') || '';
      if (!raw || raw === '#' || /^(javascript:|mailto:|tel:)/i.test(raw)) return;
      let u;
      try { u = new URL(raw, location.href); } catch (e) { return; }
      if (u.origin !== location.origin) return;
      if (u.hash && u.pathname === location.pathname) add(u.hash);
      else if (!u.hash && u.pathname && u.pathname !== location.pathname) add(u.pathname + u.search);
    });
    return out;
  }, maxRoutes).catch(() => []);

  const visited = [];
  for (const r of routes) {
    try {
      if (r.startsWith('#')) {
        await page.evaluate((h) => { location.hash = h; }, r);
      } else {
        await page.goto(new URL(r, cfg.url).href, { waitUntil: 'domcontentloaded', timeout: Math.min(cfg.timeout_ms, 8000) });
      }
      visited.push(r);
      await sleep(800);
    } catch (e) {
      log('路由访问失败 ' + r + ': ' + String(e && e.message || e).slice(0, 80));
    }
  }
  if (visited.length) log('路由遍历: ' + visited.join(', '));
  return visited;
}

async function main(cfg) {
  const found = new Map(); // method + url -> {url, method}
  // 动态baseURL推导依赖这些接口：登录请求本身即可反推业务前缀
  let cookies = [];
  let loginInfo = {};
  let browser;
  try {
    log('启动浏览器...');
    browser = await puppeteer.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--ignore-certificate-errors', '--disable-gpu']
    });
    const page = await browser.newPage();
    if (cfg.user_agent) await page.setUserAgent(cfg.user_agent);
    page.setDefaultNavigationTimeout(cfg.timeout_ms);

    // 注入 hook（必须在导航前）
    await page.evaluateOnNewDocument(hookSource()).catch((e) => log('hook注入失败: ' + e.message));

    const record = (method, url) => {
      url = String(url || '').split('#')[0];
      if (!/^https?:/i.test(url)) return;
      if (STATIC_EXT.test(url.split('?')[0])) return;
      method = String(method || 'GET').toUpperCase();
      log('捕获请求: ' + method + ' ' + url);
      found.set(method + ' ' + url, { url, method });
    };

    page.on('request', (req) => {
      const type = req.resourceType();
      // fetch/xhr 是常规接口；document 类型的 POST 是传统表单登录提交
      if (type !== 'fetch' && type !== 'xhr') {
        if (!(type === 'document' && req.method() !== 'GET')) return;
      }
      record(req.method(), req.url());
    });

    log('导航至: ' + cfg.url);
    // networkidle2 在长轮询/SSE 页面几乎必然超时，改用 domcontentloaded + 固定等待，
    // 失败时重试一次（目标偶发慢响应）
    let navigated = false;
    for (let attempt = 1; attempt <= 2 && !navigated; attempt++) {
      try {
        await page.goto(cfg.url, { waitUntil: 'domcontentloaded', timeout: cfg.timeout_ms });
        navigated = true;
        log('页面加载完成');
      } catch (e) {
        log('导航失败(第' + attempt + '次): ' + e.message);
        if (attempt < 2) await sleep(1000);
      }
    }
    log('等待 ' + cfg.wait_ms + 'ms...');
    await sleep(cfg.wait_ms);

    // 页面加载完成后点击指定按钮，触发表单类接口（如登录）
    if (cfg.click_selector) {
      log('点击选择器: ' + cfg.click_selector);
      try {
        await page.waitForSelector(cfg.click_selector, { timeout: Math.min(cfg.timeout_ms, 5000) });
        await page.click(cfg.click_selector);
        log('点击成功，等待 ' + cfg.wait_ms + 'ms');
        await sleep(cfg.wait_ms);
      } catch (e) {
        log('点击失败: ' + e.message);
      }
    }

    // 自动登录：拿到登录接口本身，用它反推 baseURL
    if (cfg.auto_login !== false) {
      const hasForm = await waitForLoginForm(page, Math.max(4000, cfg.wait_ms * 2));
      loginInfo = await autoLogin(page, cfg);
      if (hasForm) loginInfo.formFound = true;
      if (loginInfo && loginInfo.attempted) {
        await sleep(Math.max(2000, cfg.wait_ms));
      }
    }

    // 登录后遍历路由，激发更多接口
    const routes = await probeRoutes(page, cfg);

    // 合并 hook 记录的请求（覆盖被中止/replaceState 场景）
    try {
      const hooked = await page.evaluate(() => (window.__hedy_reqs || []).slice(-300));
      for (const r of hooked) record(r.method, r.url);
    } catch (e) {}

    cookies = await page.cookies().catch(() => []);
    log('共捕获 ' + found.size + ' 个接口请求, cookie ' + cookies.length + ' 个');
    process.stdout.write(JSON.stringify({
      ok: true,
      requests: Array.from(found.values()),
      cookies: cookies,
      login: loginInfo,
      routes: routes,
      final_url: page.url()
    }));
  } catch (e) {
    log('异常: ' + String(e && e.message || e));
    process.stdout.write(JSON.stringify({
      ok: false,
      error: String(e && e.message || e),
      requests: Array.from(found.values()),
      cookies: cookies,
      login: loginInfo
    }));
  } finally {
    if (browser) await browser.close().catch(() => {});
    log('浏览器已关闭');
  }
}

const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', () => {
  let cfg;
  try {
    cfg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch (e) {
    process.stdout.write(JSON.stringify({ ok: false, error: 'bad stdin json', requests: [], cookies: [] }));
    return;
  }
  main(cfg).then(() => process.exit(0));
});
