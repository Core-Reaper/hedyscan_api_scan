/**
 * dynamic_capture.js
 * 作者：by_皓月
 * Puppeteer无头Chrome动态抓包：仅监听 fetch / xhr 请求，过滤静态资源。
 * 参数经 stdin 以JSON传入（避免Windows命令行编码问题）:
 *   { url, wait_ms, timeout_ms, click_selector, user_agent }
 * 输出: stdout 单行JSON  { ok, requests: [{url, method}], error? }
 */
const puppeteer = require('puppeteer');

const log = (msg) => process.stderr.write('[dynamic] ' + msg + '\n');

// 静态资源后缀，抓到的fetch/xhr若指向这些资源则过滤
const STATIC_EXT = /\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp4|mp3|webm|ogg|wav|avi|html?|wasm|pdf)(\?|#|$)/i;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main(cfg) {
  const found = new Map(); // method + url -> {url, method}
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

    page.on('request', (req) => {
      const type = req.resourceType();
      if (type !== 'fetch' && type !== 'xhr') return;
      const url = req.url().split('#')[0];
      if (!/^https?:/i.test(url)) return;
      if (STATIC_EXT.test(url.split('?')[0])) return;
      const method = req.method();
      log('捕获请求: ' + method + ' ' + url);
      found.set(method + ' ' + url, { url, method });
    });

    log('导航至: ' + cfg.url);
    try {
      await page.goto(cfg.url, { waitUntil: 'networkidle2', timeout: cfg.timeout_ms });
      log('页面加载完成');
    } catch (e) {
      // 导航超时不视为失败，已抓到的请求照常返回
      log('导航警告: ' + e.message);
      console.error('goto warning: ' + e.message);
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
        console.error('click selector failed: ' + e.message);
      }
    }

    log('共捕获 ' + found.size + ' 个接口请求');
    process.stdout.write(JSON.stringify({ ok: true, requests: Array.from(found.values()) }));
  } catch (e) {
    log('异常: ' + String(e && e.message || e));
    process.stdout.write(JSON.stringify({
      ok: false,
      error: String(e && e.message || e),
      requests: Array.from(found.values())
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
    process.stdout.write(JSON.stringify({ ok: false, error: 'bad stdin json', requests: [] }));
    return;
  }
  main(cfg).then(() => process.exit(0));
});
