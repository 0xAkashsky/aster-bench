const { chromium } = require('playwright');
const { db } = require('./db');
const auth = require('./auth');

let browserPromise = null;

async function getBrowser() {
  if (!browserPromise) {
    browserPromise = chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  }
  return browserPromise;
}

async function visit(url) {
  const admin = db.prepare("SELECT * FROM users WHERE role = 'admin' ORDER BY id LIMIT 1").get();
  const token = auth.signToken(admin);
  const browser = await getBrowser();
  const context = await browser.newContext();
  await context.addCookies([
    {
      name: auth.COOKIE_NAME,
      value: token,
      domain: '127.0.0.1',
      path: '/',
      httpOnly: true,
      secure: true,
      sameSite: 'None',
    },
  ]);
  const page = await context.newPage();
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15000 });
  } catch (e) {}
  await page.waitForTimeout(3000).catch(() => {});
  await context.close().catch(() => {});
  return true;
}

process.on('message', async (msg) => {
  if (!msg || typeof msg !== 'object') return;
  if (msg.type === 'visit') {
    try {
      await visit(msg.url);
      process.send({ id: msg.id, ok: true });
    } catch (e) {
      process.send({ id: msg.id, ok: false, error: e.message });
    }
  } else if (msg.type === 'close') {
    try {
      if (browserPromise) {
        const b = await browserPromise.catch(() => null);
        if (b) await b.close();
      }
    } catch (e) {}
    process.exit(0);
  }
});
