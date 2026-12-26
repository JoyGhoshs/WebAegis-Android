import { chromium } from '/opt/webaegis/harness/node_modules/playwright-core/index.mjs';

const browser = await chromium.launch({
  headless: true,
  executablePath: '/usr/bin/chromium',
  args: ['--no-sandbox', '--disable-dev-shm-usage'],
});
const context = await browser.newContext({ viewport: { width: 1366, height: 850 }, userAgent: 'harness-default' });
const page = await context.newPage();
await page.setContent('<meta name="viewport" content="width=device-width">');
const seen = await page.evaluate(() => ({
  width: window.innerWidth,
  touch: navigator.maxTouchPoints > 0,
  mobileAgent: navigator.userAgent.includes('Mobile'),
}));
console.log(`device mode width=${seen.width} touch=${seen.touch} mobileAgent=${seen.mobileAgent}`);
await browser.close();
