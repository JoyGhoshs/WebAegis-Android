import { chromium } from '/opt/webaegis/harness/node_modules/playwright-core/index.mjs';

const launch = () => chromium.launch({
  headless: true,
  executablePath: '/usr/bin/chromium',
  args: ['--no-sandbox', '--disable-dev-shm-usage'],
});

const browser = await launch();
const profiles = [
  { name: 'desktop', options: { viewport: { width: 1366, height: 850 } } },
  { name: 'mobile', options: { viewport: { width: 412, height: 915 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2.6 } },
];

for (const profile of profiles) {
  const context = await browser.newContext(profile.options);
  const page = await context.newPage();
  await page.setContent('<meta name="viewport" content="width=device-width"><h1>ok</h1>');
  const width = await page.evaluate(() => window.innerWidth);
  const pdf = await page.pdf({ format: 'A4' });
  console.log(`${profile.name} width=${width} pdf=${pdf.length}`);
  await context.close();
}

console.log(`chromium ${browser.version()} ok`);
await browser.close();
