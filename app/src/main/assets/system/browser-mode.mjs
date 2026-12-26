import fs from 'node:fs';

const MODE_FILE = '/opt/webaegis/harness/data/android-device.json';
const active = /server\.js$/.test(process.argv[1] || '') || process.env.WEBAEGIS_DEVICE_TEST === '1';

function mobileSelected() {
  try {
    return JSON.parse(fs.readFileSync(MODE_FILE, 'utf8')).device === 'mobile';
  } catch {
    return false;
  }
}

function mobileOptions(version) {
  const major = String(version).split('.')[0];
  return {
    viewport: { width: 412, height: 915 },
    screen: { width: 412, height: 915 },
    deviceScaleFactor: 2.625,
    isMobile: true,
    hasTouch: true,
    userAgent: `Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Mobile Safari/537.36`,
  };
}

if (active) {
  const { chromium } = await import('/opt/webaegis/harness/node_modules/playwright-core/index.mjs');
  const launch = chromium.launch.bind(chromium);
  chromium.launch = async (options) => {
    const browser = await launch(options);
    const newContext = browser.newContext.bind(browser);
    browser.newContext = (contextOptions = {}) => newContext(
      mobileSelected() ? { ...contextOptions, ...mobileOptions(browser.version()) } : contextOptions,
    );
    return browser;
  };
}
