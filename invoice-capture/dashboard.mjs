import { chromium } from 'playwright-core';

const timeout = 15_000;

function expect(value) {
  if (!value) throw new Error('Dashboard capture check failed');
}

export async function captureDashboard({ origin, token, env, key, fixture, forbiddenText }) {
  const browser = await chromium.launch({ headless: true, timeout, env });
  try {
    const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 1440, height: 1000 } });
    await context.route('**/*', (route) => new URL(route.request().url()).origin === origin
      ? route.continue() : route.abort());
    await context.addInitScript(() => {
      window.__invoiceCaptureCspViolations = 0;
      window.addEventListener('securitypolicyviolation', () => { window.__invoiceCaptureCspViolations += 1; });
    });
    const page = await context.newPage();
    page.setDefaultTimeout(timeout);
    page.setDefaultNavigationTimeout(timeout);
    let errors = 0;
    page.on('pageerror', () => { errors += 1; });
    page.on('console', (message) => {
      if (message.type() === 'error' || /hydrat|content.security.policy|refused to execute/i.test(message.text())) {
        errors += 1;
      }
    });
    const document = await page.goto(origin + '/changes', { waitUntil: 'load' });
    expect(document?.status() === 200 && document.url() === origin + '/changes');
    const csp = await document.headerValue('content-security-policy');
    const scriptSource = csp?.split(';').map((value) => value.trim()).filter((value) => value.startsWith('script-src '));
    expect(scriptSource?.length === 1 && /^script-src 'self'( 'sha256-[A-Za-z0-9+/]{43}=')+$/.test(scriptSource[0]));

    const signIn = page.getByRole('heading', { name: 'Sign in', exact: true });
    const tokenInput = page.locator('input[type=password][name=token]');
    await signIn.waitFor({ state: 'visible' });
    await tokenInput.fill(token);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    const main = page.getByRole('main');
    await main.getByRole('heading', { name: 'Changes', exact: true }).waitFor({ state: 'visible' });
    await main.locator('[aria-label="Data source: live"]').waitFor({ state: 'visible' });
    const row = main.getByRole('row').filter({ hasText: fixture.child.message });
    const ageDays = (Date.now() - Date.parse(fixture.child.date)) / 86_400_000;
    expect(ageDays >= 0 && ageDays < 365);
    for (const days of [30, 90, 365]) {
      if (ageDays < (days === 30 ? 7 : days === 90 ? 30 : 90)) break;
      if (await row.isVisible()) break;
      await main.getByRole('button', { name: 'Load more (last ' + days + ' days)', exact: true }).click();
      if (ageDays < days) break;
    }

    const observed = page.waitForResponse(async (reply) => {
      const url = new URL(reply.url());
      return url.origin === origin && url.pathname === '/api/change-evidence'
        && Object.entries(key).every(([field, value]) => url.searchParams.get(field) === value)
        && reply.request().method() === 'GET'
        && await reply.request().headerValue('authorization') === 'Bearer ' + token;
    }, { timeout });
    observed.catch(() => {});
    await row.getByRole('button', { name: 'View evidence', exact: true }).click();
    const response = await observed;
    expect(response.status() === 200);
    const packet = await response.json();
    expect(Object.entries(key).every(([field, value]) => packet[field] === value)
      && packet.comparison?.status === 'comparable' && packet.verification?.status === 'recorded');

    const panel = main.getByRole('region', { name: 'Change evidence', exact: true });
    await panel.getByText(key.head, { exact: true }).waitFor({ state: 'visible' });
    await panel.getByText(key.base, { exact: true }).waitFor({ state: 'visible' });
    await panel.getByText('Zero observed commands.', { exact: true }).waitFor({ state: 'visible' });
    await panel.getByRole('list', { name: 'Recorded exits' }).getByText(/Recorded success.*exit 0/).waitFor({ state: 'visible' });
    await panel.getByText('No changed resolved relationships in the compared inputs.', { exact: true })
      .waitFor({ state: 'visible' });
    await panel.getByText('Unchanged resolved relationships', { exact: true }).waitFor({ state: 'visible' });
    const visibleText = await page.locator('body').innerText();
    expect(!await tokenInput.isVisible() && !await signIn.isVisible()
      && forbiddenText.every((text) => !visibleText.includes(text))
      && await page.evaluate(() => window.__invoiceCaptureCspViolations) === 0 && errors === 0);
    return await page.screenshot({ fullPage: true, animations: 'disabled', type: 'png' });
  } finally {
    await browser.close();
  }
}
