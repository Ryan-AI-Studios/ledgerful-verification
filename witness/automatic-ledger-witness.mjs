export function watchAuthenticatedStatus(page, origin, token, timeout) {
  return watchAuthenticatedGet(page, origin, '/api/status', token, timeout);
}

export function watchAuthenticatedGet(page, origin, pathname, token, timeout) {
  const pending = page.waitForResponse(async (reply) => {
    const url = new URL(reply.url());
    if (url.origin !== origin || url.pathname !== pathname) return false;
    const request = reply.request();
    return request.method() === 'GET'
      && await request.headerValue('authorization') === 'Bearer ' + token;
  }, { timeout });
  pending.catch(() => {});
  return pending;
}

const onboardingSelector = '[role="dialog"][aria-modal="true"][aria-labelledby="onboarding-title"]';

export function dashboardLedgerLink(page) {
  return page.getByRole('navigation', { name: 'Main', exact: true })
    .getByRole('link', { name: 'Ledger', exact: true });
}

export function classifyLedgerCenter(link, selector) {
  const rect = link.getBoundingClientRect();
  const x = rect.left + rect.width / 2;
  const y = rect.top + rect.height / 2;
  const view = link.ownerDocument.defaultView;
  if (rect.width <= 0 || rect.height <= 0 || x < 0 || y < 0
      || x >= view.innerWidth || y >= view.innerHeight) return 'outside';
  const hit = link.ownerDocument.elementFromPoint(x, y);
  if (!hit) return 'empty';
  if (link.contains(hit)) return 'ledger';
  if (hit.closest(selector)) return 'onboarding';
  if (hit.closest('[aria-modal="true"], dialog[open]')) return 'other_modal';
  return 'other';
}

const hitClasses = new Set(['outside', 'empty', 'ledger', 'onboarding', 'other_modal', 'other']);

export async function closeDashboardOnboarding(page, ledgerLink, observations, timeout) {
  const dialog = page.locator(onboardingSelector);
  async function snapshot() {
    const onboarding = await dialog.isVisible().then((visible) => visible ? 'visible' : 'hidden', () => 'error');
    const hit = await ledgerLink.evaluate(classifyLedgerCenter, onboardingSelector, { timeout })
      .then((value) => hitClasses.has(value) ? value : 'error', () => 'error');
    return { onboarding, hit };
  }

  try {
    await dialog.waitFor({ state: 'visible', timeout });
    observations.before = await snapshot();
    await dialog.getByRole('button', { name: 'Close onboarding', exact: true }).click({ timeout });
    await dialog.waitFor({ state: 'hidden', timeout });
    observations.close = 'success';
  } catch (error) {
    observations.before ??= await snapshot();
    observations.close = clickFailure(error);
    throw new Error('Dashboard onboarding close failed');
  } finally {
    observations.after = await snapshot();
  }

  if (observations.before.onboarding !== 'visible' || observations.after.onboarding !== 'hidden'
      || observations.after.hit !== 'ledger') {
    throw new Error('Dashboard ledger link did not become exposed');
  }
}

export async function proveAutomaticLedger({
  page, token, statusPending, check, expect, prompt, watchLedgerResponse, observations, clickTimeout,
}) {
  const authorization = 'Bearer ' + token;
  const dashboardChecks = await Promise.allSettled([
    (async () => {
      let status;
      await check('automatic_status_authenticated_response', async () => {
        status = await statusPending;
        expect(status.status() === 200);
        expect(await status.request().headerValue('authorization') === authorization);
      });
      await check('automatic_status_demo_marker', async () => {
        expect((await status.json())?.is_demo === true);
      });
    })(),
    check('automatic_demo_banner', async () => {
      await page.getByRole('note').filter({ hasText: 'Demo repository.' }).waitFor({ state: 'visible' });
    }),
  ]);

  // Still attempt the ledger proof on this same authenticated page if the
  // status endpoint or banner failed. Both dashboard checks remain mandatory.
  const ledgerLink = dashboardLedgerLink(page);
  observations.onboarding = {};
  await check('automatic_onboarding_close', () =>
    closeDashboardOnboarding(page, ledgerLink, observations.onboarding, clickTimeout));
  const count = await ledgerLink.count().catch(() => null);
  observations.ledger_link_count = count === null ? 'error' : count === 0 ? 'zero' : count === 1 ? 'one' : 'multiple';
  observations.ledger_link_visibility = count !== 1
    ? 'unreached'
    : await ledgerLink.isVisible().then((visible) => visible ? 'visible' : 'hidden', () => 'error');
  observations.ledger_link_actionability = await ledgerLink.click({ trial: true, timeout: clickTimeout })
    .then(() => 'ready', clickFailure);

  const ledgerPending = watchLedgerResponse();
  await check('automatic_ledger_click', async () => {
    try {
      await ledgerLink.click({ timeout: clickTimeout });
      observations.ledger_click_class = 'success';
    } catch (error) {
      observations.ledger_click_class = clickFailure(error);
      throw new Error('Ledger click failed');
    }
  });
  let ledger;
  await check('automatic_ledger_response', async () => {
    ledger = await ledgerPending;
    expect(ledger.status() === 200);
    expect(await ledger.request().headerValue('authorization') === authorization);
  });
  let entry;
  await check('automatic_ledger_summary', async () => {
    const entries = await ledger.json();
    expect(Array.isArray(entries) && entries.length >= 5);
    entry = entries.find((item) => typeof item.summary === 'string'
      && item.summary.includes('fix rounding error in tax calculation'));
    expect(typeof entry?.tx_id === 'string' && entry.tx_id.length > 0);
  });
  await check('automatic_ledger_render', async () => {
    const row = page.getByRole('row').filter({ hasText: entry.summary });
    await row.waitFor({ state: 'visible' });
    expect(!await prompt(page).isVisible());
  });
  expect(dashboardChecks.every((result) => result.status === 'fulfilled'));
}

function clickFailure(error) {
  return error?.name === 'TimeoutError' ? 'timeout' : 'other_error';
}
