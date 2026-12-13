export function watchAuthenticatedStatus(page, origin, token, timeout) {
  const pending = page.waitForResponse(async (reply) => {
    const url = new URL(reply.url());
    if (url.origin !== origin || url.pathname !== '/api/status') return false;
    const request = reply.request();
    return request.method() === 'GET'
      && await request.headerValue('authorization') === 'Bearer ' + token;
  }, { timeout });
  pending.catch(() => {});
  return pending;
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
  const ledgerLink = page.getByRole('navigation', { name: 'Main', exact: true })
    .getByRole('link', { name: 'Ledger', exact: true });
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
