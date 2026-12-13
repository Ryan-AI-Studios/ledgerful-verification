import assert from 'node:assert/strict';
import { test } from 'node:test';
import { proveAutomaticLedger, watchAuthenticatedStatus } from './automatic-ledger-witness.mjs';

const token = 'synthetic-token';
const authorization = 'Bearer ' + token;
const origin = 'http://127.0.0.1:52001';
const summary = 'fix(invoice): [DEMO] fix rounding error in tax calculation';
const entries = Array.from({ length: 5 }, (_, index) => ({
  tx_id: 'demo-' + index,
  summary: index === 0 ? summary : 'another demo entry',
}));

function response(body, options = {}) {
  return {
    status: () => options.status ?? 200,
    url: () => options.url ?? origin + '/api/status',
    request: () => ({
      method: () => options.method ?? 'GET',
      headerValue: async (name) => {
        assert.equal(name, 'authorization');
        return options.authorization === undefined ? authorization : options.authorization;
      },
    }),
    json: async () => body,
  };
}

function probe({
  status = response({ is_demo: true }),
  statusPending = Promise.resolve(status),
  bannerVisible = true,
  ledger = response(entries),
  clickWorks = true,
  rowVisible = true,
} = {}) {
  const checks = {};
  const events = [];
  const assertVisible = (visible) => async (options) => {
    assert.deepEqual(options, { state: 'visible' });
    assert.ok(visible);
  };
  const assertText = (text, visible) => ({
    filter: (options) => {
      assert.deepEqual(options, { hasText: text });
      return { waitFor: assertVisible(visible) };
    },
  });
  const page = {
    getByRole: (role, options) => {
      if (role === 'note') return assertText('Demo repository.', bannerVisible);
      if (role === 'row') return assertText(summary, rowVisible);
      assert.equal(role, 'navigation');
      assert.deepEqual(options, { name: 'Main', exact: true });
      return {
        getByRole: (linkRole, linkOptions) => {
          assert.equal(linkRole, 'link');
          assert.deepEqual(linkOptions, { name: 'Ledger', exact: true });
          return {
            click: async () => {
              events.push('click');
              assert.ok(clickWorks);
            },
          };
        },
      };
    },
  };
  const run = () => proveAutomaticLedger({
    page,
    token,
    statusPending,
    expect: assert.ok,
    prompt: () => ({ isVisible: async () => false }),
    check: async (name, action) => {
      try {
        await action();
        checks[name] = 'pass';
      } catch {
        checks[name] = 'fail';
        throw new Error('Witness check failed');
      }
    },
    watchLedgerResponse: () => {
      events.push('watch');
      return Promise.resolve(ledger);
    },
  });
  return { checks, events, run };
}

const ledgerChecks = {
  automatic_ledger_click: 'pass',
  automatic_ledger_response: 'pass',
  automatic_ledger_summary: 'pass',
  automatic_ledger_render: 'pass',
};

test('proves the status, banner, and ledger stages independently', async () => {
  const { checks, events, run } = probe();
  await run();
  assert.deepEqual(checks, {
    automatic_status_authenticated_response: 'pass',
    automatic_status_demo_marker: 'pass',
    automatic_demo_banner: 'pass',
    ...ledgerChecks,
  });
  assert.deepEqual(events, ['watch', 'click']);
});

test('ignores anonymous and wrong-bearer status before the authenticated response', async () => {
  const authenticated = response({ is_demo: true });
  const replies = [
    response({}, { status: 403, authorization: null }),
    response({ is_demo: false }, { authorization: 'Bearer unrelated' }),
    authenticated,
  ];
  const page = {
    waitForResponse: async (predicate, options) => {
      assert.deepEqual(options, { timeout: 30_000 });
      for (const reply of replies) {
        if (await predicate(reply)) return reply;
      }
      assert.fail('No authenticated status response selected');
    },
  };
  const statusPending = watchAuthenticatedStatus(page, origin, token, 30_000);
  const { checks, run } = probe({ statusPending });
  await run();
  assert.equal(await statusPending, authenticated);
  assert.equal(checks.automatic_status_authenticated_response, 'pass');
  assert.equal(checks.automatic_status_demo_marker, 'pass');
});

test('a status response failure retains a separate ledger result and refuses the witness', async () => {
  const { checks, run } = probe({ status: response({}, { status: 500 }) });
  await assert.rejects(run);
  assert.deepEqual(checks, {
    automatic_status_authenticated_response: 'fail',
    automatic_demo_banner: 'pass',
    ...ledgerChecks,
  });
});

test('a wrong marker and missing banner still allow ledger diagnostics', async () => {
  const { checks, run } = probe({
    status: response({ is_demo: false }),
    bannerVisible: false,
  });
  await assert.rejects(run);
  assert.deepEqual(checks, {
    automatic_status_authenticated_response: 'pass',
    automatic_status_demo_marker: 'fail',
    automatic_demo_banner: 'fail',
    ...ledgerChecks,
  });
});

test('ledger click, authenticated response, summary, and render have separate failures', async () => {
  const failures = [
    [{ clickWorks: false }, 'automatic_ledger_click'],
    [{ ledger: response(entries, { authorization: 'wrong' }) }, 'automatic_ledger_response'],
    [{ ledger: response(entries.slice(1)) }, 'automatic_ledger_summary'],
    [{ ledger: response([...entries.slice(1), entries[1]]) }, 'automatic_ledger_summary'],
    [{ rowVisible: false }, 'automatic_ledger_render'],
  ];
  for (const [options, failedStage] of failures) {
    const { checks, run } = probe(options);
    await assert.rejects(run, /Witness check failed/);
    const stages = Object.keys(ledgerChecks);
    const reached = stages.slice(0, stages.indexOf(failedStage) + 1);
    assert.deepEqual(Object.keys(checks).filter((key) => key.startsWith('automatic_ledger_')), reached);
    assert.equal(checks[failedStage], 'fail');
  }
});
