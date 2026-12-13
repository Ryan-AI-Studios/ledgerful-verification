import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  classifyLedgerCenter, proveAutomaticLedger, watchAuthenticatedGet, watchAuthenticatedStatus,
} from './automatic-ledger-witness.mjs';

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
  locatorCount = 1,
  linkVisible = true,
  trialError,
  clickError,
  closeError,
  onboardingStartsVisible = true,
  afterHit = 'ledger',
  rowVisible = true,
} = {}) {
  const checks = {};
  const observations = {};
  const events = [];
  let onboardingVisible = onboardingStartsVisible;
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
    locator: (selector) => {
      assert.equal(selector, '[role="dialog"][aria-modal="true"][aria-labelledby="onboarding-title"]');
      return {
        isVisible: async () => onboardingVisible,
        waitFor: async ({ state, timeout }) => {
          assert.equal(timeout, 15_000);
          assert.equal(onboardingVisible, state === 'visible');
        },
        getByRole: (role, options) => {
          assert.equal(role, 'button');
          assert.deepEqual(options, { name: 'Close onboarding', exact: true });
          return { click: async (clickOptions) => {
            assert.deepEqual(clickOptions, { timeout: 15_000 });
            events.push('close');
            if (closeError) throw closeError;
            onboardingVisible = false;
          } };
        },
      };
    },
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
            evaluate: async (evaluate, selector, options) => {
              assert.equal(evaluate, classifyLedgerCenter);
              assert.match(selector, /onboarding-title/);
              assert.deepEqual(options, { timeout: 15_000 });
              return onboardingVisible ? 'onboarding' : afterHit;
            },
            count: async () => locatorCount,
            isVisible: async () => {
              assert.equal(locatorCount, 1);
              return linkVisible;
            },
            click: async (options) => {
              if (options.trial) {
                assert.deepEqual(options, { trial: true, timeout: 15_000 });
                events.push('trial');
                if (trialError) throw trialError;
                return;
              }
              assert.deepEqual(options, { timeout: 15_000 });
              events.push('click');
              if (clickError) throw clickError;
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
    observations,
    clickTimeout: 15_000,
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
  return { checks, observations, events, run };
}

const ledgerChecks = {
  automatic_ledger_click: 'pass',
  automatic_ledger_response: 'pass',
  automatic_ledger_summary: 'pass',
  automatic_ledger_render: 'pass',
};

test('proves the status, banner, and ledger stages independently', async () => {
  const { checks, observations, events, run } = probe();
  await run();
  assert.deepEqual(checks, {
    automatic_status_authenticated_response: 'pass',
    automatic_status_demo_marker: 'pass',
    automatic_demo_banner: 'pass',
    automatic_onboarding_close: 'pass',
    ...ledgerChecks,
  });
  assert.deepEqual(observations, {
    onboarding: {
      before: { onboarding: 'visible', hit: 'onboarding' },
      after: { onboarding: 'hidden', hit: 'ledger' },
      close: 'success',
    },
    ledger_link_count: 'one',
    ledger_link_visibility: 'visible',
    ledger_link_actionability: 'ready',
    ledger_click_class: 'success',
  });
  assert.deepEqual(events, ['close', 'trial', 'watch', 'click']);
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
    automatic_onboarding_close: 'pass',
    ...ledgerChecks,
  });
});

test('Ledger response watcher binds origin, path, method and bearer', async () => {
  const url = origin + '/api/ledger';
  const ledger = response(entries, { url });
  const replies = [
    response(entries, { url: 'http://127.0.0.1:52002/api/ledger' }),
    response(entries),
    response(entries, { url, method: 'POST' }),
    response(entries, { url, authorization: null }),
    response(entries, { url, authorization: 'Bearer unrelated' }),
    ledger,
  ];
  const page = {
    waitForResponse: async (predicate, options) => {
      assert.deepEqual(options, { timeout: 15_000 });
      for (const reply of replies) {
        if (await predicate(reply)) return reply;
      }
      assert.fail('No matching ledger response');
    },
  };
  assert.equal(await watchAuthenticatedGet(page, origin, '/api/ledger', token, 15_000), ledger);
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
    automatic_onboarding_close: 'pass',
    ...ledgerChecks,
  });
});

test('ledger click, authenticated response, summary, and render have separate failures', async () => {
  const failures = [
    [{ clickError: new Error('click failed') }, 'automatic_ledger_click'],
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

test('classifies click observations without retaining errors or suppressing the real click', async () => {
  const timeout = Object.assign(new Error('synthetic sensitive detail'), { name: 'TimeoutError' });
  const other = new Error('synthetic sensitive detail');
  const cases = [
    [{ locatorCount: 0, trialError: timeout, clickError: timeout }, ['zero', 'unreached', 'timeout', 'timeout']],
    [{ locatorCount: 2, trialError: other, clickError: other }, ['multiple', 'unreached', 'other_error', 'other_error']],
    [{ linkVisible: false, trialError: timeout }, ['one', 'hidden', 'timeout', 'success']],
  ];
  for (const [options, expected] of cases) {
    const { checks, observations, events, run } = probe(options);
    if (options.clickError) {
      await assert.rejects(run, /Witness check failed/);
      assert.equal(checks.automatic_ledger_response, undefined);
    } else {
      await run();
      assert.equal(checks.automatic_ledger_render, 'pass');
    }
    const { onboarding, ...ledger } = observations;
    assert.equal(onboarding.close, 'success');
    assert.deepEqual(Object.values(ledger), expected);
    assert.deepEqual(events, ['close', 'trial', 'watch', 'click']);
  }
});

test('missing onboarding, failed close, and continued obstruction do not certify Ledger', async () => {
  for (const options of [
    { onboardingStartsVisible: false },
    { closeError: new Error('synthetic private detail') },
    { afterHit: 'other_modal' },
    { afterHit: 'synthetic private detail' },
  ]) {
    const { checks, observations, events, run } = probe(options);
    await assert.rejects(run, /Witness check failed/);
    assert.equal(checks.automatic_onboarding_close, 'fail');
    assert.equal(checks.automatic_ledger_click, undefined);
    assert.equal(events.includes('click'), false);
    assert.ok(!JSON.stringify(observations).includes('synthetic private detail'));
  }
});

test('center hit classification returns only fixed classes and handles descendants', () => {
  const selector = '[aria-labelledby="onboarding-title"]';
  const modal = {};
  const child = {};
  let bounds = { left: 100, top: 20, width: 40, height: 10 };
  let hit;
  const link = {
    getBoundingClientRect: () => bounds,
    contains: (element) => element === link || element === child,
    ownerDocument: {
      defaultView: { innerWidth: 1280, innerHeight: 720 },
      elementFromPoint: (x, y) => {
        assert.deepEqual([x, y], [120, 25]);
        return hit;
      },
    },
  };
  for (const [candidate, expected] of [
    [link, 'ledger'], [child, 'ledger'], [null, 'empty'],
    [{ closest: (query) => query === selector ? modal : null }, 'onboarding'],
    [{ closest: (query) => query === selector ? null : modal }, 'other_modal'],
    [{ closest: () => null }, 'other'],
  ]) {
    hit = candidate;
    assert.equal(classifyLedgerCenter(link, selector), expected);
  }
  bounds = { ...bounds, left: -50 };
  assert.equal(classifyLedgerCenter(link, selector), 'outside');
});
