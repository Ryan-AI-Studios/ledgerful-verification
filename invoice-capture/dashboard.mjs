import { chromium } from 'playwright-core';
import { pageEmptyState } from './lib.mjs';

const timeout = 15_000;
const viewport = { width: 1440, height: 900 };

function expect(value, code = 'check') {
  if (!value) throw new Error('Dashboard capture check failed: ' + code);
}

function isLoopbackHost(hostname) {
  return hostname === 'localhost' || hostname === '::1' || hostname === '[::1]'
    || /^127\./.test(hostname);
}

async function waitForQuietNetwork(activeRequests, { idleMs = 600, timeoutMs = 20_000 } = {}) {
  const started = Date.now();
  let quietSince = null;
  while (Date.now() - started < timeoutMs) {
    if (activeRequests.size === 0) {
      if (quietSince === null) quietSince = Date.now();
      if (Date.now() - quietSince >= idleMs) return { quiet: true, timedOut: false };
    } else {
      quietSince = null;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return { quiet: false, timedOut: true };
}

async function dismissOnboardingIfPresent(page, warn) {
  const close = page.getByRole('button', { name: /Close onboarding/i }).first();
  try {
    await close.waitFor({ state: 'visible', timeout: 1_500 });
  } catch (error) {
    if (error instanceof Error && (error.name === 'TimeoutError' || /Timeout/i.test(error.message))) return;
    throw error;
  }
  try {
    await close.click({ timeout: 5_000 });
    await page.getByRole('dialog').first().waitFor({ state: 'hidden', timeout: 5_000 });
  } catch {
    warn('onboarding_dismiss_failed');
  }
}

async function frameChangesViewport(page, main, panel, warn) {
  let scrollerInfo = null;
  try {
    scrollerInfo = await panel.evaluate((element, fraction) => {
      let scroller = element.parentElement;
      while (scroller && scroller !== document.body && scroller !== document.documentElement) {
        const style = getComputedStyle(scroller);
        const scrollable = /(auto|scroll|overlay)/.test(style.overflowY)
          && scroller.scrollHeight > scroller.clientHeight + 2;
        if (scrollable) break;
        scroller = scroller.parentElement;
      }
      const rect = element.getBoundingClientRect();
      const delta = rect.top - window.innerHeight * fraction;
      const usesElementScroller = scroller && scroller !== document.body && scroller !== document.documentElement;
      if (usesElementScroller) {
        scroller.scrollTop = Math.max(0, scroller.scrollTop + delta);
      } else {
        window.scrollTo(0, Math.max(0, window.scrollY + delta));
      }
      return {
        usesElementScroller,
        tag: usesElementScroller ? scroller.tagName.toLowerCase() : null,
        id: usesElementScroller ? (scroller.id || null) : null,
      };
    // Near the top: the list above grows with the time range (90 days: 15 rows).
    }, 0.12);
    await page.waitForTimeout(150);
  } catch (error) {
    warn('screenshot_framing:changes:scroll_failed');
  }
  let panelTopInViewport = null;
  let panelTopVisible = false;
  try {
    panelTopInViewport = await panel.evaluate((element) => element.getBoundingClientRect().top);
    panelTopVisible = panelTopInViewport >= 0 && panelTopInViewport < viewport.height - 50;
  } catch {
    warn('screenshot_framing:changes:panel_measure_failed');
  }
  let tableVisible = false;
  let tableRect = null;
  try {
    const table = main.locator('table').first();
    if (await table.count() > 0) {
      tableRect = await table.evaluate((element) => {
        const rect = element.getBoundingClientRect();
        return { top: rect.top, bottom: rect.bottom, height: rect.height };
      });
      tableVisible = tableRect.height > 0 && tableRect.bottom > 0 && tableRect.top < viewport.height
        && (panelTopInViewport === null || tableRect.top < panelTopInViewport);
    }
  } catch {
    warn('screenshot_framing:changes:table_measure_failed');
  }
  if (!panelTopVisible) {
    warn(`screenshot_framing:changes:panel_top_not_in_viewport:${panelTopInViewport === null ? 'null' : Math.round(panelTopInViewport)}`);
  }
  if (!tableVisible) warn('screenshot_framing:changes:table_not_visible_above_panel');
  return { panelTopInViewport, panelTopVisible, tableVisible, tableRect, scroller: scrollerInfo };
}

async function scrollToTop(page, panel) {
  try {
    await panel.evaluate((element) => {
      let scroller = element.parentElement;
      while (scroller && scroller !== document.body && scroller !== document.documentElement) {
        const style = getComputedStyle(scroller);
        if (/(auto|scroll|overlay)/.test(style.overflowY) && scroller.scrollHeight > scroller.clientHeight + 2) {
          scroller.scrollTop = 0;
          return;
        }
        scroller = scroller.parentElement;
      }
      window.scrollTo(0, 0);
    });
  } catch {
    await page.evaluate(() => window.scrollTo(0, 0)).catch(() => {});
  }
}

async function readMainState(main) {
  return main.evaluate((element) => {
    const headingNodes = [...element.querySelectorAll('h1,h2,h3,[role="heading"]')];
    const headings = headingNodes
      .map((node) => (node.innerText ?? node.textContent ?? '').trim())
      .filter(Boolean);
    const text = element.innerText ?? '';
    const rows = [...element.querySelectorAll('table tbody tr')]
      .filter((rowText) => !/No entries found\.|No verification steps found\./i.test(rowText.innerText ?? ''))
      .length;
    const hasNoDataHeading = headingNodes
      .some((node) => /^No data yet$/i.test((node.innerText ?? node.textContent ?? '').trim()));
    return { headings, text, rows, hasNoDataHeading };
  });
}

async function frameSimpleViewport(page, heading, content, pageKey, warn) {
  await scrollToTop(page, page.locator('main').first());
  await page.waitForTimeout(150);
  const framing = {
    headingTopInViewport: null,
    headingVisible: false,
    contentTopInViewport: null,
    contentVisible: false,
  };
  try {
    const box = await heading.boundingBox();
    framing.headingTopInViewport = box ? box.y : null;
    framing.headingVisible = Boolean(box) && box.y >= 0 && box.y < viewport.height - 30;
  } catch {
    warn(`screenshot_framing:${pageKey}:heading_measure_failed`);
  }
  try {
    const box = await content.boundingBox();
    framing.contentTopInViewport = box ? box.y : null;
    framing.contentVisible = Boolean(box) && box.y >= 0 && box.y < viewport.height - 30;
  } catch {
    warn(`screenshot_framing:${pageKey}:content_measure_failed`);
  }
  if (!framing.headingVisible) {
    warn(`screenshot_framing:${pageKey}:heading_not_in_viewport:${framing.headingTopInViewport === null ? 'null' : Math.round(framing.headingTopInViewport)}`);
  }
  if (!framing.contentVisible) {
    warn(`screenshot_framing:${pageKey}:content_not_in_viewport:${framing.contentTopInViewport === null ? 'null' : Math.round(framing.contentTopInViewport)}`);
  }
  return framing;
}

async function findSidebarLink(page, sidebarLocator, href, name) {
  let link = sidebarLocator.locator(`a[href="${href}"]`).first();
  if (await link.count() === 0) link = sidebarLocator.getByRole('link', { name: new RegExp(`^${name}$`, 'i') }).first();
  if (await link.count() === 0) link = page.locator(`a[href="${href}"]`).first();
  if (await link.count() === 0) link = page.getByRole('link', { name: new RegExp(`^${name}$`, 'i') }).first();
  return link;
}

function waitForApiResponse(page, origin, pathname, timeoutMs = timeout) {
  return page.waitForResponse((reply) => {
    try {
      const url = new URL(reply.url());
      return url.origin === origin && url.pathname === pathname && reply.request().method() === 'GET';
    } catch {
      return false;
    }
  }, { timeout: timeoutMs }).catch(() => null);
}

export async function captureDashboard({
  origin, token, env, key, fixture, forbiddenText,
  onSidebarStatus, onScreenshot, onWarning, onDiagnostic,
}) {
  const warn = (code) => { onWarning?.(code); };
  const diagnose = (name, value) => { onDiagnostic?.(name, value); };
  const sanitize = (text) => {
    let value = String(text ?? '');
    if (token) value = value.split(token).join('<TOKEN>');
    for (const forbidden of forbiddenText ?? []) {
      if (typeof forbidden === 'string' && forbidden.length >= 8) value = value.split(forbidden).join('<PRIVATE>');
    }
    return value.slice(0, 500);
  };
  const browser = await chromium.launch({ headless: true, timeout, env });
  try {
    const context = await browser.newContext({ serviceWorkers: 'block', viewport, deviceScaleFactor: 2 });
    const blockedRequests = [];
    const nonLoopbackRequests = [];
    const seenBlocked = new Set();
    const recordBlocked = (url, resourceType) => {
      let parsed;
      try { parsed = new URL(url); } catch { return; }
      const info = {
        origin: parsed.origin,
        host: parsed.hostname,
        path: parsed.pathname,
        resourceType: resourceType ?? 'unknown',
      };
      const keyText = info.origin + info.path + ':' + info.resourceType;
      if (seenBlocked.has(keyText)) return;
      seenBlocked.add(keyText);
      blockedRequests.push(info);
      diagnose('blockedRequests', blockedRequests.slice());
      const networkProtocol = ['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol);
      if (networkProtocol && !isLoopbackHost(parsed.hostname)) {
        nonLoopbackRequests.push(info);
        diagnose('nonLoopbackRequests', nonLoopbackRequests.slice());
      }
    };
    await context.route('**/*', (route) => {
      const request = route.request();
      try {
        const url = new URL(request.url());
        if (url.origin === origin) return route.continue();
        recordBlocked(request.url(), request.resourceType());
        return route.abort();
      } catch {
        return route.abort();
      }
    });
    await context.addInitScript(() => {
      window.__invoiceCaptureCspViolations = 0;
      window.addEventListener('securitypolicyviolation', () => { window.__invoiceCaptureCspViolations += 1; });
    });
    const page = await context.newPage();
    page.setDefaultTimeout(timeout);
    page.setDefaultNavigationTimeout(timeout);
    const consoleErrors = [];
    const pageErrors = [];
    const cspConsoleMessages = [];
    page.on('pageerror', (error) => {
      pageErrors.push(sanitize(error?.message ?? error));
      diagnose('pageErrors', pageErrors.slice(-20));
    });
    page.on('console', (message) => {
      const text = message.text();
      if (/content.security.policy|refused to execute/i.test(text)) {
        cspConsoleMessages.push(sanitize(text));
        diagnose('cspConsoleMessages', cspConsoleMessages.slice(-20));
      } else if (message.type() === 'error') {
        consoleErrors.push(sanitize(text));
        diagnose('consoleErrors', consoleErrors.slice(-20));
      }
    });
    page.on('request', (request) => {
      const url = request.url();
      try {
        const parsed = new URL(url);
        if (parsed.origin !== origin) recordBlocked(url, request.resourceType());
      } catch {
        // Ignore non-URL requests (for example data URLs).
      }
    });
    const active = new Set();
    const isEventStream = (request) => {
      if (request.resourceType() === 'eventsource') return true;
      try { return new URL(request.url()).pathname === '/api/events'; } catch { return false; }
    };
    page.on('request', (request) => {
      if (!isEventStream(request)) active.add(request);
    });
    const settled = (request) => { active.delete(request); };
    page.on('requestfinished', settled);
    page.on('requestfailed', settled);
    const networkIdleLog = [];
    const recordQuiet = async (stage) => {
      const result = await waitForQuietNetwork(active);
      networkIdleLog.push({ stage, ...result });
      diagnose('networkIdle', networkIdleLog.slice());
      if (result.timedOut) warn(`network_idle_timeout:${stage}`);
      return result;
    };
    const assertLoopbackOnly = (stage) => {
      if (nonLoopbackRequests.length > 0) {
        const first = nonLoopbackRequests[0];
        throw new Error(`Dashboard capture check failed: non_loopback_request:${stage}:${first.host}${first.path}`);
      }
    };
    const pages = {};
    const recordPage = (pageKey, raw, extra = {}) => {
      const emptyState = pageEmptyState(pageKey, raw);
      pages[pageKey] = {
        emptyState,
        heading: sanitize(raw?.headings?.[0] ?? ''),
        rows: Number.isFinite(Number(raw?.rows)) ? Number(raw.rows) : null,
        ...extra,
      };
      diagnose('pages', JSON.parse(JSON.stringify(pages)));
      if (emptyState) warn(`empty_state:${pageKey}`);
      return emptyState;
    };

    const changesUrl = origin + '/changes';
    const document = await page.goto(changesUrl, { waitUntil: 'load' });
    expect(document?.status() === 200 && document.url() === changesUrl,
      'changes_page_not_rendered:document');
    try {
      await page.waitForLoadState('networkidle', { timeout: 8_000 });
    } catch {
      warn('networkidle_timeout:sign_in_page');
    }
    const csp = await document.headerValue('content-security-policy');
    const scriptSource = csp?.split(';').map((value) => value.trim()).filter((value) => value.startsWith('script-src '));
    expect(scriptSource?.length === 1 && /^script-src 'self'( 'sha256-[A-Za-z0-9+/]{43}=')+$/.test(scriptSource[0]),
      'csp');
    assertLoopbackOnly('changes_document');

    const signInHeading = page.getByRole('heading', { name: /sign in/i }).first();
    const tokenInput = page.locator('input[type="password"][name="token"], input[name="token"][type="password"], input[type="password"], input[name="token"]').first();
    try {
      await tokenInput.waitFor({ state: 'visible', timeout });
    } catch {
      throw new Error('Dashboard capture check failed: sign_in_not_available:token_input_missing');
    }
    let signInButton = page.getByRole('button', { name: /^\s*sign in\s*$/i }).first();
    if (await signInButton.count() === 0) signInButton = page.locator('button[type="submit"]').first();
    try {
      await signInButton.waitFor({ state: 'visible', timeout: 5_000 });
    } catch {
      throw new Error('Dashboard capture check failed: sign_in_not_available:button_missing');
    }
    await tokenInput.fill(token);
    await signInButton.click();
    const main = page.getByRole('main').first();
    try {
      await main.waitFor({ state: 'visible', timeout });
      await main.getByRole('heading', { name: /^changes$/i }).first().waitFor({ state: 'visible', timeout });
    } catch {
      if (await tokenInput.isVisible().catch(() => false)) {
        throw new Error('Dashboard capture check failed: sign_in_rejected');
      }
      throw new Error('Dashboard capture check failed: changes_page_not_rendered:main_or_heading');
    }
    assertLoopbackOnly('sign_in');
    try {
      await main.locator('[aria-label="Data source: live"]').first().waitFor({ state: 'visible', timeout: 5_000 });
    } catch {
      warn('changes_live_badge_missing');
    }

    const row = main.getByRole('row').filter({ hasText: fixture.child.message }).first();
    const ageDays = (Date.now() - Date.parse(fixture.child.date)) / 86_400_000;
    expect(ageDays >= 0 && ageDays < 365, 'fixture_age');
    await recordQuiet('changes_initial');
    for (const days of [30, 90, 365]) {
      if (await row.isVisible().catch(() => false)) break;
      if (ageDays < (days === 30 ? 7 : days === 90 ? 30 : 90)) break;
      const loadMore = main.getByRole('button', { name: new RegExp(`Load more.*${days}\\s*days`, 'i') }).first();
      const winner = await Promise.race([
        row.waitFor({ state: 'visible', timeout: 1_500 }).then(() => 'row').catch(() => null),
        loadMore.waitFor({ state: 'visible', timeout: 2_500 }).then(() => 'more').catch(() => null),
      ]);
      if (winner === 'row' || await row.isVisible().catch(() => false)) break;
      if (winner === 'more' || await loadMore.isVisible().catch(() => false)) {
        const changed = page.waitForResponse((reply) => {
          try {
            const url = new URL(reply.url());
            return url.origin === origin && url.pathname === '/api/changes'
              && reply.request().method() === 'GET';
          } catch {
            return false;
          }
        }, { timeout: 8_000 }).catch(() => null);
        try {
          await loadMore.click({ timeout: 5_000 });
        } catch {
          warn(`load_more_click_failed:${days}`);
          break;
        }
        await changed;
        await recordQuiet('changes_load_more');
      } else {
        warn(`load_more_missing:${days}`);
      }
      if (ageDays < days) break;
    }
    try {
      await row.waitFor({ state: 'visible', timeout: 5_000 });
    } catch {
      throw new Error('Dashboard capture check failed: changes_page_not_rendered:reviewed_row_missing');
    }

    const observed = page.waitForResponse(async (reply) => {
      try {
        const url = new URL(reply.url());
        return url.origin === origin && url.pathname === '/api/change-evidence'
          && Object.entries(key).every(([field, value]) => url.searchParams.get(field) === value)
          && reply.request().method() === 'GET'
          && await reply.request().headerValue('authorization') === 'Bearer ' + token;
      } catch {
        return false;
      }
    }, { timeout: timeout * 2 });
    observed.catch(() => {});
    let viewButton = row.getByRole('button', { name: /view evidence/i }).first();
    if (await viewButton.count() === 0) viewButton = row.getByRole('link', { name: /view evidence/i }).first();
    if (await viewButton.count() === 0) viewButton = row.getByText(/view evidence/i).first();
    if (await viewButton.count() === 0) {
      throw new Error('Dashboard capture check failed: evidence_panel_not_rendered:view_evidence_control_missing');
    }
    await viewButton.click();
    const response = await observed;
    if (response) {
      if (response.status() !== 200) {
        throw new Error(`Dashboard capture check failed: evidence_panel_not_rendered:api_status_${response.status()}`);
      }
      const packet = await response.json();
      if (!(Object.entries(key).every(([field, value]) => packet[field] === value)
        && packet.comparison?.status === 'comparable' && packet.verification?.status === 'recorded')) {
        throw new Error('Dashboard capture check failed: evidence_panel_not_rendered:api_packet_mismatch');
      }
    } else {
      warn('evidence_api_response_not_observed');
    }

    const panelHeading = main.getByRole('heading', { name: /change evidence/i }).first();
    try {
      await panelHeading.waitFor({ state: 'visible', timeout: timeout * 2 });
    } catch {
      throw new Error('Dashboard capture check failed: evidence_panel_not_rendered:heading_missing');
    }
    let panel = main.getByRole('region', { name: /change evidence/i }).first();
    if (await panel.count() === 0) {
      panel = panelHeading.locator('xpath=ancestor::section[1]');
    }
    if (await panel.count() === 0) {
      panel = panelHeading.locator('xpath=ancestor::div[1]');
    }
    try {
      await panel.waitFor({ state: 'visible', timeout: 5_000 });
    } catch {
      throw new Error('Dashboard capture check failed: evidence_panel_not_rendered:region_missing');
    }
    diagnose('panel', {
      tag: await panel.evaluate((element) => element.tagName.toLowerCase()),
      role: await panel.getAttribute('role'),
    });

    const dependencyHeading = main.getByRole('heading', { name: /dependency changes/i }).first();
    try {
      await dependencyHeading.waitFor({ state: 'visible', timeout: 10_000 });
    } catch {
      throw new Error('Dashboard capture check failed: evidence_panel_not_rendered:dependency_heading_missing');
    }
    let dependencySection = dependencyHeading.locator('xpath=ancestor::section[1]');
    if (await dependencySection.count() === 0) {
      dependencySection = dependencyHeading.locator('xpath=ancestor::*[.//*[contains(@aria-label,"Resolved call relationships")]][1]');
    }
    if (await dependencySection.count() === 0) {
      dependencySection = dependencyHeading.locator('xpath=ancestor::div[1]');
    }
    diagnose('dependencySection', {
      tag: await dependencySection.evaluate((element) => element.tagName.toLowerCase()),
      text: sanitize((await dependencySection.innerText().catch(() => '')).replace(/\s+/g, ' ').trim()),
    });
    const relationships = dependencySection.getByRole('list', { name: /Resolved call relationships/i }).first();
    const depScope = (await relationships.count() > 0) ? relationships : dependencySection;
    for (const [code, pattern] of [
      ['invoice_path', /src\/invoice\.ts/],
      ['discount_path', /src\/discount\.ts/],
      ['added', /\bAdded\b/i],
    ]) {
      try {
        await depScope.getByText(pattern).first().waitFor({ state: 'visible', timeout: 6_000 });
      } catch {
        throw new Error(`Dashboard capture check failed: evidence_panel_not_rendered:dependency_${code}_missing`);
      }
    }
    try {
      await dependencySection.getByText(/Unchanged resolved relationships/i).first().waitFor({ state: 'visible', timeout: 4_000 });
    } catch {
      warn('evidence_panel_missing:unchanged_relationships_text');
    }
    for (const [name, locator, code] of [
      ['verification_heading', panel.getByRole('heading', { name: /verification/i }).first(), 'verification_heading_missing'],
      ['recorded_execution', panel.getByText(/Recorded execution/i).first(), 'recorded_execution_missing'],
      ['recorded_exit_zero', panel.getByText(/Recorded success.*exit 0/i).first(), 'recorded_exit_zero_missing'],
    ]) {
      try {
        await locator.waitFor({ state: 'visible', timeout: 4_000 });
      } catch {
        warn(`evidence_panel_missing:${code}`);
      }
    }

    await recordQuiet('evidence_panel');
    const sidebar = page.getByRole('complementary', { name: /Sidebar Navigation/i }).first();
    let sidebarLocator = sidebar;
    if (await sidebarLocator.count() === 0) sidebarLocator = page.locator('aside').first();
    const statusLink = sidebarLocator.locator('a[href="/status"]').first();
    let sidebarStatusText = '';
    try {
      if (await statusLink.count() > 0) {
        await statusLink.waitFor({ state: 'visible', timeout: 5_000 });
        sidebarStatusText = (await statusLink.innerText()).replace(/\s+/g, ' ').trim();
      }
    } catch {
      // Fall back to reading the sidebar text below.
    }
    if (!sidebarStatusText) {
      const sidebarText = await sidebarLocator.innerText().catch(() => '');
      const match = sidebarText.match(/Status[^\n]*/i);
      if (match) sidebarStatusText = match[0].replace(/\s+/g, ' ').trim();
    }
    if (!sidebarStatusText) {
      warn('sidebar_status_missing');
    } else {
      onSidebarStatus?.(sidebarStatusText);
      if (/\bcritical\b/i.test(sidebarStatusText)) {
        throw new Error('Dashboard capture check failed: sidebar_critical');
      }
    }
    diagnose('sidebarStatusText', sidebarStatusText || null);

    const assertCleanPage = async (label) => {
      const visibleText = await page.locator('body').innerText();
      const signInVisible = await tokenInput.isVisible().catch(() => false)
        || await signInHeading.isVisible().catch(() => false);
      expect(!signInVisible, `page_clean:${label}:sign_in_visible`);
      const leaked = (forbiddenText ?? []).filter((text) => visibleText.includes(text));
      expect(leaked.length === 0, `page_clean:${label}:forbidden_text`);
      const cspViolations = await page.evaluate(() => window.__invoiceCaptureCspViolations || 0);
      diagnose('cspViolations', cspViolations);
      expect(cspViolations === 0 && cspConsoleMessages.length === 0, `page_clean:${label}:csp_violation`);
    };
    await assertCleanPage('changes');

    const changesRaw = await readMainState(main);
    const changesEmptyState = recordPage('changes', {
      ...changesRaw,
      expectedRowVisible: await row.isVisible().catch(() => false),
    });

    // a. 1440x900 viewport showing the end of the Changes table and the evidence panel.
    const framing = await frameChangesViewport(page, main, panel, warn);
    diagnose('framing', framing);
    await page.waitForTimeout(150);
    const changes = await page.screenshot({ fullPage: false, animations: 'disabled', type: 'png' });
    await onScreenshot?.('changes', 'dashboard-changes.png', changes, { emptyState: changesEmptyState });

    // b. Element screenshot of the Dependency changes section only.
    const dependency = await dependencySection.screenshot({ animations: 'disabled', type: 'png' });
    await onScreenshot?.('dependency', 'dashboard-dependency.png', dependency, { emptyState: changesEmptyState });

    // c. Full-page Changes capture for the record.
    await scrollToTop(page, panel);
    await page.waitForTimeout(150);
    const full = await page.screenshot({ fullPage: true, animations: 'disabled', type: 'png' });
    await onScreenshot?.('full', 'dashboard-full.png', full, { emptyState: changesEmptyState });

    // e. 1440x900 viewport of the Hotspots page (90-day default range).
    const hotspotsLink = await findSidebarLink(page, sidebarLocator, '/hotspots', 'Hotspots');
    if (await hotspotsLink.count() === 0) {
      warn('hotspots:link_missing');
    } else {
      const hotspotsResponse = waitForApiResponse(page, origin, '/api/hotspots');
      try {
        await hotspotsLink.click({ timeout: 5_000 });
      } catch {
        warn('hotspots:click_failed');
      }
      const reply = await hotspotsResponse;
      if (!reply) warn('hotspots:api_response_not_observed');
      else if (reply.status() !== 200) warn(`hotspots:api_status_${reply.status()}`);
      const hotspotsHeading = main.getByRole('heading', { name: /^Hotspots\b/i }).first();
      try {
        await hotspotsHeading.waitFor({ state: 'visible', timeout });
      } catch {
        warn('hotspots:heading_missing');
      }
      const hotspotsTable = main.locator('table').first();
      try {
        await hotspotsTable.waitFor({ state: 'visible', timeout: 10_000 });
      } catch {
        warn('hotspots:table_missing');
      }
      await dismissOnboardingIfPresent(page, warn);
      await recordQuiet('hotspots');
      await assertCleanPage('hotspots');
      assertLoopbackOnly('hotspots');
      const hotspotsRaw = await readMainState(main);
      const hotspotsEmptyState = recordPage('hotspots', hotspotsRaw, {
        apiStatus: reply ? reply.status() : null,
        framing: await frameSimpleViewport(page, hotspotsHeading, hotspotsTable, 'hotspots', warn),
      });
      const hotspotsImage = await page.screenshot({ fullPage: false, animations: 'disabled', type: 'png' });
      await onScreenshot?.('hotspots', 'dashboard-hotspots.png', hotspotsImage, { emptyState: hotspotsEmptyState });
    }

    // f. 1440x900 viewport of the Verify (Verification History) page.
    const verifyLink = await findSidebarLink(page, sidebarLocator, '/verify', 'Verify');
    if (await verifyLink.count() === 0) {
      warn('verify:link_missing');
    } else {
      const verifyWaiters = ['/api/verify/health', '/api/verify/steps', '/api/verify/history']
        .map((pathname) => waitForApiResponse(page, origin, pathname));
      try {
        await verifyLink.click({ timeout: 5_000 });
      } catch {
        warn('verify:click_failed');
      }
      const verifyReplies = await Promise.all(verifyWaiters);
      const apiStatuses = {};
      verifyReplies.forEach((reply, index) => {
        const name = ['health', 'steps', 'history'][index];
        apiStatuses[name] = reply ? reply.status() : null;
        if (!reply) warn(`verify:api_${name}_response_not_observed`);
        else if (reply.status() !== 200) warn(`verify:api_${name}_status_${reply.status()}`);
      });
      const verifyHeading = main.getByRole('heading', { name: /Verification History/i }).first();
      try {
        await verifyHeading.waitFor({ state: 'visible', timeout });
      } catch {
        warn('verify:heading_missing');
      }
      const healthRegion = main.getByRole('region', { name: /Verification health/i }).first();
      try {
        await healthRegion.waitFor({ state: 'visible', timeout });
      } catch {
        warn('verify:health_region_missing');
      }
      try {
        await page.waitForFunction(() => !document.querySelector('main [aria-busy="true"]'), null, { timeout: 10_000 });
      } catch {
        warn('verify:busy_timeout');
      }
      await dismissOnboardingIfPresent(page, warn);
      await recordQuiet('verify');
      await assertCleanPage('verify');
      assertLoopbackOnly('verify');
      const verifyRaw = await readMainState(main);
      const verifyEmptyState = recordPage('verify', verifyRaw, {
        apiStatuses,
        framing: await frameSimpleViewport(page, verifyHeading, healthRegion, 'verify', warn),
      });
      const verifyImage = await page.screenshot({ fullPage: false, animations: 'disabled', type: 'png' });
      await onScreenshot?.('verify', 'dashboard-verify.png', verifyImage, { emptyState: verifyEmptyState });
    }

    assertLoopbackOnly('complete');
    return { sidebarStatusText, pages };
  } finally {
    await browser.close();
  }
}
