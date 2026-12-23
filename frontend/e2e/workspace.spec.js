import { test, expect } from '@playwright/test';
import { user, org, now, objects, groups } from './fixtures';
const devices = [
  {
    id: 'aabbccddee01',
    name: 'Paris gateway',
    kind: 'gateway',
    tier: 0,
    col: 1,
    health: 'unknown',
    health_label: 'Connected · SLE not assessed',
    parent: null,
    ip: '10.0.0.1',
    model: 'SSR120',
    clients: null,
  },
  {
    id: 'aabbccddee02',
    name: 'Access switch 1',
    kind: 'switch',
    tier: 2,
    col: 0,
    health: 'unknown',
    health_label: 'Connected · SLE not assessed',
    parent: null,
    ip: '10.0.0.2',
    model: 'EX4400',
    clients: 24,
  },
  {
    id: 'aabbccddee03',
    name: 'Access switch 2',
    kind: 'switch',
    tier: 2,
    col: 2,
    health: 'unknown',
    health_label: 'Connected · SLE not assessed',
    parent: null,
    ip: '10.0.0.3',
    model: 'EX4100',
    clients: 18,
  },
  {
    id: 'aabbccddee04',
    name: 'Meeting room AP',
    kind: 'ap',
    tier: 3,
    col: 0,
    health: 'error',
    health_label: 'Disconnected',
    parent: 'aabbccddee02',
    ip: '10.0.0.4',
    model: 'AP45',
    clients: 0,
  },
  {
    id: 'aabbccddee05',
    name: 'Lobby AP',
    kind: 'ap',
    tier: 3,
    col: 1,
    health: 'unknown',
    health_label: 'Connected · SLE not assessed',
    parent: 'aabbccddee02',
    ip: '10.0.0.5',
    model: 'AP45',
    clients: 12,
  },
  {
    id: 'aabbccddee06',
    name: 'Office AP',
    kind: 'ap',
    tier: 3,
    col: 2,
    health: 'unknown',
    health_label: 'Connected · SLE not assessed',
    parent: 'aabbccddee03',
    ip: '10.0.0.6',
    model: 'AP45',
    clients: 22,
  },
].map((d) => ({ ...d, mac: d.id, last_seen: now, uplink: d.parent ? 'ge-0/0/3' : null }));
const deviceImpact = (index, overrides = {}) => ({
  device_id: devices[index].id,
  device_name: devices[index].name,
  session_id: 's' + index,
  severity: 'ok',
  config_state: 'applied',
  detected_at: '2026-09-09T11:02:00Z',
  snapshot_at: '2026-09-09T11:02:12Z',
  configured_at: '2026-09-09T11:02:45Z',
  monitoring_started_at: '2026-09-09T11:02:45Z',
  monitoring_ends_at: '2026-09-09T12:02:45Z',
  completed_at: null,
  monitoring_state: 'monitoring',
  progress: 62,
  observation_count: 7,
  headline: 'No negative impact detected in the available samples.',
  metrics: [{ name: 'switch-throughput', baseline: 99.5, latest: 98, delta: -1.5 }],
  collection_errors: [],
  shared_window: false,
  ...overrides,
});
const changes = [
  {
    id: 'c1',
    audit_id: 'a1',
    change_group_id: 'g1',
    occurred_at: '2026-09-09T11:02:00Z',
    actor: 'Thomas',
    change_type: 'Switch template',
    title: 'PoE disabled on meeting room ports',
    summary: '',
    impacts: [
      deviceImpact(1, {
        severity: 'critical',
        headline: 'PoE stopped supplying a port with an attached client.',
      }),
      deviceImpact(2),
    ],
  },
  {
    id: 'c2',
    audit_id: 'a2',
    change_group_id: 'g2',
    occurred_at: '2026-09-09T09:14:00Z',
    actor: 'Thomas',
    change_type: 'RF template',
    title: 'Radio channel policy updated',
    summary: '',
    impacts: [deviceImpact(3), deviceImpact(4), deviceImpact(5)],
  },
  {
    id: 'c3',
    audit_id: 'a3',
    change_group_id: 'g3',
    occurred_at: '2026-09-09T08:23:00Z',
    actor: 'Operations',
    change_type: 'Gateway template',
    title: 'WAN path preferences updated',
    summary: '',
    impacts: [
      deviceImpact(0, {
        config_state: 'pending',
        severity: 'unknown',
        progress: 0,
        monitoring_state: 'not_started',
        configured_at: null,
        headline: 'Waiting for the device configuration report.',
      }),
    ],
  },
];
const restoreOperation = {
  id: 'op-scroll',
  mode: 'non_destructive',
  include_dependencies: true,
  requested_version_ids: ['v0'],
  target_at: now,
  status: 'planned',
  actions: Array.from({ length: 40 }, (_, i) => ({
    logical_object_id: `restore-object-${i}`,
    source_version_id: `restore-version-${i}`,
    order: i,
    action: 'update',
    scope: 'org',
    object_type: 'wlans',
    object_name: `Restore WLAN ${i}`,
    current_mist_id: `mist-wlan-${i}`,
    site_mist_id: null,
    configuration: {},
    depends_on: [],
    status: 'pending',
    resulting_mist_id: null,
    error: null,
  })),
  warnings: [],
  preflight_errors: [],
  credential_actor: null,
  started_at: null,
  completed_at: null,
  created_at: now,
  task_id: null,
  approval: null,
  compensation_available: false,
};
const pushWorkspace = new WeakMap();
test.beforeEach(async ({ page }) => {
  await page.routeWebSocket('**/api/v1/live', (socket) => {
    socket.onMessage((raw) => {
      const msg = JSON.parse(String(raw));
      if (msg.op === 'ping') socket.send(JSON.stringify({ op: 'pong' }));
      if (msg.op === 'sub' && msg.topic === 'workspace') {
        let seq = 0;
        let data = {
          changes: 0, impact: 0, unread: 0, notification: null,
          backup_id: null, backup_kind: null, backup_status: null, checked_at: null,
        };
        const push = (values) => {
          data = { ...data, ...values };
          socket.send(JSON.stringify({ op: 'snap', id: msg.id, seq: ++seq, data }));
        };
        pushWorkspace.set(page, push);
        push({});
      }
      if (msg.op === 'sub' && msg.topic === 'timeline') {
        socket.send(JSON.stringify({
          op: 'snap', id: msg.id, seq: 1,
          data: {
            items: changes.map((c) => ({
              at: c.occurred_at, severity: 'none', label: c.title, change_group_id: c.id,
            })),
            range_start: '2026-09-08T12:00:00Z', range_end: now,
          },
        }));
      }
    });
  });
  page.on('console', (message) => {
    if (message.type() === 'error') console.error('BROWSER:', message.text());
  });
  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url()),
      path = url.pathname;
    let json = { items: [], total: 0 };
    if (path.endsWith('/overview'))
      json = {
        generated_at: now,
        range_start: '2026-09-08T12:00:00Z',
        range_end: now,
        counts: {
          change_groups: 3,
          impacting: 1,
          mine: 1,
          unrecovered: 1,
          pending_approvals: 0,
          failed_restores: 0,
        },
        change_groups: groups.slice(0, 3),
        safety_net: [
          {
            key: 'backup',
            label: 'Configuration backup',
            status: 'ok',
            detail: '100 objects captured',
          },
          {
            key: 'webhook',
            label: 'Webhook collection',
            status: 'ok',
            detail: 'Last received 12:00 UTC',
          },
          {
            key: 'credential',
            label: 'Service token',
            status: 'ok',
            detail: 'Read-only access verified',
          },
        ],
        pending_approvals: [],
        failed_restores: [],
        latest_snapshot_at: now,
        latest_snapshot_objects: 100,
      };
    else if (path.endsWith('/auth/me')) json = user;
    else if (path.endsWith('/account/profile')) json = user;
    else if (path.endsWith('/organizations')) json = { items: [org], total: 1 };
    else if (path.endsWith('/version')) json = { version: '0.6.5' };
    else if (path.endsWith('/health'))
      json = { status: 'ok', version: '0.6.5', checked_at: now, components: [] };
    else if (path.endsWith('/point-in-time/markers'))
      json = {
        items: changes.map((c) => ({
          at: c.occurred_at,
          severity: 'none',
          label: c.title,
          change_group_id: c.id,
        })),
        range_start: '2026-09-08T12:00:00Z',
        range_end: now,
      };
    else if (path.endsWith('/objects/facets'))
      json = {
        types: [{ id: 'settings', name: 'Settings', count: 100 }],
        sites: [{ id: 'site1', name: 'Paris lab', count: 100 }],
      };
    else if (path.endsWith('/objects')) json = { items: objects, total: 100 };
    else if (path.endsWith('/restores/targets'))
      json = { items: [], total: 0, types: [], sites: [] };
    else if (path.endsWith('/restores/op-scroll')) json = restoreOperation;
    else if (path.endsWith('/restores')) json = { items: [], total: 0 };
    else if (path.endsWith('/change-groups')) json = { items: groups, total: 70 };
    else if (path.includes('/change-groups/'))
      json = {
        ...groups[0],
        message: null,
        method: 'PUT',
        baseline_confidence: 'high',
        deterministic_assessment: 'Configuration applied to six switches.',
        evidence: [],
        changed_objects: [],
        affected_devices: [],
        competing_change_group_ids: [],
      };
    else if (path.includes('/outages/'))
      // An evaluation that reached no site: the detection has nothing to say.
      json = {
        change_group_id: path.split('/').pop(), audit_id: 'audit0', actor: 'Admin', occurred_at: now, summary: null,
        objects: [], grade: null, flagged: null, state: null, since: null, status: 'final', sites: 0,
        affected_sites: 0, devices: 0, reason: null, feedback: { related: 0, not_related: 0, mine: null },
        message: null, site_details: [], overlapping_change_group_ids: [],
      };
    await route.fulfill({ json });
  });
});
test('other workspaces retain bounded tables, immediately visible details and mobile layouts', async ({
  page,
}, info) => {
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  await page.goto('/history');
  // The library's old address opens Configuration, whose tree scrolls inside its card.
  await expect(page).toHaveURL(/\/configuration$/);
  const tree = page.locator('[data-pane=tree]');
  await tree.locator('summary', { hasText: 'Settings' }).first().click();
  await expect(tree.locator('button.node')).toHaveCount(100);
  expect(await tree.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
  let rect = await tree.boundingBox();
  expect(rect.y + rect.height).toBeLessThanOrEqual(1001);
  await page.screenshot({ path: info.outputPath('objects.png') });
  await page.goto('/changes');
  await page.locator('tbody a.strong').first().click();
  await expect(page).toHaveURL(/\/changes\/g0$/);
  await expect(page.locator('h1')).toBeVisible();
  expect(await page.evaluate(() => window.scrollY)).toBe(0);
  await page.screenshot({ path: info.outputPath('changes.png') });
  for (const path of ['/overview', '/settings', '/configuration', '/changes']) {
    await page.goto(path);
    await page.waitForTimeout(300);
    await page.screenshot({ path: info.outputPath(path.slice(1) + '-desktop.png') });
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.body.scrollWidth <= innerWidth)).toBe(true);
    await page.setViewportSize({ width: 1600, height: 1000 });
  }
  expect(errors).toEqual([]);
});

test('a long restore plan flows on its page and the restore dialog scrolls inside its body', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 560 });
  await page.goto('/restores/op-scroll');
  await expect(page.getByRole('heading', { name: 'What it writes' })).toBeVisible();
  await expect(page.locator('table tbody tr')).toHaveCount(40);

  // The workspace scrolls the page; the frame stays put.
  const main = page.locator('main');
  await main.hover();
  await page.mouse.wheel(0, 1200);
  await expect.poll(() => main.evaluate((element) => element.scrollTop)).toBeGreaterThan(0);

  await page.getByRole('button', { name: 'Continue the restore' }).click();
  const dialog = page.getByRole('dialog', { name: /Restore WLAN/ });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole('heading', { name: 'Authorize the restore' })).toBeAttached();
  const body = dialog.locator('.dbd');
  expect(await body.evaluate((element) => element.scrollHeight > element.clientHeight)).toBe(true);
  await body.hover();
  await page.mouse.wheel(0, 800);
  await expect.poll(() => body.evaluate((element) => element.scrollTop)).toBeGreaterThan(0);
  // The steps and the buttons stay in view while the body scrolls.
  await expect(dialog.getByRole('button', { name: 'Restore 40 objects' })).toBeInViewport();
  await expect(dialog.getByRole('list', { name: 'Restore steps' })).toBeInViewport();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
});

const impactRow = {
  change_group_id: 'cg-impact', audit_id: 'audit-impact', actor: 'sam@example.com', occurred_at: now, summary: null,
  objects: [{ object_type: 'networktemplates', object_name: 'Campus access' }], grade: 'likely', flagged: 'likely',
  state: 'ongoing', since: now, status: 'active', sites: 2, affected_sites: 1, devices: 4,
  reason: 'AP disconnected on 3 devices after the push.', feedback: { related: 0, not_related: 0, mine: null },
};
const impactSite = (overrides) => ({
  site_id: 'site1', site_name: 'Paris lab', status: 'active', checks: 4, pushed_at: now, next_check_at: now,
  last_error: null, grade: 'likely', flagged: 'likely', flagged_at: now, recovered_at: null, onset: now,
  reason: 'AP disconnected on 3 devices after the push.', overlapping: false,
  devices: [{ device_type: 'switch', device_mac: 'aabbccddee02' }], scope: [],
  signals: [{
    metric: 'switch-health', effect: 'switch_ports', grade: 'likely', before: 0.012, after: 0.214, classifier: 'PoE power',
    degraded_since: now, tests: [{ test: 'magnitude', outcome: 'passed' }, { test: 'control_group', outcome: 'not_measured' }],
  }],
  device_evidence: ['aabbccddee03', 'aabbccddee04'].map((mac) => ({ event_type: 'AP disconnected', device_mac: mac, at: now })),
  client_evidence: [], expected: [],
  ...overrides,
});

test('Impact lists flagged changes and opens one with its evidence and feedback', async ({ page }, info) => {
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const answers = [];
  let mine = null;
  await page.route('**/outages?**', (route) => route.fulfill({
    json: {
      items: [
        impactRow,
        { ...impactRow, change_group_id: 'cg-old', state: 'recovered', flagged: 'possibly', grade: 'no_impact',
          objects: [{ object_type: 'wlans', object_name: 'Guest' }], feedback: { related: 0, not_related: 2, mine: null } },
      ],
      total: 2,
      feedback: { possibly: { related: 1, not_related: 2 } },
    },
  }));
  await page.route('**/outages/cg-impact/feedback', async (route) => {
    answers.push(route.request().method());
    mine = route.request().method() === 'PUT' ? route.request().postDataJSON().verdict : null;
    await route.fulfill(route.request().method() === 'PUT' ? { json: {} } : { status: 204 });
  });
  await page.route('**/outages/cg-impact', (route) => route.fulfill({
    json: {
      ...impactRow, feedback: { related: mine === 'related' ? 1 : 0, not_related: 0, mine },
      message: null, overlapping_change_group_ids: [],
      site_details: [impactSite({}), impactSite({ site_id: 'site2', site_name: 'Lyon lab', grade: 'no_impact', flagged: null, flagged_at: null, onset: null, reason: 'The signals this change can move did not degrade.', signals: [], device_evidence: [] })],
      feedback_entries: mine ? [{ user_id: 'u1', display_name: 'Alex', email: null, verdict: mine, grade: 'likely', note: null, updated_at: now }] : [],
    },
  }));
  await page.route('**/change-groups/cg-impact', (route) => route.fulfill({
    json: {
      ...groups[0], id: 'cg-impact', title: 'Network template updated', message: null, method: 'PUT',
      baseline_confidence: 'high', deterministic_assessment: null, evidence: [], competing_change_group_ids: [],
      affected_devices: [{ device_mac: 'aabbccddee03', device_name: 'Lobby AP', device_type: 'ap', site_mist_id: 'site1' }],
      changed_objects: [{
        logical_object_id: 'o1', object_type: 'networktemplates', object_name: 'Campus access', scope: 'org', site_mist_id: null,
        event: 'updated', before_version_id: 'v1', after_version_id: 'v2', before_version: 1, after_version: 2, changed_fields: [],
      }],
    },
  }));
  // "All" lists every change in the window; here the window holds only the two evaluated ones.
  await page.route('**/change-groups?**', (route) => route.fulfill({ json: { items: [], total: 0 } }));
  await page.goto('/impact');
  const rows = page.locator('table[aria-labelledby=impact-heading] tbody tr');
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText('impact · ongoing');
  await expect(rows.nth(1)).toContainText('Dismissed · not related');
  await expect(page.getByText('called unrelated 2 times', { exact: false })).toBeVisible();
  await page.getByRole('button', { name: /^Ongoing/ }).click();
  await expect(page).toHaveURL(/status=ongoing/);
  await expect(rows).toHaveCount(1);
  await page.screenshot({ path: info.outputPath('impact-list.png') });

  await rows.first().locator('a.strong').click();
  await expect(page).toHaveURL(/\/impact\/cg-impact$/);
  await expect(page.getByRole('heading', { name: 'What happened at Paris lab' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'What happened at Lyon lab' })).toHaveCount(0);
  await expect(page.locator('[data-tests] li')).toHaveCount(2);
  await expect(page.locator('[data-tests]')).toContainText('could not be measured');
  await expect(page.getByRole('heading', { name: 'Network template updated', level: 1 })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Device evidence at Paris lab' }).locator('tbody th').first()).toHaveText('Lobby AP');
  await expect(page.getByRole('button', { name: 'Revert this change' })).toBeVisible();
  await page.screenshot({ path: info.outputPath('impact-detail.png') });

  await page.getByRole('button', { name: 'Yes, it did' }).click();
  await expect(page.getByRole('button', { name: 'Yes, it did' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('[data-feedback]')).toContainText('Alex confirmed it');
  await page.getByRole('button', { name: 'Withdraw my answer' }).click();
  await expect(page.getByText('No one has answered yet.')).toBeVisible();
  expect(answers).toEqual(['PUT', 'DELETE']);
  expect(errors).toEqual([]);
});

test('old monitoring links open Impact', async ({ page }) => {
  await page.goto('/impact/sessions?session=s1');
  await expect(page).toHaveURL(/\/impact$/);
  await expect(page.getByRole('heading', { name: 'Impact', exact: true })).toBeVisible();
});

test('the time bar views a past instant and returns to live', async ({ page }) => {
  await page.goto('/overview');
  const button = page.locator('#view-at-button');
  await expect(button).toContainText('Live');
  await button.click();
  await expect(button).toHaveAttribute('aria-expanded', 'true');
  await page.locator('#view-at-time').fill('2026-01-02T03:04:05');
  await page.getByRole('button', { name: 'View', exact: true }).click();
  await expect(button).not.toContainText('Live');
  await button.click();
  await page.getByRole('button', { name: 'Back to live', exact: true }).click();
  await expect(button).toContainText('Live');
  await button.click();
  await page.keyboard.press('Escape');
  await expect(button).toHaveAttribute('aria-expanded', 'false');
});

const guardianResult = {
  run_id: 'run-early', run_kind: 'early', evaluated_at: now, peak: 'warning', current: 'none',
  recovery: 'recovered', confidence: 'low', coverage: 'partial', sources: ['monitoring', 'agent'],
  impacted_devices: [], impacted_device_count: 4,
  summary: 'One access point reached warning after the change and recovered.',
};
const guardianSummary = {
  availability: 'projected', status: 'done', status_reason: 'Final attempts exhausted',
  result: guardianResult,
};
const guardianSection = (items = [], omitted = 0, explanation = null) => ({
  items, omitted, explanation: items.length ? null : explanation,
});
const guardianReport = {
  run: { kind: 'early', attempt: 1, state: 'succeeded', failure_reason: null, started_at: now,
    finished_at: now, anchor: { changed_at: now, source: 'audit' }, as_of: now,
    budget: { model_turns: 4, mcp_calls: 2, rule_reads: 1 } },
  header: { peak: 'warning', current: 'none', recovery: 'recovered', confidence: 'low',
    coverage: 'partial', sources: ['monitoring', 'agent'] },
  header_note: null,
  summary: { deterministic: 'One access point reached warning and recovered.',
    ai: 'The template deployment is the likeliest cause, but the evidence is thin.', ai_note: null },
  change: guardianSection([{ id: 'A1', logical_object_id: 'obj-1', version: 4, attribute: 'port_config',
    paths: [['port_config', 'ge-0/0/1']], paths_complete: false }]),
  coverage: {
    coverage: 'partial',
    rows: guardianSection([{ atom_id: 'A1', target: { device_mac: 'aabbccddee02', site_id: 'site1', port_id: null, wlan_id: null },
      resolution: 'claimed', obligation_ids: ['O1'], uncovered_paths: [] }]),
    obligations: guardianSection([{ obligation: { id: 'O2', owner: 'core', change_ref: null, paths: [],
      role: 'observation', kind: 'input', target: { device_mac: null, site_id: null, port_id: null, wlan_id: null },
      metric: null, empty_policy: null },
      status: { status: 'unsatisfied', reason: 'The stored version was truncated, so the change was never built in full.', evidence_ids: [] } }]),
  },
  devices: guardianSection([{ mac: 'aabbccddee02', site_id: 'site1', name: 'Access switch 1', session_id: 's1',
    exclusive: true, terminal: true, status: 'satisfied', metrics: { peak: 'warning', current: 'none' },
    incidents: null, device_state: null, peak: 'warning', current: 'none', deployment: 'configured',
    deployment_precondition: 'satisfied' }]),
  impacted: guardianSection([{ mac: 'aabbccddee02', site_id: 'site1', name: 'Access switch 1', peak: 'warning', current: 'none' }], 3),
  findings: guardianSection([
    { source: 'monitoring', text: 'Throughput fell on one switch.', severity: 'warning', evidence_ids: ['E1'] },
    { source: 'agent', text: 'The template deployment is the likeliest cause.', severity: 'info', evidence_ids: ['E1'] },
  ]),
  evidence: guardianSection([
    { id: 'E1', source: 'monitoring', kind: 'service_health', title: 'Monitoring replay', captured_at: now,
      window: { start: now, end: now }, scope: { site_ids: ['site1'], device_macs: ['aabbccddee02'] },
      collection: 'complete', representation: 'full', citable: true, detail: '' },
    { id: 'E5', source: 'mcp:mist_search_device', kind: 'reference', title: 'Device search', captured_at: now,
      window: null, scope: { site_ids: [], device_macs: [] }, collection: 'error', representation: 'digest',
      citable: false, detail: 'Mist returned HTTP 500.' },
  ]),
  gaps: guardianSection([{ source: 'agent', text: 'Client history for the window is incomplete.' }]),
};
const guardianRun = { id: 'run-early', kind: 'early', attempt: 1, state: 'succeeded', published: true, report: guardianReport };
const guardianInvestigation = {
  root: { id: 'inv-1', audit_id: 'audit0', changed_at: now, anchor_known: true, status: 'done',
    status_reason: 'Final attempts exhausted', next_check_at: null, attempts: { early: 1, final: 2 },
    early_run_id: 'run-early', final_run_id: null, result: guardianResult },
  runs: [guardianRun],
  attempts: [
    { id: 'run-early', kind: 'early', attempt: 1, state: 'succeeded', failure_reason: null,
      budget: { model_turns: 4, mcp_calls: 2, rule_reads: 1 }, published: true },
    { id: 'run-final-1', kind: 'final', attempt: 1, state: 'failed', failure_reason: 'The provider did not answer',
      budget: { model_turns: 0, mcp_calls: 0, rule_reads: 0 }, published: false },
  ],
  unreadable_attempts: 1,
};
const guardianRunDetail = {
  ...guardianRun,
  investigation_id: 'inv-1', audit_id: 'audit0', failure_reason: null,
  budget: { model_turns: 4, mcp_calls: 2, rule_reads: 1 },
  steps: [
    { turn: 1, action: 'call', tool: 'mist_search_device', evidence_id: 'E5', collection: 'error',
      output: 'I will look at the switch first.', visible_evidence_ids: ['E1'], withheld_evidence_ids: ['E5'] },
    { turn: 2, action: 'report', rejection: 'citation_invalid', detail: 'E5 is not citable',
      visible_evidence_ids: ['E1'], withheld_evidence_ids: ['E5'] },
  ],
};

test('Guardian result stays apart from the production impact', async ({ page }, info) => {
  const row = { ...groups[0], impact_source: 'legacy', guardian: guardianSummary };
  await page.route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/change-groups')) {
      await route.fulfill({ json: { items: [row], total: 1 } });
    } else if (path.endsWith('/change-groups/g0')) {
      await route.fulfill({ json: { ...row, message: null, method: 'PUT', baseline_confidence: 'high', deterministic_assessment: null,
        evidence: [], changed_objects: [], affected_devices: [], competing_change_group_ids: [] } });
    } else if (path.endsWith('/guardian')) {
      await route.fulfill({ json: guardianInvestigation });
    } else if (path.includes('/guardian/runs/')) {
      await route.fulfill({ json: guardianRunDetail });
    } else await route.fallback();
  });
  await page.goto('/changes');
  // The list speaks for production only.
  const rowView = page.locator('tbody tr[data-change-id]').first();
  await expect(rowView).toContainText('No impact detected');
  await expect(rowView).not.toContainText('Guardian');
  await page.goto('/changes/g0');
  const guardian = page.locator('section', { has: page.getByRole('heading', { name: 'Guardian AI' }) });
  await expect(guardian).toContainText('Guardian · Possible disruption');
  await expect(page.locator('#impact-heading').locator('../..')).toContainText('No impact detected');
  await page.screenshot({ path: info.outputPath('guardian-change.png') });
});

test('Guardian panel labels the AI summary, an early result and withheld evidence', async ({ page }, info) => {
  const row = { ...groups[0], guardian: guardianSummary };
  await page.route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/change-groups')) {
      await route.fulfill({ json: { items: [row], total: 1 } });
    } else if (path.endsWith('/change-groups/g0')) {
      await route.fulfill({ json: { ...row, message: null, method: 'PUT', baseline_confidence: 'high', deterministic_assessment: null,
        evidence: [], changed_objects: [], affected_devices: [], competing_change_group_ids: [] } });
    } else if (path.includes('/guardian/runs/')) {
      await route.fulfill({ json: guardianRunDetail });
    } else if (path.endsWith('/guardian')) {
      await route.fulfill({ json: guardianInvestigation });
    } else await route.fallback();
  });
  await page.goto('/changes/g0');
  await page.getByRole('button', { name: 'Review Guardian investigation' }).click();
  const panel = page.getByRole('region', { name: 'Guardian investigation' });
  await expect(panel).toContainText('Finished · 1 early and 2 final attempts');
  await expect(panel).toContainText('Early result · attempt 1');
  await expect(panel).toContainText('ended without publishing a final result');
  await expect(panel).toContainText("AI summary · the AI agent's own words");
  await panel.getByRole('button', { name: 'Full investigation & sources' }).click();
  await expect(panel).toContainText('3 further impacted devices are not named here: this attempt did not record them individually');
  await expect(panel).toContainText('no change atom · an input this attempt never saw in full');
  await expect(panel).toContainText('attempt could not be read by this build');
  await page.screenshot({ path: info.outputPath('guardian-panel.png'), fullPage: true });
  await panel.getByRole('button', { name: 'Early result · attempt 1 · succeeded · published' }).click();
  await expect(panel).toContainText('Withheld from the AI agent, which could not cite it: E5');
  await expect(panel).toContainText('rejected: citation_invalid');
  await page.screenshot({ path: info.outputPath('guardian-attempt.png'), fullPage: true });
});

const workspaceChange = {
  ...groups[0], title: 'Meeting room power policy updated',
  summary: 'PoE disabled on two access ports in the campus switch template.',
  impact_label: 'SERVICE LOSS', impact_severity: 'critical', recovery_state: 'unrecovered',
  object_count: 2, device_count: 4, affected_site_ids: ['site1', 'site2'],
  devices_label: '4 devices · 2 sites',
  message: null, method: 'PUT', baseline_confidence: 'high',
  deterministic_assessment: 'One switch lost PoE power after the template update. Two devices show no disruption; one device has no measurements.',
  evidence: [{ label: 'PoE power was lost on ge-0/0/1.', severity: 'critical' }],
  changed_objects: [{
    logical_object_id: 'template1', object_type: 'networktemplates', object_name: 'Campus access switches',
    scope: 'org', site_mist_id: null, event: 'updated', before_version_id: 'before-v7', after_version_id: 'after-v8',
    before_version: 7, after_version: 8, changed_fields: ['port_config.ge-0/0/1.poe_disabled', 'port_config.ge-0/0/2.poe_disabled'],
  }, {
    logical_object_id: 'new-wlan', object_type: 'wlans', object_name: 'Visitor Wi-Fi', scope: 'org', site_mist_id: null,
    event: 'created', before_version_id: null, after_version_id: 'created-v1', before_version: null, after_version: 1, changed_fields: ['ssid'],
  }],
  affected_devices: [], competing_change_group_ids: ['overlap1'], missing_monitoring_sessions: 0,
  site_impacts: [
    { site_id: 'site1', site_name: 'Paris · Headquarters', devices: [
      deviceImpact(1, { severity: 'critical', evidence_coverage: 'partial', shared_window: true,
        headline: 'Power lost on ge-0/0/1 after PoE was disabled.', metrics: [{ name: 'switch-throughput', baseline: 99.5, latest: 68.2, delta: -31.3, baseline_state: 'measured', latest_state: 'measured' }] }),
      deviceImpact(2), deviceImpact(4),
    ], unmonitored_devices: [] },
    { site_id: 'site2', site_name: 'Lyon · Branch office', devices: [], unmonitored_devices: [{ device_mac: '112233445566', device_name: 'Lyon access switch', device_type: 'switch', site_mist_id: 'site2' }] },
  ],
};
const workspaceDiff = {
  mode: 'chips', summary: '2 fields changed · 0 added · 2 modified · 0 removed',
  counts: { changed: 2, added: 0, modified: 2, removed: 0 },
  entries: ['ge-0/0/1', 'ge-0/0/2'].map(port => ({ field: `port_config.${port}.poe_disabled`, kind: 'MODIFIED', before: 'false', after: 'true', note: 'Power over Ethernet disabled on this port.', section: 'ports', notable: true, secret: false, secret_unknown: false, reordered: false })),
  notable: [], sections: [], entries_included: true, truncated: false, secret_fields: 0,
  from_version: null, to_version: null,
};
const workspacePorts = (disabled) => ({ 'ge-0/0/1': { usage: 'ap', poe_disabled: disabled }, 'ge-0/0/2': { usage: 'ap', poe_disabled: disabled } });
const workspaceRawDiff = {
  before: { name: 'Meeting room', port_config: workspacePorts(false) },
  after: { name: 'Meeting room', port_config: workspacePorts(true) },
  line_count: 12, from_version: null, to_version: null,
};
async function installChangeWorkspace(page) {
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/overview')) await route.fulfill({ json: {
      generated_at: now, range_start: '2026-09-08T12:00:00Z', range_end: now,
      counts: { change_groups: 2, impacting: 1, mine: 1, unrecovered: 1, pending_approvals: 0, failed_restores: 0 },
      change_groups: [workspaceChange, { ...groups[1], title: 'Guest Wi-Fi schedule updated' }],
      safety_net: [
        { key: 'backup', label: 'Configuration backup', status: 'ok', detail: '100 objects captured' },
        { key: 'webhook', label: 'Webhook collection', status: 'ok', detail: 'Last received 12:00 UTC' },
        { key: 'credential', label: 'Service token', status: 'ok', detail: 'Read-only access verified' },
      ], pending_approvals: [], failed_restores: [], latest_snapshot_at: now, latest_snapshot_objects: 100,
    } });
    else if (path.endsWith('/change-groups')) await route.fulfill({ json: { items: [workspaceChange, groups[1]], total: 2 } });
    else if (path.endsWith('/change-groups/g0')) await route.fulfill({ json: workspaceChange });
    else if (path.endsWith('/diff/raw')) await route.fulfill({ json: workspaceRawDiff });
    else if (path.endsWith('/diff')) await route.fulfill({ json: workspaceDiff });
    else await route.fallback();
  });
}

test('change detail brings configuration, sites and device evidence together', async ({ page }, info) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await installChangeWorkspace(page);
  await page.goto('/overview');
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await page.screenshot({ path: info.outputPath('change-overview-desktop.png'), animations: 'disabled' });
  await page.getByRole('link', { name: 'Meeting room power policy updated', exact: true }).click();
  await expect(page).toHaveURL(/\/changes\/g0$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Meeting room power policy updated');
  const diff = page.locator('app-change-configuration');
  await expect(diff.locator('[data-kind=removed]')).toHaveCount(2);
  await expect(diff.locator('[data-kind=removed]').first()).toContainText('"poe_disabled": false');
  await expect(diff.locator('[data-kind=added]').first()).toContainText('"poe_disabled": true');
  const sites = page.getByRole('region', { name: 'Where it applies' });
  await expect(sites.locator('tbody th')).toHaveText(['Paris · Headquarters', 'Lyon · Branch office']);
  await expect(sites.locator('tbody tr').first()).toContainText('Critical impact');
  await expect(sites.locator('tbody tr').nth(1)).toContainText('1 not monitored');
  await expect(page.getByRole('heading', { name: 'Why it was judged this way' }).locator('..')).toContainText('PoE power was lost on ge-0/0/1.');
  await page.screenshot({ path: info.outputPath('change-detail-desktop.png') });
  await page.getByText('Device measurements').click();
  await page.locator('[data-device-list]').getByRole('button', { name: /Access switch 1/ }).click();
  await expect(page.locator('[data-device-detail] h4')).toBeFocused();
  await expect(page.getByLabel('Selected device impact')).toContainText('Power lost on ge-0/0/1');
  await expect(page.getByRole('table', { name: 'Device metrics before and after' })).toContainText('68.2%');
  await page.screenshot({ path: info.outputPath('change-device-evidence.png') });
  await page.locator('app-change-configuration select').selectOption('new-wlan');
  await expect(diff).toContainText('No version before the change was captured');
  await page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Changes' }).click();
  await expect(page).toHaveURL(/\/changes$/);
  await expect(page.locator('tbody a.strong').first()).toHaveText('Meeting room power policy updated');
  expect(errors).toEqual([]);
});

test('a failed comparison stays recoverable without claiming health', async ({ page }) => {
  await installChangeWorkspace(page);
  await page.route('**/diff/raw?**', route => route.fulfill({ status: 503, json: { detail: 'Unavailable' } }), { times: 1 });
  await page.goto('/changes/g0');
  await expect(page.locator('app-change-configuration [role=alert]')).toContainText('could not be loaded');
  await page.locator('app-change-configuration').getByRole('button', { name: 'Try again', exact: true }).click();
  await expect(page.locator('app-change-configuration [data-kind=added]')).toHaveCount(2);
});

test('the authenticator prompt keeps the shared dialog styling', async ({ page }) => {
  await installChangeWorkspace(page);
  await page.route('**/change-groups/g0', route => route.fulfill({ status: 403, json: { detail: 'Confirm your authenticator code again before continuing' } }), { times: 1 });
  await page.goto('/changes/g0');
  const dialog = page.locator('dialog.dlg[open]');
  await expect(dialog.getByRole('heading', { name: 'Confirm it is still you' })).toBeVisible();
  const accent = await page.evaluate(() => {
    const probe = document.createElement('span');
    probe.style.color = 'var(--accent)';
    document.body.append(probe);
    const color = getComputedStyle(probe).color;
    probe.remove();
    return color;
  });
  await expect(dialog.locator('.btn.primary')).toHaveCSS('background-color', accent);
  await expect(dialog.locator('.dbd')).not.toHaveCSS('padding-top', '0px');
});

test('asset filter changes explain why network validation is not applicable', async ({ page }, info) => {
  await installChangeWorkspace(page);
  const excluded = {
    ...workspaceChange, title: 'Asset filter renamed', summary: 'Asset filters categorize BLE assets; they do not configure network service.', object_count: 1, device_count: 0,
    impact_severity: 'none', impact_label: 'NOT APPLICABLE', recovery_state: 'not_applicable',
    impact_validation: 'excluded', impact_validation_reason: 'Asset filters categorize BLE assets; they do not configure network service.',
    deterministic_assessment: 'Asset filters categorize BLE assets; they do not configure network service.',
    evidence: [], site_impacts: [], monitoring_session_ids: [], competing_change_group_ids: [],
    changed_objects: [{ ...workspaceChange.changed_objects[0], object_type: 'assetfilters', object_name: 'Aeroscout', changed_fields: ['name'] }],
  };
  await page.route('**/change-groups/g0*', route => route.fulfill({ json: excluded }));
  await page.route('**/change-groups?*', route => route.fulfill({ json: { items: [excluded, groups[1]], total: 2 } }));
  await page.route('**/overview?*', route => route.fulfill({ json: {
    generated_at: now, range_start: now, range_end: now,
    counts: { change_groups: 2, impacting: 0, mine: 0, unrecovered: 0, pending_approvals: 0, failed_restores: 0 },
    change_groups: [excluded, groups[1]], safety_net: [], pending_approvals: [], failed_restores: [],
    latest_snapshot_at: now, latest_snapshot_objects: 100,
  } }));
  await page.route('**/diff*', route => route.fulfill({ json: {
    ...workspaceDiff, summary: '1 field modified', counts: { changed: 1, added: 0, modified: 1, removed: 0 },
    entries: [{ ...workspaceDiff.entries[0], field: 'name', before: 'A1', after: 'Aeroscout', note: '', section: 'other', notable: false }],
  } }));
  await page.goto('/changes/g0');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Asset filter renamed');
  const impact = page.locator('#impact-heading').locator('../..');
  await expect(impact).toContainText('Not monitored');
  await expect(impact).toContainText('categorize BLE assets');
  await expect(page.getByText('Device measurements')).toHaveCount(0);
  await expect(page.locator('app-change-configuration')).toContainText('Aeroscout');
  await page.screenshot({ path: info.outputPath('excluded-network-validation.png'), fullPage: true, animations: 'disabled' });
});

test('unlinked audit detail says no configuration is linked yet', async ({ page }) => {
  await installChangeWorkspace(page);
  await page.route('**/change-groups/g0*', route => route.fulfill({ json: {
    ...workspaceChange, title: 'Audit awaiting a captured configuration difference', changed_objects: [],
    object_count: 0, site_impacts: [], affected_devices: [], competing_change_group_ids: [],
    impact_severity: 'info', impact_label: 'NO DATA',
  } }));
  await page.goto('/changes/g0');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Audit awaiting a captured configuration difference');
  await expect(page.locator('app-change-configuration')).toContainText('no configuration version is linked to it yet');
  await expect(page.getByRole('button', { name: /Revert/ })).toHaveCount(0);
});

test('a recovered change says so and the detail fits short desktop windows', async ({ page }, info) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const detail = {
    ...workspaceChange, title: 'Device updated · SSR400C', occurred_at: '2026-09-19T03:31:41Z',
    impact_severity: 'none', impact_label: 'RECOVERED', recovery_state: 'recovered',
    deterministic_assessment: 'No monitored metric moved beyond the noise band.',
  };
  await installChangeWorkspace(page);
  await page.route('**/change-groups/g0*', route => route.fulfill({ json: detail }));
  await page.goto('/changes/g0');
  const impact = page.locator('#impact-heading').locator('../..');
  await expect(impact.locator('.pill')).toHaveText('Recovered');
  await expect(impact).toContainText('No monitored metric moved beyond the noise band.');
  for (const viewport of [{ width: 1600, height: 1000 }, { width: 1024, height: 600 }]) {
    await page.setViewportSize(viewport);
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(viewport.width);
    await expect(page.getByRole('heading', { level: 1 })).toBeInViewport();
    await page.screenshot({ path: info.outputPath(`recovered-change-${viewport.width}.png`), animations: 'disabled' });
  }
  expect(errors).toEqual([]);
});

test('the frame stays fixed while the workspace and panes scroll', async ({ page }) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  // Desktop first: phone layouts are not supported for now.
  for (const viewport of [{ width: 1600, height: 900 }, { width: 1280, height: 720 }]) {
    await page.setViewportSize(viewport);
    for (const path of ['/overview', '/changes', '/configuration', '/impact', '/settings', '/account', '/restores/op-scroll', '/impact/cg-none']) {
      await page.goto(path);
      await expect(page.locator('main.workspace')).toBeVisible();
      const frame = await page.evaluate(() => ({
        width: document.documentElement.scrollWidth, height: document.documentElement.scrollHeight,
        viewportWidth: innerWidth, viewportHeight: innerHeight,
        mainOverflow: getComputedStyle(document.querySelector('main')).overflowY,
        rail: getComputedStyle(document.querySelector('nav.rail')).display,
      }));
      expect(frame.width, path).toBeLessThanOrEqual(frame.viewportWidth);
      expect(frame.height, path).toBeLessThanOrEqual(frame.viewportHeight);
      // The workspace is the one scroller beside the rail and under the top bar.
      expect(frame.mainOverflow, path).toBe('auto');
      expect(frame.rail, path).not.toBe('none');
      if (path === '/overview') {
        await expect(page.getByRole('heading', { name: 'Latest changes' })).toBeAttached();
      }
    }
    await page.goto('/configuration');
    const table = page.locator('[data-pane=tree]');
    await table.locator('summary', { hasText: 'Settings' }).first().click();
    await expect(table.locator('button.node')).toHaveCount(100);
    const header = await page.locator('main').boundingBox();
    await table.hover();
    await page.mouse.wheel(0, 600);
    await expect.poll(() => table.evaluate(el => el.scrollTop)).toBeGreaterThan(0);
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
    expect((await page.locator('main').boundingBox()).y).toBe(header.y);
    await page.goto('/restore?operation=op-scroll');
    // Old links open the restore's own page, which flows in the workspace.
    await expect(page).toHaveURL(/\/restores\/op-scroll$/);
    await expect(page.getByRole('heading', { name: 'What it writes' })).toBeVisible();
    await page.locator('main').hover();
    await page.mouse.wheel(0, 800);
    await expect.poll(() => page.locator('main').evaluate(el => el.scrollTop)).toBeGreaterThan(0);
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
  }
  expect(errors).toEqual([]);
});

test('Impact search, paging and account appearance work on desktop and a phone', async ({ page }, info) => {
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const items = Array.from({ length: 28 }, (_, i) => ({
    ...impactRow,
    change_group_id: 'cg-' + i,
    objects: [{ object_type: 'wlans', object_name: 'Campus ' + (i + 1) }],
  }));
  await page.route('**/outages?**', (route) => route.fulfill({ json: { items, total: items.length } }));
  await page.route('**/change-groups?**', (route) => route.fulfill({ json: { items: [], total: 0 } }));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/impact');
  const rows = page.locator('table[aria-labelledby=impact-heading] tbody tr');
  await expect(rows).toHaveCount(25);
  await expect(page.locator('.rail a[aria-current=page]')).toContainText('Impact');
  await page.getByRole('navigation', { name: 'Impact pages' }).getByText('Next').click();
  await expect(rows).toHaveCount(3);
  const search = page.getByRole('searchbox', { name: 'Find a change' });
  await search.fill('campus 28');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('Campus 28');
  await expect(page).not.toHaveURL(/page=2/);
  for (const theme of ['Light', 'Dark']) {
    await page.getByRole('button', { name: /^Account:/ }).click();
    await page.locator('#account-menu').getByRole('button', { name: theme }).click();
    await expect(page.locator('html')).toHaveAttribute('data-app-theme', theme.toLowerCase());
    await page.keyboard.press('Escape');
    await expect(page.locator('#account-menu')).toBeHidden();
    await page.screenshot({ path: info.outputPath('impact-' + theme + '.png') });
  }
  await page.setViewportSize({ width: 375, height: 812 });
  await search.fill('');
  await expect(rows).toHaveCount(25);
  await expect(page.locator('nav.mobile-nav a[aria-current=page]')).toHaveText('Impact');
  expect(await page.locator('main').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath('impact-phone.png') });
  expect(errors).toEqual([]);
});

test('a reconciliation note is informational and dismissal lasts only for that run', async ({ page }, info) => {
  let id = 'run-1';
  await page.route('**/overview?*', (route) => route.fulfill({ json: {
    generated_at: now, range_start: '2026-09-08T12:00:00Z', range_end: now, change_groups: groups.slice(0, 3),
    counts: { change_groups: groups.length, pending_approvals: 0, failed_restores: 0 },
    pending_approvals: [], failed_restores: [], latest_snapshot_at: now, latest_snapshot_objects: 100,
    safety_net: [{ key: 'webhook', status: 'ok', label: 'Webhook delivery current', detail: '12:00' }],
    reconciliation_note: { id, at: now, created_versions: 2, deleted_objects: 1 },
  } }));
  await page.goto('/overview');
  const note = page.locator('[data-reconciliation]');
  await expect(note).toContainText('2 new versions and 1 deletion');
  await expect(page.locator('[data-tile=health]')).toContainText('Backup healthy');
  await expect(page.locator('.livemark')).toHaveText('Live');
  await page.screenshot({path: info.outputPath('reconciliation.png')});
  await note.getByRole('button', { name: 'Dismiss' }).click();
  await expect(note).toHaveCount(0);
  await page.reload();
  await expect(page.locator('[data-tile=health]')).toContainText('Backup healthy');
  await expect(note).toHaveCount(0);
  id = 'run-2';
  await page.reload();
  await expect(note).toBeVisible();
});

test('live backup status, notifications and feedback follow this workspace', async ({ page }, info) => {
  let confirmed = 0;
  const items = groups.slice(0, 8).map((change, i) => ({
    ...impactRow, change_group_id: change.id, occurred_at: change.occurred_at,
    state: i < 2 ? 'unresolved' : 'ongoing', status: i < 2 ? 'final' : 'active',
    grade: i < 2 ? 'not_enough_data' : 'likely',
    reason: i < 2 ? 'Checks ended before recovery could be verified.' : impactRow.reason,
  }));
  await page.route('**/outages?**', (route) => route.fulfill({ json: {
    items, total: items.length,
    quality: { confirmed, flagged: 8, unrelated: confirmed ? 1 : 0, disputed: 1, unresolved: 2 },
  } }));
  await page.goto('/overview');
  await expect(page.locator('.livemark')).toHaveText('Live');
  await expect.poll(() => pushWorkspace.has(page)).toBe(true);
  const push = pushWorkspace.get(page);
  push({ backup_id: 'one', backup_status: 'running', unread: 4 });
  await expect(page.getByText('Backup in progress', { exact: false })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Notifications, 4 unread' })).toBeVisible();
  push({ backup_status: 'completed' });
  await expect(page.getByText('Backup in progress', { exact: false })).toHaveCount(0);
  await page.locator('a[href="/impact"]:visible').first().click();
  const panel = page.getByRole('region', { name: 'Operator feedback' });
  await expect(panel).toContainText('1 of 8');
  await expect(panel).toContainText('—');
  confirmed = 3;
  push({ impact: 1 });
  await expect(panel).toContainText('5 of 8');
  await expect(panel).toContainText('75%');
  await page.screenshot({path: info.outputPath('feedback.png')});
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await page.locator('main').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
});

test('diagnostics distinguish blocked samples and missing receipts', async ({ page }, info) => {
  let restore = null;
  await page.route('**/policy', route => route.fulfill({ json: {
    evaluated_at: now, rules: [], findings: [], counts: { critical: 0, warning: 0, info: 0, accepted: 0 },
  } }));
  await page.route('**/diagnostics', route => route.fulfill({ json: {
    latest: 'new', restore, since: now, retention_days: 0,
    webhook: {received_at: now, rejected: 2, delayed: 1, audits: 65, ignored: 8, duplicates: 3, unmapped: 1, failed: 0, pending: 0},
  } }));
  await page.route('**/diagnostics/restore-check', route => {
    expect(route.request().method()).toBe('POST');
    restore = {snapshot_id:'new', snapshot_at:now, checked_at:now, eligible:102, planned:24,
      warnings:0, side_content_errors:0, issues:[{object:'Guest Wi-Fi', kind:'wlans', reason:'Manual secret required'}]};
    return route.fulfill({json:restore});
  });
  await page.route('**/diagnostics/audits/audit-12', route => route.fulfill({json:{status:'no_receipt'}}));
  await page.goto('/checks');
  await page.getByRole('button', { name: 'Backup diagnostics' }).click();
  await page.getByRole('button', { name: 'Check latest backup' }).click();
  await expect(page.getByText('24 of 25 sampled updates planned')).toBeVisible();
  await expect(page.getByText('Manual secret required', {exact:false})).toBeVisible();
  await page.getByLabel('Mist audit ID').fill('audit-12');
  await page.getByRole('button', { name: 'Find receipt' }).click();
  await expect(page.getByText('No stored receipt.', {exact:false})).toBeVisible();
  await page.screenshot({path: info.outputPath('diagnostics.png')});
  await page.getByLabel('Mist audit ID').fill('another');
  await expect(page.getByText('No stored receipt.', {exact:false})).toHaveCount(0);
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await page.locator('main').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.screenshot({path: info.outputPath('diagnostics-mobile.png')});
});
