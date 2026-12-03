import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { AiAssistService } from '../features/history/ai-assist.service';
import { ChangeGroupService } from './change-group.service';
import { NotificationService } from './notification.service';
import { OverviewService } from './overview.service';
import { SearchService } from './search.service';
import { TimelineService } from './timeline.service';

/**
 * Every organization-scoped loader keeps only the answer to its latest request.
 *
 * Switching organizations, or filters, issues a new request while the previous
 * one may still be in flight. Answers arrive in any order, so without this a
 * slow answer for organization A lands on top of organization B's page.
 */
describe('organization-scoped loaders under reordered answers', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  function pending(url: string) {
    return http.match((request) => request.url === url);
  }

  it('overview keeps the latest organization even when its answer comes first', async () => {
    const overview = TestBed.inject(OverviewService);
    const first = overview.load('org-a', '24h');
    const second = overview.load('org-b', '24h');
    const [a, b] = [
      ...pending('/api/v1/organizations/org-a/overview'),
      ...pending('/api/v1/organizations/org-b/overview'),
    ];

    b.flush({ counts: { unrecovered: 2 }, organization: { id: 'org-b' } });
    await second;
    a.flush({ counts: { unrecovered: 9 }, organization: { id: 'org-a' } });
    await first;

    expect((overview.overview() as { organization: { id: string } } | null)?.organization.id).toBe(
      'org-b',
    );
  });

  it('change groups keep the latest list and the latest detail', async () => {
    const groups = TestBed.inject(ChangeGroupService);
    const older = groups.list('org-a', { range: '24h' });
    const newer = groups.list('org-b', { range: '24h' });
    const [a, b] = [
      ...pending('/api/v1/organizations/org-a/change-groups'),
      ...pending('/api/v1/organizations/org-b/change-groups'),
    ];
    b.flush({ items: [{ id: 'g-b' }], total: 1 });
    await newer;
    a.flush({ items: [{ id: 'g-a' }, { id: 'g-a2' }], total: 2 });
    await older;

    expect(groups.items().map((item) => item.id)).toEqual(['g-b']);
    expect(groups.total()).toBe(1);

    const olderDetail = groups.load('org-a', 'g-a');
    const newerDetail = groups.load('org-b', 'g-b');
    const [da, db] = [
      ...pending('/api/v1/organizations/org-a/change-groups/g-a'),
      ...pending('/api/v1/organizations/org-b/change-groups/g-b'),
    ];
    db.flush({ id: 'g-b' });
    await newerDetail;
    da.flush({ id: 'g-a' });
    await olderDetail;

    expect(groups.detail()?.id).toBe('g-b');
  });

  it('search shows the results of the latest term and stops the spinner with it', async () => {
    const search = TestBed.inject(SearchService);
    const broad = search.run('org-a', 'NW');
    const narrow = search.run('org-a', 'NW-Corp');
    const [first, second] = pending('/api/v1/organizations/org-a/search');

    second.flush({ items: [{ kind: 'object', id: 'o-1', title: 'NW-Corp' }], total: 1 });
    await narrow;
    expect(search.searching()).toBe(false);
    first.flush({
      items: [
        { kind: 'object', id: 'o-1' },
        { kind: 'object', id: 'o-2' },
      ],
      total: 2,
    });
    await broad;

    expect(search.results().map((item) => item.id)).toEqual(['o-1']);
    expect(search.searching()).toBe(false);
  });

  it('timeline markers follow the latest organization', async () => {
    const timeline = TestBed.inject(TimelineService);
    const older = timeline.load('org-a', '24h');
    const newer = timeline.load('org-b', '24h');
    const [a, b] = [
      ...pending('/api/v1/organizations/org-a/point-in-time/markers'),
      ...pending('/api/v1/organizations/org-b/point-in-time/markers'),
    ];

    b.flush({
      items: [{ at: '2026-09-08T09:00:00Z', severity: 'none', change_group_id: 'g-b', label: 'b' }],
    });
    await newer;
    a.flush({
      items: [
        { at: '2026-09-08T08:00:00Z', severity: 'critical', change_group_id: 'g-a', label: 'a' },
      ],
    });
    await older;

    expect(timeline.markers().map((marker) => marker.change_group_id)).toEqual(['g-b']);
  });

  it('notification items, badge and loading state follow the latest organization', async () => {
    const notifications = TestBed.inject(NotificationService);
    const olderList = notifications.load('org-a');
    const newerList = notifications.load('org-b');
    const [la, lb] = [
      ...pending('/api/v1/organizations/org-a/notifications'),
      ...pending('/api/v1/organizations/org-b/notifications'),
    ];
    lb.flush({ items: [{ id: 'n-b', read_at: null }], total: 1, unread: 1 });
    await newerList;
    expect(notifications.loading()).toBe(false);
    la.flush({ items: [{ id: 'n-a' }, { id: 'n-a2' }], total: 2, unread: 7 });
    await olderList;

    expect(notifications.items().map((item) => item.id)).toEqual(['n-b']);
    expect(notifications.unread()).toBe(1);
    expect(notifications.loading()).toBe(false);

    // The badge count is read on its own and races the same way.
    const olderCount = notifications.refreshUnread('org-a');
    const newerCount = notifications.refreshUnread('org-b');
    const [ca, cb] = [
      ...pending('/api/v1/organizations/org-a/notifications/unread-count'),
      ...pending('/api/v1/organizations/org-b/notifications/unread-count'),
    ];
    cb.flush({ unread: 3 });
    await newerCount;
    ca.flush({ unread: 9 });
    await olderCount;

    expect(notifications.unread()).toBe(3);
  });

  it('a failed replacement leaves no trace of the scope it was replacing', async () => {
    // The shell hides the model while a read is in flight, but drops that
    // skeleton once the read fails. Retained, the previous scope's model
    // becomes visible again — today's safety net, approvals and failed
    // restores sitting under a historical banner.
    const overview = TestBed.inject(OverviewService);
    const live = overview.load('org-a', '24h');
    pending('/api/v1/organizations/org-a/overview')[0].flush({
      counts: { unrecovered: 2 },
      change_groups: [],
      safety_net: [{ key: 'backup', label: 'Backup 4m behind', status: 'ok', detail: '14:18Z' }],
    });
    await live;
    expect(overview.overview()).not.toBeNull();

    const past = overview.load('org-a', '24h', new Date('2026-09-01T00:00:00Z'));
    // Gone before the answer, not because of it.
    expect(overview.overview()).toBeNull();
    pending('/api/v1/organizations/org-a/overview')[0].flush(
      { detail: 'boom' },
      { status: 500, statusText: 'Server Error' },
    );
    await expect(past).rejects.toBeDefined();

    expect(overview.overview()).toBeNull();
  });

  it('a failed refresh does not suppress an earlier read still in flight', async () => {
    // Leaving and quickly returning to the Overview: the first read is still
    // in flight when the page asks again. If the second fails, the first is
    // the only answer there will be, and discarding it leaves a blank page.
    const overview = TestBed.inject(OverviewService);
    const first = overview.load('org-a', '24h');
    const second = overview.load('org-a', '24h');
    const [earlier, later] = pending('/api/v1/organizations/org-a/overview');

    later.flush({ detail: 'boom' }, { status: 500, statusText: 'Server Error' });
    await expect(second).rejects.toBeDefined();

    earlier.flush({ counts: { unrecovered: 2 }, change_groups: [] });
    await first;

    expect(overview.overview()).not.toBeNull();
  });

  it('a failed refresh of the same scope keeps the model it had', async () => {
    // Nothing about the scope changed, so the last good answer still describes
    // it; a transient failure is no reason to blank the page.
    const overview = TestBed.inject(OverviewService);
    const first = overview.load('org-a', '24h');
    pending('/api/v1/organizations/org-a/overview')[0].flush({
      counts: { unrecovered: 2 },
      change_groups: [],
    });
    await first;

    const refresh = overview.load('org-a', '24h');
    expect(overview.overview()).not.toBeNull();
    pending('/api/v1/organizations/org-a/overview')[0].flush(
      { detail: 'boom' },
      { status: 500, statusText: 'Server Error' },
    );
    await expect(refresh).rejects.toBeDefined();

    expect(overview.overview()).not.toBeNull();
  });

  it('the Impact badge counts ongoing rows the way the Impact list does', async () => {
    const overview = TestBed.inject(OverviewService);
    const badges = overview.loadBadges('org-a', '7d');
    const request = pending('/api/v1/organizations/org-a/outages')[0];

    // Same window and same rows as the Impact list.
    expect(request.request.params.get('range')).toBe('7d');
    expect(request.request.params.get('grade')).toBe('attention');
    const row = (state: string, notRelated = 0) => ({
      state,
      feedback: { related: 0, not_related: notRelated, mine: null },
    });
    request.flush({
      items: [row('ongoing'), row('ongoing'), row('recovered'), row('ongoing', 1)],
      total: 4,
    });
    await badges;

    // The one people said was not related is not ongoing impact any more.
    expect(overview.ongoing()).toBe(2);
  });

  it('a past instant has no Impact badge and asks for none', async () => {
    const overview = TestBed.inject(OverviewService);
    await overview.loadBadges('org-a', '24h', new Date('2026-09-01T00:00:00Z'));

    expect(pending('/api/v1/organizations/org-a/outages')).toEqual([]);
    expect(overview.ongoing()).toBe(0);
  });

  it('a count for a scope nobody is looking at any more is refused', async () => {
    const overview = TestBed.inject(OverviewService);
    const stale = overview.loadBadges('org-a', '24h');
    const current = overview.loadBadges('org-b', '24h');
    const [a] = pending('/api/v1/organizations/org-a/outages');
    const [b] = pending('/api/v1/organizations/org-b/outages');
    const ongoing = { state: 'ongoing', feedback: { related: 0, not_related: 0, mine: null } };

    b.flush({ items: [ongoing], total: 1 });
    await current;
    a.flush({ items: [ongoing, ongoing, ongoing], total: 3 });
    await stale;

    expect(overview.ongoing()).toBe(1);
  });

  it('a failed read keeps the count it had, and clearing the scope zeroes it', async () => {
    const overview = TestBed.inject(OverviewService);
    const ongoing = { state: 'ongoing', feedback: { related: 0, not_related: 0, mine: null } };
    const first = overview.loadBadges('org-a', '24h');
    pending('/api/v1/organizations/org-a/outages')[0].flush({ items: [ongoing], total: 1 });
    await first;

    const again = overview.loadBadges('org-a', '24h');
    pending('/api/v1/organizations/org-a/outages')[0].flush(
      { detail: 'boom' },
      { status: 500, statusText: 'Server Error' },
    );
    await again;
    expect(overview.ongoing()).toBe(1);

    overview.clearBadge();
    expect(overview.ongoing()).toBe(0);
  });

  it('timeline shows no markers rather than the previous ones when a read fails', async () => {
    const timeline = TestBed.inject(TimelineService);
    const first = timeline.load('org-a', '24h');
    pending('/api/v1/organizations/org-a/point-in-time/markers')[0].flush({
      items: [
        { at: '2026-09-08T08:00:00Z', severity: 'critical', change_group_id: 'g-a', label: 'a' },
      ],
    });
    await first;
    expect(timeline.markers().length).toBe(1);

    // Switching clears the track at once, before the new read answers.
    const second = timeline.load('org-b', '24h');
    expect(timeline.markers()).toEqual([]);
    pending('/api/v1/organizations/org-b/point-in-time/markers')[0].flush(
      { detail: 'boom' },
      { status: 500, statusText: 'Server Error' },
    );
    await second;

    expect(timeline.markers()).toEqual([]);
  });

  it('notifications belong to one organization, whichever operation answers', async () => {
    const notifications = TestBed.inject(NotificationService);
    const first = notifications.load('org-a');
    pending('/api/v1/organizations/org-a/notifications')[0].flush({
      items: [{ id: 'n-a', read_at: null }],
      total: 1,
      unread: 4,
    });
    await first;
    expect(notifications.items().length).toBe(1);

    // The switch empties the drawer and badge at once: the previous
    // organization's notifications are not this organization's.
    const second = notifications.load('org-b');
    expect(notifications.items()).toEqual([]);
    expect(notifications.unread()).toBe(0);

    // A mark-read for the organization just left answers late; it must not
    // edit what is on screen now.
    const late = notifications.markRead('org-a', 'n-a');
    pending('/api/v1/organizations/org-a/notifications/n-a/read')[0].flush({});
    await late;

    pending('/api/v1/organizations/org-b/notifications')[0].flush({
      items: [{ id: 'n-b', read_at: null }],
      total: 1,
      unread: 2,
    });
    await second;

    expect(notifications.items().map((item) => item.id)).toEqual(['n-b']);
    expect(notifications.unread()).toBe(2);
  });

  it('an acknowledgement is not undone by a read that predates it', async () => {
    const notifications = TestBed.inject(NotificationService);
    const listed = notifications.load('org-a');
    pending('/api/v1/organizations/org-a/notifications')[0].flush({
      items: [{ id: 'n-1', read_at: null }],
      total: 1,
      unread: 1,
    });
    await listed;

    // A refresh is issued, then the badge is cleared before it answers.
    const refresh = notifications.refreshUnread('org-a');
    const acknowledged = notifications.markRead('org-a', 'n-1');
    pending('/api/v1/organizations/org-a/notifications/n-1/read')[0].flush({});
    await acknowledged;
    expect(notifications.unread()).toBe(0);

    // The refresh answers with the count as it was before the acknowledgement.
    pending('/api/v1/organizations/org-a/notifications/unread-count')[0].flush({ unread: 1 });
    await refresh;

    expect(notifications.unread()).toBe(0);
    expect(notifications.items()[0].read_at).not.toBeNull();
  });

  it('an AI answer that outlived its session leaves availability alone', async () => {
    // Availability is resolved once per session. A refusal answering after
    // sign-out would tell the next user that AI is unconfigured; a success
    // would tell them it is fine.
    const ai = TestBed.inject(AiAssistService);
    const refused = ai.summarise({
      organization_id: 'org-a',
      from_version_id: 'v1',
      to_version_id: 'v2',
    });
    const inFlight = pending('/api/v1/ai/diff-summary')[0];

    ai.reset();
    inFlight.flush(
      { detail: 'AI assist is not configured' },
      { status: 409, statusText: 'Conflict' },
    );

    expect((await refused).status).toBe('unavailable');
    // The caller is told, but the shared flag belongs to the session that ended.
    expect(ai.refused()).toBe(false);
  });
});
