import { LiveService } from '../../core/live.service';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  effect,
  inject,
  signal,
  untracked,
} from '@angular/core';
import { RouterLink } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { ChangeGroupSummary } from '../../core/change-group.model';
import { ClockService } from '../../core/clock.service';
import { formatCount, formatRelative } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import { dismissed, OutageSummary, outageTitle } from '../../core/outage.model';
import { OutageService } from '../../core/outage.service';
import {
  CHANGE_CAP,
  FailedRestore,
  OverviewService,
  PendingApproval,
  SafetyNetStatus,
} from '../../core/overview.service';
import { TimeContextService, TimeRange } from '../../core/time-context.service';
import { UiStateService } from '../../core/ui-state.service';
import { appliesTo, impactBadge, typeLabel } from '../../shared/change-impact';
import { speaks, verdictOf } from '../../shared/verdict';
import { kit, KitHtml, OTHER_TYPE } from '../../core/instrument';
import { Entity } from '../../shared/entity';
import { PageHead } from '../../shared/page-head';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { Pill, State } from '../../shared/status';
import {
  ChangeOutcome,
  changedMost,
  commonReason,
  lanesOf,
  Outcome,
  outcomeOf,
  outcomePill,
  whoChanged,
} from './overview-insights';

/** One row of "Needs attention": what happened, and what it asks for. */
export interface AttentionItem {
  key: string;
  pill: string;
  tone: 'bad' | 'warn';
  context: string;
  title: string;
  detail: string;
  action: string;
  /** Null when the signed-in role cannot open what the item is about. */
  link: string[] | null;
  query?: Record<string, string | number>;
  /** Said instead of the action when there is no link. */
  note?: string;
  /** Failed restores an operator can take off the list. */
  dismiss?: { ids: string[]; label: string };
}

const RANGE_WORDS: Record<TimeRange, string> = {
  '24h': 'the last 24 hours',
  '7d': 'the last 7 days',
  '30d': 'the last 30 days',
};

const PREVIOUS_WORDS: Record<TimeRange, string> = {
  '24h': 'the 24 hours before',
  '7d': 'the 7 days before',
  '30d': 'the 30 days before',
};

/** The outage list serves at most this many changes at once. */
const OUTAGE_CAP = 200;

@Component({
  selector: 'app-overview-page',
  imports: [RouterLink, SkeletonLines, PageHead, Pill, State, Entity, KitHtml],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './overview-page.html',
})
export class OverviewPage {
  private readonly ui = inject(UiStateService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly auth = inject(AuthService);
  private readonly outages = inject(OutageService);
  protected readonly clock = inject(ClockService);
  protected readonly overview = inject(OverviewService);
  protected readonly time = inject(TimeContextService);

  /** The read on screen; a superseded one reports nothing. */
  private scope = new AbortController();

  protected readonly organization = this.organizations.selected;
  protected readonly model = this.overview.overview;
  protected readonly historical = computed(
    () => this.model()?.historical ?? this.time.isHistorical(),
  );
  protected readonly rangeWords = computed(() => RANGE_WORDS[this.time.range()]);
  protected readonly canRestore = computed(() => this.auth.can('operator'));

  /** Every change in the window (up to the list's cap), or null while it loads. */
  protected readonly changes = signal<ChangeGroupSummary[] | null>(null);
  private readonly changesTotal = signal(0);
  /**
   * The outage detection's row for every change it evaluated in the window, or
   * null when it could not be read. Empty under a past instant, where it does
   * not apply.
   */
  protected readonly outageRows = signal<OutageSummary[] | null>([]);
  /** The API returned only the first page of evaluations. */
  private readonly partial = signal(false);
  /** When the detection evaluated its first change, as the list says. */
  private readonly detectionSince = signal<string | null | undefined>(undefined);
  private readonly outageByChange = computed(
    () => new Map((this.outageRows() ?? []).map((row) => [row.change_group_id, row])),
  );
  /** Whether outcomes can be told at all: live, with the detection answering. */
  protected readonly detection = computed(() => !this.historical() && this.outageRows() !== null);
  /** Restores being dismissed, so their buttons wait. */
  protected readonly dismissing = signal<ReadonlySet<string>>(new Set());

  /** The timeline's box, measured so its drawing is laid out at 1:1. */
  /** How wide the timeline's box is on screen, in CSS pixels. */

  protected readonly subtitle = computed(() => {
    const name = this.organization()?.name;
    if (!name) return 'What needs you now, and what changed lately.';
    return this.historical()
      ? `What changed in ${name} up to the instant you are viewing.`
      : `What needs you now, and what changed lately in ${name}.`;
  });

  private outcome(group: ChangeGroupSummary): ChangeOutcome {
    const outage = this.outageByChange().get(group.id);
    return outcomeOf(
      group,
      outage,
      this.detection() && (!!outage || !this.partial()),
      Date.now(),
      this.detectionSince(),
    );
  }

  // ------------------------------------------------------------------ health

  private readonly hiddenRun = signal('');
  protected readonly reconciliationNote = computed(() => {
    const run = this.model()?.reconciliation_note;
    const org = this.organization();
    const user = this.auth.user();
    if (!run || !org || !user || this.historical()) return null;
    const key = `guardian.reconciliation.${user.id}.${org.id}`;
    if (this.hiddenRun() === key + ':' + run.id) return null;
    try {
      if (localStorage.getItem(key) === run.id) return null;
    } catch { /* Storage is optional. */ }
    const counts = [
      run.created_versions && plural(run.created_versions, 'new version'),
      run.deleted_objects && plural(run.deleted_objects, 'deletion'),
    ].filter(Boolean);
    return { key, id: run.id, at: run.at, counts: counts.join(' and ') };
  });

  protected dismissReconciliation(): void {
    const note = this.reconciliationNote();
    if (!note) return;
    this.hiddenRun.set(note.key + ':' + note.id);
    try {
      localStorage.setItem(note.key, note.id);
    } catch { /* The in-memory dismissal still works. */ }
  }

  protected toneKind(tone: SafetyNetStatus): string {
    return tone === 'crit' ? 'bad' : tone === 'warn' ? 'warn' : 'good';
  }

  /** The backup's state in one line, under the page title. */
  protected readonly health = computed(() => {
    const model = this.model();
    if (!model || model.historical) return null;
    const worst: SafetyNetStatus = model.safety_net.some((i) => i.status === 'crit')
      ? 'crit'
      : model.safety_net.some((i) => i.status === 'warn')
        ? 'warn'
        : 'ok';
    // When all is well the tile says when the last snapshot ran; otherwise what is wrong.
    const facts = model.safety_net
      .filter((item) => worst !== 'ok' && item.status !== 'ok')
      .map((item) =>
        item.detail && item.detail !== '—' ? `${item.label} ${item.detail}` : item.label,
      );
    if (worst === 'ok' && model.latest_snapshot_at) {
      facts.push(`Last full snapshot ${this.clock.when(model.latest_snapshot_at)}`);
    }
    return {
      tone: worst,
      label:
        worst === 'ok'
          ? 'Backup healthy'
          : worst === 'warn'
            ? 'Backup needs attention'
            : 'Backup failing',
      facts: facts.join(' · '),
    };
  });

  // --------------------------------------------------------------- attention

  protected readonly attention = computed<AttentionItem[]>(() => {
    const model = this.model();
    if (!model || model.historical) return [];
    const operator = this.canRestore();
    // Say which role is missing, so a viewer knows why no button shows.
    const restoreNote = operator
      ? undefined
      : 'You are signed in as a viewer. An operator or administrator can review or dismiss it.';
    const titles = new Map(model.change_groups.map((group) => [group.id, group.title]));
    const items: AttentionItem[] = [];

    const ongoing = (this.outageRows() ?? []).filter(
      (row) => row.state === 'ongoing' && !dismissed(row),
    );
    if (ongoing.length === 1) {
      const [outage] = ongoing;
      const since = outage.since
        ? ` ${formatRelative(new Date(outage.since)).replace(/ ago$/, '')}`
        : '';
      items.push({
        key: `incident-${outage.change_group_id}`,
        pill: `Impact · ongoing${since}`,
        tone: 'bad',
        context: plural(outage.affected_sites || outage.sites, 'site'),
        title: outage.reason ?? 'The outage detection flagged an effect after this change.',
        detail: `Suspected change: ${titles.get(outage.change_group_id) ?? outageTitle(outage, typeLabel)}${outage.actor ? ` by ${outage.actor}` : ''}, ${this.clock.when(outage.occurred_at)}.`,
        action: 'Review impact',
        link: ['/impact', outage.change_group_id],
      });
    } else if (ongoing.length > 1) {
      const sites = ongoing.reduce((sum, row) => sum + (row.affected_sites || row.sites), 0);
      items.push({
        key: 'incidents',
        pill: `${ongoing.length} changes with ongoing impact`,
        tone: 'bad',
        context: plural(sites, 'site'),
        title: names(
          ongoing.map((row) => titles.get(row.change_group_id) ?? outageTitle(row, typeLabel)),
        ),
        detail: 'These changes have open flags. Check the latest evidence at each site.',
        action: 'Review impact',
        link: ['/impact'],
      });
    }

    const unresolved = (this.outageRows() ?? []).filter((row) => row.state === 'unresolved' && !dismissed(row));
    if (unresolved.length) {
      items.push({
        key: 'unresolved',
        pill: 'Impact · unresolved',
        tone: 'warn',
        context: plural(unresolved.length, 'change'),
        title: 'Recovery unconfirmed',
        detail: 'Monitoring ended with incomplete evidence. Check current site health.',
        action: 'Review impact',
        link: ['/impact'],
        query: { status: 'unresolved' },
      });
    }
    items.push(...this.restoreItems(model.failed_restores, operator, restoreNote));
    items.push(...this.approvalItems(model.pending_approvals, operator, restoreNote));

    for (const item of model.safety_net) {
      if (item.status === 'ok') continue;
      items.push({
        key: `safety-${item.key}`,
        pill: item.status === 'crit' ? 'Backup failing' : 'Backup needs attention',
        tone: item.status === 'crit' ? 'bad' : 'warn',
        context: item.detail === '—' ? '' : item.detail,
        title: item.label,
        detail: SAFETY_HELP[item.key],
        action: 'Open organization settings',
        link: ['/settings'],
        query: { tab: 'organizations' },
      });
    }
    return items;
  });

  private restoreItems(
    failures: FailedRestore[],
    operator: boolean,
    note: string | undefined,
  ): AttentionItem[] {
    if (!failures.length) return [];
    const reversible = failures.filter((r) => r.compensation_available).length;
    const ids = failures.map((r) => r.id);
    if (failures.length === 1) {
      const [restore] = failures;
      return [
        {
          key: `restore-${restore.id}`,
          pill: 'Restore failed',
          tone: 'bad',
          context: formatRelative(new Date(restore.failed_at)),
          title: restore.title,
          detail: restore.compensation_available
            ? `${restore.detail}. The part it applied can be reversed.`
            : restore.detail,
          action: restore.compensation_available ? 'Undo what it applied' : 'Review restore',
          link: operator ? ['/restores', restore.id] : null,
          note,
          dismiss: operator ? { ids, label: 'Dismiss' } : undefined,
        },
      ];
    }
    const times = failures.map((r) => Date.parse(r.failed_at)).sort((a, b) => a - b);
    const first = new Date(times[0]);
    const last = new Date(times[times.length - 1]);
    const span =
      this.clock.dayKey(first) === this.clock.dayKey(last)
        ? this.clock.date(first)
        : `${this.clock.date(first)} to ${this.clock.date(last)}`;
    const modes = countBy(failures.map((r) => r.title.toLowerCase().replace(/ restore$/, '')));
    return [
      {
        key: 'restores',
        pill: `${failures.length} restores failed`,
        tone: 'bad',
        context: `${span} · oldest ${formatRelative(first)}`,
        title: `${names(modes.map(([mode, count]) => `${formatCount(count)} ${mode}`))} restores stopped part way`,
        detail: reversible
          ? `${formatCount(reversible)} of them applied changes that can be reversed.`
          : 'None of them can be reversed from here. Open one to see where it stopped.',
        action: 'Review restores',
        link: operator ? ['/restores'] : null,
        note,
        dismiss: operator ? { ids, label: `Dismiss all ${failures.length}` } : undefined,
      },
    ];
  }

  private approvalItems(
    approvals: PendingApproval[],
    operator: boolean,
    note: string | undefined,
  ): AttentionItem[] {
    if (approvals.length === 1) {
      const [approval] = approvals;
      return [
        {
          key: `approval-${approval.id}`,
          pill: 'Approval needed',
          tone: 'warn',
          context: `Requested ${formatRelative(new Date(approval.requested_at))}`,
          title: approval.title,
          detail: `Requested by ${approval.requested_by_email}. ${approval.detail}`,
          action: 'Review request',
          link: operator ? ['/restores', approval.restore_operation_id] : null,
          note,
        },
      ];
    }
    if (!approvals.length) return [];
    const oldest = approvals.map((a) => Date.parse(a.requested_at)).sort((a, b) => a - b)[0];
    const people = [...new Set(approvals.map((a) => a.requested_by_email))];
    return [
      {
        key: 'approvals',
        pill: `${approvals.length} approvals needed`,
        tone: 'warn',
        context: `Oldest requested ${formatRelative(new Date(oldest))}`,
        title: names(approvals.map((a) => a.title)),
        detail: `Requested by ${names(people)}.`,
        action: 'Review requests',
        link: operator ? ['/restores'] : null,
        note,
      },
    ];
  }

  /** Something red is waiting: an ongoing impact, a failed restore or a failing backup. */
  protected readonly urgent = computed(() =>
    this.attention().some((item) => item.tone === 'bad'),
  );

  protected async dismiss(item: AttentionItem): Promise<void> {
    const organizationId = this.organization()?.id;
    if (!item.dismiss || !organizationId) return;
    const ids = item.dismiss.ids;
    this.dismissing.set(new Set([...this.dismissing(), ...ids]));
    try {
      await this.overview.dismissRestores(organizationId, ids);
    } catch (cause) {
      this.ui.fail(cause, 'Could not dismiss the failed restore');
    }
    try {
      await this.overview.load(organizationId, this.time.range(), this.time.asOf());
    } catch (cause) {
      this.ui.fail(cause, 'Could not refresh the overview');
    } finally {
      const left = new Set(this.dismissing());
      ids.forEach((id) => left.delete(id));
      this.dismissing.set(left);
    }
  }

  protected busy(item: AttentionItem): boolean {
    const waiting = this.dismissing();
    return !!item.dismiss?.ids.some((id) => waiting.has(id));
  }

  // ---------------------------------------------------------------- outcomes

  protected readonly outcomes = computed(() => {
    const model = this.model();
    if (!model) return [];
    const range = this.time.range();
    const total = model.counts.change_groups;
    const previous = model.counts.previous_change_groups;
    const delta = previous === undefined ? null : total - previous;
    const changes = this.changes();
    const rows = this.outageRows();
    const past = model.historical;

    const watched = (() => {
      if (past) return { value: '–', small: '', note: 'Not shown for a past instant' };
      if (rows === null) return { value: '–', small: '', note: 'Outage detection unavailable' };
      if (changes === null) return { value: '…', small: '', note: '' };
      if (this.partial()) {
        return { value: '–', small: '', note: 'Open Impact to load older evaluations' };
      }
      const results = changes.map((change) => this.outcome(change));
      const unwatched = results.filter((r) => r.outcome === 'unmonitored');
      const count = changes.length - unwatched.length;
      return {
        value: formatCount(count),
        small: `of ${formatCount(changes.length)}`,
        note: unwatched.length
          ? `${formatCount(unwatched.length)} not monitored: ${commonReason(unwatched.map((r) => r.reason ?? ''))}`
          : changes.length
            ? 'Every change was watched'
            : 'No change to watch',
      };
    })();

    const flagged = (rows ?? []).filter((row) => row.flagged);
    const unresolved = flagged.filter((row) => row.state === 'unresolved').length;
    const ongoing = flagged.filter((row) => row.state === 'ongoing').length;
    const open = model.counts.failed_restores + model.counts.pending_approvals;
    return [
      {
        key: 'changes',
        label: 'Changes',
        value: formatCount(total),
        small: '',
        trend:
          delta === null || delta === 0
            ? ''
            : delta > 0
              ? `▲ ${formatCount(delta)}`
              : `▼ ${formatCount(-delta)}`,
        note:
          delta === null
            ? `In ${this.rangeWords()}`
            : delta === 0
              ? `Same as ${PREVIOUS_WORDS[range]}`
              : `vs ${PREVIOUS_WORDS[range]}`,
        link: ['/changes'],
      },
      { key: 'watched', label: 'Watched for impact', trend: '', link: null, ...watched },
      {
        key: 'impact',
        label: 'Followed by impact',
        value: past || rows === null || this.partial() ? '–' : formatCount(flagged.length),
        small: '',
        trend: '',
        note: past
          ? 'Not shown for a past instant'
          : rows === null
            ? 'Outage detection unavailable'
            : this.partial()
              ? `${formatCount(flagged.length)} flags in the latest ${formatCount(rows.length)} evaluations`
              : flagged.length
                ? `${formatCount(ongoing)} ongoing · ${formatCount(flagged.length - ongoing - unresolved)} recovered${unresolved ? ' · ' + formatCount(unresolved) + ' unresolved' : ''}`
                : 'None flagged likely or possible',
        link: past ? null : ['/impact'],
      },
      {
        key: 'restores',
        label: 'Open restores',
        value: past ? '–' : formatCount(open),
        small: '',
        trend: '',
        note: past
          ? 'Not shown for a past instant'
          : open
            ? `${formatCount(model.counts.failed_restores)} failed · ${formatCount(model.counts.pending_approvals)} waiting for approval`
            : 'No failed restore or approval waiting',
        link: past || !this.canRestore() ? null : ['/restores'],
      },
    ];
  });

  // ---------------------------------------------------------------- timeline

  /**
   * The activity panel: one lane per kind of object (the coloured entity), one
   * tick per change, tall red ticks for changes followed by likely impact.
   */
  protected readonly activity = computed(() => {
    const model = this.model();
    const changes = this.changes();
    if (!model || changes === null) return null;
    const start = Date.parse(model.range_start);
    const end = Date.parse(model.range_end);
    if (!(end > start)) return null;
    const { lanes, laneOf } = lanesOf(changes);
    const live = this.detection();
    const rows = lanes.map((lane) => ({ entity: lane.type ?? OTHER_TYPE, ticks: [] as { x: number; fail: boolean }[] }));
    let likely = 0;
    for (const change of changes) {
      const fail = live && this.outcome(change).outcome === 'likely';
      if (fail) likely++;
      const x = Math.min(Math.max(Date.parse(change.occurred_at) - start, 0), end - start) / (end - start);
      rows[laneOf.get(change.id) ?? 0]?.ticks.push({ x, fail });
    }
    const k = kit();
    const tally = lanes.map((lane) => `${lane.label} ${lane.count}`).join(', ');
    return {
      html: k && rows.length ? k.lanes({ rows, times: this.axis(start, end), counts: ['changes', 'likely'] }) : '',
      summary: changes.length
        ? `${formatCount(changes.length)} changes in ${this.rangeWords()} by kind of object: ${tally}. ${formatCount(likely)} followed by likely impact.`
        : `No changes in ${this.rangeWords()}`,
      count: changes.length,
      capped: this.changesTotal() > changes.length,
      shown: changes.length,
      total: this.changesTotal(),
    };
  });

  /** Axis labels, oldest first: every four hours over a day, days over a week or a month. */
  private axis(start: number, end: number): string[] {
    const range = this.time.range();
    const step = range === '24h' ? 4 * 3_600_000 : range === '7d' ? 86_400_000 : 5 * 86_400_000;
    const count = range === '24h' ? 6 : range === '7d' ? 7 : 6;
    const labels: string[] = [];
    for (let i = 0; i < count; i++) {
      const at = end - i * step;
      if (at < start) break;
      labels.push(
        range === '24h' ? (i === 0 ? 'now' : this.clock.time(new Date(at))) : this.clock.shortDay(new Date(at)),
      );
    }
    return labels.reverse();
  }

  protected readonly who = computed(() => whoChanged(this.changes() ?? []));
  protected readonly most = computed(() => changedMost(this.changes() ?? []));
  /** A change names only its first ten objects, so larger ones are undercounted. */
  protected readonly mostApproximate = computed(() =>
    (this.changes() ?? []).some(
      (change) => change.objects !== undefined && change.object_count > change.objects.length,
    ),
  );

  // ------------------------------------------------------------------ latest

  protected readonly latest = computed(() =>
    (this.model()?.change_groups ?? []).slice(0, 6).map((group) => {
      const result = this.outcome(group);
      const pill = result.outcome === 'unknown' && this.partial()
        ? { label: 'Not loaded', pill: 'off' }
        : outcomePill(result);
      const outage = this.outageByChange().get(group.id);
      const fallback = impactBadge(group, outage);
      return {
        id: group.id,
        time:
          this.clock.dayOffset(group.occurred_at) === 0
            ? this.clock.time(group.occurred_at)
            : this.clock.when(group.occurred_at),
        title: group.title,
        summary: appliesTo(group.devices_label),
        actor: group.actor ?? 'Unattributed',
        // An evaluated change is worded as everywhere else, dismissal included.
        outcome: speaks(outage) ? verdictOf(outage) : pill ?? { label: fallback.label, pill: fallback.pill },
        link: speaks(outage) ? ['/impact', group.id] : null,
        reason: result.outcome === 'unmonitored' ? result.reason : null,
      };
    }),
  );

  // ------------------------------------------------------------------- empty

  protected readonly emptyTitle = computed(() => {
    const organization = this.organization();
    if (!organization) {
      return this.organizations.isEmpty()
        ? 'No organization onboarded yet'
        : 'No organization selected';
    }
    return organization.status !== 'verified'
      ? `No snapshot yet for ${organization.name}`
      : 'No changes in this period';
  });

  protected readonly emptyBody = computed(() => {
    const organization = this.organization();
    if (!organization) {
      return this.organizations.isEmpty()
        ? 'Configuration history and change monitoring begin once a Mist organization is onboarded in Settings.'
        : 'Choose an organization from the menu at the top to see its changes.';
    }
    return organization.status !== 'verified'
      ? 'Its Mist token has not been verified and no first snapshot has run yet. History and monitoring begin after the first snapshot.'
      : `Nothing was changed in ${this.rangeWords()}.`;
  });

  /** Setup is where an unverified organization, or a first one, comes from. */
  protected readonly setupOffered = computed(() => {
    const organization = this.organization();
    return organization ? organization.status !== 'verified' : this.organizations.isEmpty();
  });

  protected readonly live = inject(LiveService);

  constructor() {
    let revision = this.live.overview();
    effect(() => {
      const next = this.live.overview();
      if (revision === next) return;
      revision = next;
      untracked(() => {
        const org = this.organizations.selected()?.id;
        if (!org || this.time.isHistorical()) return;
        // A notification or backup transition only needs the header and safety net.
        void this.overview.load(org, this.time.range(), null).catch(() => undefined);
      });
    });
    let previous = '';
    // The as-of instant is an input to the read, not only to the banner: the
    // server ends the window there and leaves out what has no past.
    effect(() => {
      const organizationId = this.organizations.selected()?.id;
      const range = this.time.range();
      const asOf = this.time.asOf();
      if (!organizationId) return;
      if (!asOf) {
        this.live.activity();
      }
      const key = JSON.stringify([organizationId, range, asOf]);
      const reset = previous !== key;
      previous = key;
      untracked(() => {
        // A read the page has moved on from must not hold the skeleton up or
        // raise a banner about a window nobody is looking at.
        this.scope.abort();
        this.scope = new AbortController();
        const signal = this.scope.signal;
        void this.ui.track(
          'Loading overview',
          () => this.overview.load(organizationId, range, asOf),
          signal,
        );
        if (reset) this.changes.set(null);
        this.overview.changes(organizationId, range, asOf).then(
          (page) => {
            if (signal.aborted) return;
            this.changes.set(page.items);
            this.changesTotal.set(page.total);
          },
          () => {
            if (signal.aborted) return;
            this.changes.set([]);
            this.changesTotal.set(0);
          },
        );
        if (reset) {
          this.partial.set(false);
          this.outageRows.set([]);
        }
        if (asOf) return;
        this.outages.list(organizationId, { range, grade: 'all', limit: OUTAGE_CAP }).then(
          (page) => {
            if (signal.aborted) return;
            this.partial.set(page.total > page.items.length);
            this.outageRows.set(page.items);
            this.detectionSince.set(page.detection_since);
          },
          () => !signal.aborted && this.outageRows.set(null),
        );
      });
    });

    inject(DestroyRef).onDestroy(() => {
      this.scope.abort();
    });
  }

  /** The outcome strip's labels, drawn while their values load. */
  protected readonly outcomeLabels = [
    'Backup',
    'Changes',
    'Watched for impact',
    'Followed by impact',
    'Open restores',
  ];
  protected readonly changeCap = CHANGE_CAP;
}


const SAFETY_HELP: Record<string, string> = {
  backup: 'Without a recent snapshot, a restore may miss recent objects.',
  webhook:
    'Check the audit webhook and its signing secret in the organization settings.',
  reconciliation: 'The periodic full check compares the backup with the current configuration.',
  credential: 'The Mist token is how this service reads your configuration.',
};

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? '' : 's'}`;
}

/** "A", "A and B", "A, B and 3 more". */
function names(values: string[]): string {
  const unique = [...new Set(values)];
  if (unique.length <= 2) return unique.join(' and ');
  if (unique.length === 3) return `${unique[0]}, ${unique[1]} and ${unique[2]}`;
  return `${unique[0]}, ${unique[1]} and ${formatCount(unique.length - 2)} more`;
}

/** Each distinct value with how often it appears, most frequent first. */
function countBy(values: string[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1]);
}
