import { HttpErrorResponse } from '@angular/common/http';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  signal,
  untracked,
} from '@angular/core';
import { RouterLink } from '@angular/router';

import { BackupChecks } from './backup-checks';
import { AuthService } from '../../core/auth.service';
import { ClockService } from '../../core/clock.service';
import { formatInstant } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { CheckFinding, CheckRule, Checks, CheckSeverity, ChecksService } from './checks.service';
import { PageHead } from '../../shared/page-head';
import { PageActions } from '../../shared/page-head';
import { Pill } from '../../shared/status';

const SEVERITY: Record<CheckSeverity, { label: string; pill: string }> = {
  critical: { label: 'Critical', pill: 'bad' },
  warning: { label: 'Warning', pill: 'warn' },
  info: { label: 'Note', pill: 'off' },
};

/** What an object is called in a row: its kind, its name and its site. */
export function objectLabel(object: CheckFinding['object']): { kind: string; name: string } {
  const name = object.name?.trim() ?? '';
  switch (object.type) {
    case 'wlans':
      return {
        kind: object.site_name ? `WLAN at ${object.site_name}` : 'WLAN',
        name: name || 'Unnamed WLAN',
      };
    case 'webhooks':
      return {
        kind: object.site_name ? `Webhook at ${object.site_name}` : 'Webhook',
        name: name || 'Unnamed webhook',
      };
    case 'settings':
      return object.scope === 'site'
        ? { kind: 'Site settings', name: object.site_name ?? (name || 'A site') }
        : { kind: 'Organization', name: 'Organization settings' };
    case null:
      return { kind: 'Object', name: 'An object that is gone' };
    default:
      return { kind: object.type, name: name || 'Unnamed object' };
  }
}

interface FindingRow {
  finding: CheckFinding;
  rule: CheckRule | undefined;
  severity: { label: string; pill: string };
  object: { kind: string; name: string };
  since: string;
}

/**
 * Checks: what the built-in rules find in the configuration Guardian holds for
 * the organization. Findings are read by everyone; an operator accepts one or
 * runs the checks now; an administrator switches a rule off.
 */
@Component({
  selector: 'app-checks-page',
  imports: [BackupChecks, RouterLink, SkeletonLines, PageHead, PageActions, Pill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './checks-page.html',
})
export class ChecksPage {
  private readonly organizations = inject(OrganizationContextService);
  private readonly checks = inject(ChecksService);
  private readonly auth = inject(AuthService);
  private readonly clock = inject(ClockService);

  protected readonly diagnosticsOpen = signal(false);
  protected readonly state = signal<Checks | null>(null);
  protected readonly failed = signal(false);
  protected readonly reload = signal(0);
  /** What is being written: `run`, a rule id or a finding id. */
  protected readonly busy = signal('');
  protected readonly error = signal('');
  /** The finding whose explanation is open. */
  protected readonly opened = signal('');
  /** The finding being accepted, and the note typed for it. */
  protected readonly accepting = signal('');
  protected readonly note = signal('');
  private request = 0;

  protected readonly canAccept = computed(() => {
    this.auth.user();
    return this.auth.can('operator');
  });
  protected readonly canSwitch = computed(() => {
    this.auth.user();
    return this.auth.can('administrator');
  });

  protected readonly subtitle = computed(() => {
    const state = this.state();
    if (!state) return '';
    return state.evaluated_at
      ? `Last read ${formatInstant(new Date(state.evaluated_at), this.clock.preference())}`
      : 'Not read yet';
  });

  private readonly rows = computed<FindingRow[]>(() => {
    const state = this.state();
    if (!state) return [];
    const rules = new Map(state.rules.map((rule) => [rule.id, rule]));
    const preference = this.clock.preference();
    return state.findings.map((finding) => ({
      finding,
      rule: rules.get(finding.rule_id),
      severity: SEVERITY[finding.severity],
      object: objectLabel(finding.object),
      since: finding.accepted
        ? `Accepted ${formatInstant(new Date(finding.accepted.at), preference)}${
            finding.accepted.by ? ` by ${finding.accepted.by}` : ''
          }`
        : finding.baseline
          ? `There since the checks first read it, ${formatInstant(new Date(finding.first_seen_at), preference)}`
          : `Since ${formatInstant(new Date(finding.first_seen_at), preference)}${
              finding.changed_by ? `, after a change by ${finding.changed_by}` : ''
            }`,
    }));
  });
  protected readonly open = computed(() => this.rows().filter((row) => !row.finding.accepted));
  protected readonly accepted = computed(() => this.rows().filter((row) => row.finding.accepted));

  protected readonly summary = computed(() => {
    const counts = this.state()?.counts;
    if (!counts) return [];
    const plural = (count: number, one: string, many: string) =>
      `${count} ${count === 1 ? one : many}`;
    return [
      { pill: SEVERITY.critical.pill, text: plural(counts.critical, 'critical', 'critical') },
      { pill: SEVERITY.warning.pill, text: plural(counts.warning, 'warning', 'warnings') },
      { pill: SEVERITY.info.pill, text: plural(counts.info, 'note', 'notes') },
    ].filter((_, index) => [counts.critical, counts.warning, counts.info][index] > 0);
  });

  protected readonly rules = computed(() =>
    (this.state()?.rules ?? []).map((rule) => ({ rule, severity: SEVERITY[rule.severity] })),
  );
  protected readonly rulesOn = computed(
    () => (this.state()?.rules ?? []).filter((rule) => rule.enabled).length,
  );

  constructor() {
    effect(() => {
      const org = this.organizations.selected()?.id;
      this.reload();
      untracked(() => {
        if (org) void this.load(org);
      });
    });
  }

  private async load(org: string): Promise<void> {
    const request = ++this.request;
    this.failed.set(false);
    this.error.set('');
    this.state.set(null);
    this.opened.set('');
    this.accepting.set('');
    try {
      const state = await this.checks.read(org);
      if (request === this.request) this.state.set(state);
    } catch {
      if (request === this.request) this.failed.set(true);
    }
  }

  /** One write at a time; its answer is the page's new state. */
  private async write(marker: string, call: (org: string) => Promise<Checks>): Promise<boolean> {
    const org = this.organizations.selected()?.id;
    if (!org || this.busy()) return false;
    const request = this.request;
    this.busy.set(marker);
    this.error.set('');
    try {
      const state = await call(org);
      if (request === this.request) this.state.set(state);
      return true;
    } catch (cause) {
      if (request === this.request) this.error.set(detailOf(cause));
      return false;
    } finally {
      this.busy.set('');
    }
  }

  protected run(): void {
    void this.write('run', (org) => this.checks.run(org));
  }

  protected toggle(id: string): void {
    this.opened.update((current) => (current === id ? '' : id));
  }

  protected startAccepting(finding: CheckFinding): void {
    this.note.set('');
    this.accepting.set(finding.id);
    this.opened.set(finding.id);
  }

  protected setNote(event: Event): void {
    this.note.set((event.target as HTMLInputElement).value);
  }

  protected async accept(finding: CheckFinding): Promise<void> {
    const done = await this.write(finding.id, (org) =>
      this.checks.accept(org, finding.id, this.note()),
    );
    if (done) this.accepting.set('');
  }

  protected reopen(finding: CheckFinding): void {
    void this.write(finding.id, (org) => this.checks.reopen(org, finding.id));
  }

  protected setRule(rule: CheckRule): void {
    void this.write(rule.id, (org) => this.checks.setRule(org, rule.id, !rule.enabled));
  }
}

function detailOf(cause: unknown): string {
  if (cause instanceof HttpErrorResponse) {
    const detail: unknown = (cause.error as { detail?: unknown } | null)?.detail;
    if (typeof detail === 'string') {
      return detail;
    }
  }
  return 'The request could not be completed.';
}
