import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  ElementRef,
  inject,
  input,
  signal,
  untracked,
  viewChild,
  viewChildren,
} from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { SystemHealthService } from '../../core/system-health.service';
import { UiStateService } from '../../core/ui-state.service';
import { AiSettingsService } from './ai-settings.service';
import { AiTab } from './ai-tab';
import { AlertsService } from './alerts.service';
import { AlertsTab } from './alerts-tab';
import { EmailTab } from './email-tab';
import { FreezeService } from '../../core/freeze.service';
import { FreezeTab } from './freeze-tab';
import { GitMirrorsService } from './git-mirrors.service';
import { GitTab } from './git-tab';
import { HealthTab } from './health-tab';
import { McpTab } from './mcp-tab';
import { McpTokensService } from './mcp-tokens.service';
import { OrganizationsTab } from './organizations-tab';
import { SmtpService } from './smtp.service';
import { UsersService } from './users.service';
import { UsersTab } from './users-tab';
import { ConfirmRequest, CronReveal, SecretReveal, copyToClipboard } from './settings-dialogs';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';

export type { ConfirmRequest, CronReveal, SecretReveal } from './settings-dialogs';

export type SettingsTab =
  | 'organizations'
  | 'users'
  | 'alerts'
  | 'freeze'
  | 'git'
  | 'mcp'
  | 'ai'
  | 'email'
  | 'health';

export const SETTINGS_TABS: readonly SettingsTab[] = [
  'organizations',
  'users',
  'alerts',
  'freeze',
  'git',
  'mcp',
  'ai',
  'email',
  'health',
];

const LABELS: Record<SettingsTab, string> = {
  organizations: 'Organizations',
  users: 'Users and roles',
  alerts: 'Alerts',
  freeze: 'Change freezes',
  git: 'Git mirror',
  mcp: 'AI clients',
  ai: 'AI Assist',
  email: 'Email',
  health: 'Service health',
};

// The shell links to /settings/health and /settings/organizations, and the
// overview links to ?tab=organizations, so both spellings resolve here. The
// aliases also cover the shorter names the prototype used internally.
const ALIASES: readonly (readonly [string, SettingsTab])[] = [
  ['organizations', 'organizations'],
  ['organization', 'organizations'],
  ['orgs', 'organizations'],
  ['org', 'organizations'],
  ['users', 'users'],
  ['users-and-roles', 'users'],
  ['roles', 'users'],
  ['accounts', 'users'],
  ['alerts', 'alerts'],
  ['alert', 'alerts'],
  ['notifications', 'alerts'],
  ['freeze', 'freeze'],
  ['freezes', 'freeze'],
  ['change-freezes', 'freeze'],
  ['git', 'git'],
  ['git-mirror', 'git'],
  ['mirror', 'git'],
  ['mcp', 'mcp'],
  ['ai-clients', 'mcp'],
  ['tokens', 'mcp'],
  ['ai', 'ai'],
  ['ai-assist', 'ai'],
  ['assist', 'ai'],
  ['email', 'email'],
  ['smtp', 'email'],
  ['health', 'health'],
  ['service-health', 'health'],
];

/** Resolve a tab name from a query parameter or path segment, or null. */
export function matchSettingsTab(value: string | null | undefined): SettingsTab | null {
  if (!value) {
    return null;
  }
  const needle = value.trim().toLowerCase();
  return ALIASES.find(([alias]) => alias === needle)?.[1] ?? null;
}

/** Read a tab from an unmatched trailing path segment such as `/settings/health`. */
export function settingsTabFromUrl(url: string): SettingsTab | null {
  const path = url.split('?')[0].split('#')[0];
  const segments = path.split('/').filter(Boolean);
  const last = segments[segments.length - 1];
  return last === 'settings' ? null : matchSettingsTab(last);
}

/** The tab a URL selects, defaulting to organizations. */
export function resolveSettingsTab(param: string | undefined, url: string): SettingsTab {
  return matchSettingsTab(param) ?? settingsTabFromUrl(url) ?? 'organizations';
}

/**
 * The settings page: one tab strip over four independent panels, plus the
 * three dialogs the panels share.
 *
 * The dialogs live here rather than in the panels because the one-time secret
 * must outlive the click that produced it without being stored anywhere, and
 * because a confirmation is requested by both the organizations and the users
 * panel. Panels raise a request; this component owns focus and dismissal.
 */
@Component({
  selector: 'app-settings-page',
  imports: [
    OrganizationsTab,
    UsersTab,
    AlertsTab,
    FreezeTab,
    GitTab,
    McpTab,
    AiTab,
    EmailTab,
    HealthTab,
    SkeletonLines, PageHead],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './settings-page.html',
})
export class SettingsPage {
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  private readonly ui = inject(UiStateService);
  /** The page's first reads are in flight: the panel shows a skeleton card. */
  protected readonly loading = this.ui.loading;
  private readonly auth = inject(AuthService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly users = inject(UsersService);
  private readonly ai = inject(AiSettingsService);
  private readonly smtp = inject(SmtpService);
  private readonly alerts = inject(AlertsService);
  private readonly freezes = inject(FreezeService);
  private readonly gitMirrors = inject(GitMirrorsService);
  private readonly mcpTokens = inject(McpTokensService);
  private readonly systemHealth = inject(SystemHealthService);

  /** Bound from `?tab=` (or a `:tab` segment) by component input binding. */
  readonly tab = input<string | undefined>(undefined);

  private readonly tabButtons = viewChildren<ElementRef<HTMLButtonElement>>('tabButton');
  private readonly modal = viewChild<ElementRef<HTMLDialogElement>>('modal');
  private readonly selected = signal<SettingsTab>('organizations');

  protected readonly active = this.selected.asReadonly();
  protected readonly isAdministrator = computed(() => {
    // Read the user signal so the gate re-evaluates when the session resolves.
    this.auth.user();
    return this.auth.can('administrator');
  });

  protected readonly cron = signal<CronReveal | null>(null);
  protected readonly confirm = signal<ConfirmRequest | null>(null);
  protected readonly secret = signal<SecretReveal | null>(null);
  protected readonly confirmBusy = signal(false);
  protected readonly copyNotice = signal('');

  private returnFocus: HTMLElement | null = null;

  protected readonly tabs = computed(() =>
    SETTINGS_TABS.map((key) => ({
      key,
      label: LABELS[key],
      hint: this.hintFor(key),
      // Instrument marks a tab's note in the attention colour, so only a hint
      // that needs someone shows there; the rest stay in each tab.
      attention: /^(Failing|In effect|\d+ degraded)$/.test(this.hintFor(key)),
      current: this.selected() === key,
    })),
  );

  constructor() {
    effect(() => {
      const tab = resolveSettingsTab(this.tab(), this.router.url);
      untracked(() => this.selected.set(tab));
    });

    // Every tab strip hint is a count, so the counts load with the page. The
    // users and AI endpoints are administrator-only; a viewer never calls them
    // and sees a read-only panel instead of a 403 banner.
    void this.ui.track('Loading settings', async () => {
      await this.systemHealth.load();
      if (!this.auth.can('administrator')) {
        return;
      }
      await Promise.all([
        this.organizations.load(true),
        this.users.load({ limit: 200 }),
        this.ai.load(),
        this.smtp.load(),
        this.alerts.load(),
        this.freezes.load(),
        this.gitMirrors.load(),
        this.mcpTokens.load(),
      ]);
    });

    // Each dialog is added with @if, so a new element means a dialog to show
    // and none means focus goes back where it was before it opened.
    effect(() => {
      const dialog = this.modal()?.nativeElement;
      if (dialog) {
        if (!dialog.open) dialog.showModal();
      } else {
        untracked(() => this.restoreFocus());
      }
    });
  }

  // ------------------------------------------------------------------- tabs
  protected select(tab: SettingsTab): void {
    this.selected.set(tab);
    // Absolute, so a page reached by its path form (`/settings/<tab>`) does not
    // keep that segment: with both present the path wins on reload, and the
    // page would come back on a different tab than the one shown.
    void this.router.navigate(['/settings'], { queryParams: { tab }, replaceUrl: true });
  }

  protected onTabKey(event: KeyboardEvent, index: number): void {
    const next = nextIndex(event.key, index, SETTINGS_TABS.length);
    if (next === null) {
      return;
    }
    event.preventDefault();
    this.select(SETTINGS_TABS[next]);
    this.tabButtons()[next]?.nativeElement.focus();
  }

  // ---------------------------------------------------------------- dialogs
  protected openCron(request: CronReveal): void {
    this.beforeOpen();
    this.cron.set(request);
  }

  protected openConfirm(request: ConfirmRequest): void {
    this.beforeOpen();
    this.confirm.set(request);
  }

  protected openSecret(request: SecretReveal): void {
    this.beforeOpen();
    this.secret.set(request);
  }

  protected closeDialogs(): void {
    this.cron.set(null);
    this.confirm.set(null);
    // Dropping the reference is the only place the one-time secret is held.
    this.secret.set(null);
    this.confirmBusy.set(false);
    this.copyNotice.set('');
  }

  protected async runConfirmed(): Promise<void> {
    const request = this.confirm();
    if (!request || this.confirmBusy()) {
      return;
    }
    this.confirmBusy.set(true);
    try {
      await request.run();
      // A run that opened a dialog of its own — a rotated webhook secret is
      // shown exactly once — has already cleared this confirmation through
      // beforeOpen. Closing again here would discard the value it just put on
      // screen, which is the only time the secret is ever displayed.
      if (this.confirm() === request) {
        this.closeDialogs();
      }
    } finally {
      this.confirmBusy.set(false);
    }
  }

  /** Escape: close through the page, so the dialog's state is cleared too. */
  protected onCancel(event: Event): void {
    event.preventDefault();
    if (!this.confirmBusy()) this.closeDialogs();
  }

  protected async copy(value: string, label: string): Promise<void> {
    this.copyNotice.set(await copyToClipboard(value, label));
  }

  private beforeOpen(): void {
    this.closeDialogs();
    this.returnFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }

  private restoreFocus(): void {
    const target = this.returnFocus;
    this.returnFocus = null;
    if (target?.isConnected) {
      target.focus();
    }
  }

  private hintFor(tab: SettingsTab): string {
    switch (tab) {
      case 'organizations': {
        const count = this.organizations.all().length;
        return count === 0 ? '' : `${count} onboarded`;
      }
      case 'users': {
        const total = this.users.total();
        return total === 0 ? '' : `${total} account${total === 1 ? '' : 's'}`;
      }
      case 'alerts': {
        const list = this.alerts.list();
        if (list === null) return '';
        const count = list.items.filter((item) => item.enabled).length;
        return count === 0 ? 'Off' : `${count} channel${count === 1 ? '' : 's'}`;
      }
      case 'freeze': {
        const list = this.freezes.list();
        if (list === null) return '';
        if (list.some((item) => item.phase === 'active')) return 'In effect';
        const scheduled = list.filter((item) => item.phase === 'scheduled').length;
        return scheduled === 0 ? '' : `${scheduled} scheduled`;
      }
      case 'git': {
        const list = this.gitMirrors.list();
        if (list === null) return '';
        const mirrors = list.filter((item) => item.configured && item.enabled);
        if (mirrors.some((item) => item.last_error)) return 'Failing';
        return mirrors.length === 0 ? 'Off' : `${mirrors.length} on`;
      }
      case 'mcp': {
        const list = this.mcpTokens.list();
        if (list === null) return '';
        const count = list.items.length;
        return count === 0 ? 'Off' : `${count} token${count === 1 ? '' : 's'}`;
      }
      case 'ai': {
        const settings = this.ai.settings();
        return settings === null ? '' : settings.enabled ? 'On' : 'Off';
      }
      case 'email': {
        const settings = this.smtp.settings();
        return settings === null ? '' : settings.enabled ? 'On' : 'Off';
      }
      case 'health': {
        const health = this.systemHealth.health();
        if (health === null) {
          return '';
        }
        const degraded = health.components.filter((item) => item.status !== 'ok').length;
        return degraded === 0 ? 'All healthy' : `${degraded} degraded`;
      }
    }
  }
}

/** The index a roving-tabindex arrow key moves to, or null for other keys. */
export function nextIndex(key: string, index: number, length: number): number | null {
  const last = length - 1;
  switch (key) {
    case 'ArrowRight':
    case 'ArrowDown':
      return index === last ? 0 : index + 1;
    case 'ArrowLeft':
    case 'ArrowUp':
      return index === 0 ? last : index - 1;
    case 'Home':
      return 0;
    case 'End':
      return last;
    default:
      return null;
  }
}
