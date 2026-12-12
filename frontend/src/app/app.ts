import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  ElementRef,
  inject,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { NavigationEnd, Router, RouterOutlet } from '@angular/router';
import { filter } from 'rxjs';

import { MistMfaPrompt } from './shell/mist-mfa-prompt';
import { AuthService } from './core/auth.service';
import { formatDuration, formatInstant } from './core/format';
import { NotificationService } from './core/notification.service';
import { OrganizationContextService } from './core/organization-context.service';
import { OverviewService } from './core/overview.service';
import { SystemHealthService } from './core/system-health.service';
import { TimeContextService } from './core/time-context.service';
import { ThemeService } from './core/theme.service';
import { HttpClient } from '@angular/common/http';
import { firstValueFrom } from 'rxjs';
import { orgPath } from './core/api';
import { LiveService, Workspace } from './core/live.service';
import { SessionResetService } from './core/session-reset.service';
import { TimelineService } from './core/timeline.service';
import { UiStateService } from './core/ui-state.service';
import { AppMobileNav } from './shell/app-mobile-nav';
import { AppMoreDialog } from './shell/app-more-dialog';
import { AppRail } from './shell/app-rail';
import { AppStatusbar } from './shell/app-statusbar';
import { AppTopbar } from './shell/app-topbar';
import { NotificationDrawer } from './shell/notification-drawer';
import { StepUpPrompt } from './shell/step-up-prompt';
import { RestoreDialogService } from './features/restore/restore-dialog.service';
import { RestoreDialog } from './features/restore/restore-dialog';
import { defineEntities } from './core/instrument';

/**
 * Pages that participate in point-in-time navigation.
 *
 * Not the Configuration library: it reads live objects and versions only, so
 * a time bar there offered a past the page never showed.
 */
const TIME_BAR_ROUTES = ['/', '/changes', '/impact'];

@Component({
  selector: 'app-root',
  imports: [
    RouterOutlet,
    AppRail,
    AppTopbar,
    AppMobileNav,
    AppMoreDialog,
    AppStatusbar,
    NotificationDrawer,
    StepUpPrompt,
    RestoreDialog,
    MistMfaPrompt,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './app.html',
})
export class App {
  protected readonly restore = inject(RestoreDialogService);
  protected readonly auth = inject(AuthService);
  protected readonly ui = inject(UiStateService);
  protected readonly time = inject(TimeContextService);
  protected readonly organizations = inject(OrganizationContextService);
  protected readonly notifications = inject(NotificationService);
  protected readonly overview = inject(OverviewService);
  protected readonly health = inject(SystemHealthService);
  // Created with the app so a theme saved before the rewrite is carried over.
  private readonly theme = inject(ThemeService);
  private readonly http = inject(HttpClient);
  private readonly live = inject(LiveService);
  private readonly resetSession = inject(SessionResetService);
  private readonly timeline = inject(TimelineService);
  private readonly router = inject(Router);
  private readonly workspace = viewChild<ElementRef<HTMLElement>>('workspace');

  protected readonly drawerOpen = signal(false);
  /** The organization list could not be read, so nothing scoped can be shown. */
  protected readonly organizationsFailed = signal(false);
  /** The organization, window and instant the shell's outcome data was read for. */
  private shownScope: string | null = null;
  private readonly currentUrl = signal(this.router.url);

  protected readonly buildLabel = computed(() => {
    const version = this.health.version();
    return version ? `v${version}` : '';
  });

  protected readonly chrome = computed(
    () => this.auth.isAuthenticated() && !this.currentUrl().startsWith('/login'),
  );

  protected readonly showTimeBar = computed(() => {
    const url = this.currentUrl().split('?')[0];
    const query = new URLSearchParams(this.currentUrl().split('?')[1] ?? '');
    return (
      this.chrome() &&
      !(url === '/changes' && query.has('group')) &&
      TIME_BAR_ROUTES.some((route) => (route === '/' ? url === '/' : url.startsWith(route)))
    );
  });

  protected readonly asOfLabel = computed(() => {
    const asOf = this.time.asOf();
    return asOf ? formatInstant(asOf) : '';
  });

  protected readonly pastDelta = computed(() => {
    const asOf = this.time.asOf();
    return asOf ? formatDuration(asOf) : '';
  });

  constructor() {
    // The coloured entity kind, registered once so Kit's charts share its slots.
    defineEntities();
    this.router.events
      .pipe(filter((event) => event instanceof NavigationEnd))
      .subscribe((event) => {
        this.currentUrl.set(event.urlAfterRedirects);
      });

    void this.health.loadVersion();

    effect((onCleanup) => {
      if (!this.auth.isAuthenticated()) return;
      const session = this.auth.session();
      onCleanup(this.live.connect(() => {
        if (session !== this.auth.session()) return;
        const next = this.router.url;
        this.resetSession.clear();
        void this.router.navigate(['/login'], { queryParams: { next } });
      }));
    });

    // Load the organization list once the user is known, then keep the shell's
    // scope-derived data (badges, notifications, timeline) in step with it.
    effect(() => {
      if (!this.auth.isAuthenticated()) {
        return;
      }
      void untracked(() => this.loadOrganizations());
    });

    effect((onCleanup) => {
      const organizationId = this.organizations.selected()?.id;
      const range = this.time.range();
      // The markers and the change badge are outcome data, so the instant is
      // an input to them: scrubbing must re-read both, not leave today's
      // severities painted along a past track.
      const asOf = this.time.asOf();
      if (!organizationId) {
        return;
      }
      untracked(() => {
        // The markers and the badge describe one organization over one window
        // ending at one instant. Any of the three moving makes what is on
        // screen wrong, not merely out of date.
        const scope = `${organizationId}|${range}|${asOf?.toISOString() ?? 'now'}`;
        if (scope !== this.shownScope) {
          this.shownScope = scope;
          // Cleared here, not when the re-reads answer: a request that is slow
          // or never answers would otherwise leave the previous scope's
          // severities and badge on screen under the new one.
          this.timeline.reset();
          this.overview.clearBadge();
        }
      });
      void untracked(async () => {
        await Promise.allSettled([
          this.notifications.refreshUnread(organizationId),
          this.timeline.load(organizationId, range),
          this.overview.loadBadges(organizationId, range, asOf),
          this.health.load(),
        ]);
      });
      if (!asOf) onCleanup(this.timeline.watch(organizationId, range));
    });

    effect((onCleanup) => {
      const org = this.organizations.selected()?.id;
      if (!org || this.time.isHistorical() || !this.auth.isAuthenticated()) return;
      let last: Workspace | undefined;
      const stop = this.live.watch<Workspace>('workspace', { org }, (next) => {
        if (this.organizations.selected()?.id !== org || this.time.isHistorical()) return;
        if (!last || next.unread !== last.unread || next.notification !== last.notification) {
          this.notifications.applyUnread(org, next.unread);
          if (this.drawerOpen()) void this.notifications.load(org);
        }
        if (!last || next.backup_id !== last.backup_id || next.backup_status !== last.backup_status) {
          this.live.backup.set({ org, status: next.backup_status, kind: next.backup_kind });
        }
        if (last && (
          last.overview !== next.overview || last.notification !== next.notification ||
          last.backup_id !== next.backup_id || last.backup_status !== next.backup_status
        )) {
          this.live.overview.update(n => n + 1);
        }
        if (last && last.checked_at !== next.checked_at) this.live.checked.update(n => n + 1);
        if (last && (next.impact !== last.impact || next.changes !== last.changes)) {
          this.live.activity.update(n => n + 1);
          const range = this.time.range();
          void Promise.allSettled([
            this.timeline.load(org, range),
            this.overview.loadBadges(org, range, null),
          ]);
        }
        last = next;
      }, () => firstValueFrom(this.http.get<Workspace>(orgPath(org, '/workspace'))), 60000);
      onCleanup(() => { stop(); this.live.backup.set(null); });
    });
  }

  protected async toggleDrawer(): Promise<void> {
    if (this.drawerOpen()) {
      this.drawerOpen.set(false);
      return;
    }
    this.drawerOpen.set(true);
    const organizationId = this.organizations.selected()?.id;
    if (organizationId) {
      await this.notifications.load(organizationId);
    }
  }

  /** The skip link moves focus to the workspace without changing the route. */
  protected skipToMain(event: Event): void {
    event.preventDefault();
    this.workspace()?.nativeElement.focus();
  }

  protected returnToNow(): void {
    this.time.returnToNow();
  }

  protected retryOrganizations(): void {
    this.ui.clearError();
    void this.loadOrganizations();
  }

  private async loadOrganizations(): Promise<void> {
    const session = this.auth.session();
    this.organizationsFailed.set(false);
    try {
      await this.organizations.load();
    } catch (cause) {
      // A session that ended meanwhile has gone to sign-in; its failure is
      // not the next user's to read.
      if (this.auth.session() === session) {
        this.organizationsFailed.set(true);
        this.ui.fail(cause, 'Loading organizations');
      }
    }
  }
}
