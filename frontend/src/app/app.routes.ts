import { inject } from '@angular/core';
import { RedirectFunction, Router, Routes } from '@angular/router';

import { authGuard, roleGuard } from './core/auth.guard';

/** Send `/<page>/<tab>` to `/<page>?tab=<tab>`, the one route that mounts the page. */
function tabRedirect(page: string): RedirectFunction {
  return ({ params }) =>
    inject(Router).createUrlTree([page], { queryParams: { tab: params['tab'] } });
}

export const routes: Routes = [
  {
    path: 'login',
    loadComponent: () => import('./features/auth/login-page').then((m) => m.LoginPage),
    title: 'Sign in · Config Guardian',
  },
  {
    path: '',
    canActivate: [authGuard],
    loadComponent: () => import('./features/overview/overview-page').then((m) => m.OverviewPage),
    title: 'Overview · Config Guardian',
  },
  {
    path: 'changes',
    canActivate: [authGuard],
    loadComponent: () => import('./features/changes/changes-page').then((m) => m.ChangesPage),
    title: 'Changes · Config Guardian',
  },
  {
    path: 'changes/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/changes/change-detail-page').then((m) => m.ChangeDetailPage),
    title: 'Change · Config Guardian',
  },
  {
    path: 'configuration',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/configuration/configuration-page').then((m) => m.ConfigurationPage),
    title: 'Configuration · Config Guardian',
  },
  // The Configuration library's old address: its object and its two versions carry over.
  {
    path: 'history',
    pathMatch: 'full',
    redirectTo: (({ queryParams }) => {
      const params: Record<string, string> = {};
      const pick = (key: string, as: string) => {
        if (typeof queryParams[key] === 'string' && queryParams[key]) params[as] = queryParams[key];
      };
      pick('object', 'object');
      pick('a', 'version');
      pick('b', 'compare');
      return inject(Router).createUrlTree(['/configuration'], { queryParams: params });
    }) as RedirectFunction,
  },
  {
    path: 'restores',
    canActivate: [authGuard, roleGuard('operator')],
    loadComponent: () => import('./features/restore/restores-page').then((m) => m.RestoresPage),
    title: 'Restores · Config Guardian',
  },
  {
    path: 'restores/:id',
    canActivate: [authGuard, roleGuard('operator')],
    loadComponent: () =>
      import('./features/restore/restore-detail-page').then((m) => m.RestoreDetailPage),
    title: 'Restore · Config Guardian',
  },
  // Links written before Restores had a page of their own: `?operation=` opens that restore.
  ...['restore', 'history/restore'].map((path) => ({
    path,
    redirectTo: (({ queryParams }) => {
      const operation = queryParams['operation'];
      return inject(Router).createUrlTree(
        typeof operation === 'string' && operation ? ['/restores', operation] : ['/restores'],
      );
    }) as RedirectFunction,
  })),
  {
    path: 'impact',
    canActivate: [authGuard],
    loadComponent: () => import('./features/impact/impact-list-page').then((m) => m.ImpactListPage),
    title: 'Impact · Config Guardian',
  },
  // The per-device monitoring evidence the outage detection replaced.
  { path: 'impact/sessions', redirectTo: '/impact', pathMatch: 'full' },
  {
    path: 'impact/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/impact/impact-detail-page').then((m) => m.ImpactDetailPage),
    title: 'Impact · Config Guardian',
  },
  {
    path: 'checks',
    canActivate: [authGuard],
    loadComponent: () => import('./features/checks/checks-page').then((m) => m.ChecksPage),
    title: 'Checks · Config Guardian',
  },
  {
    path: 'search',
    canActivate: [authGuard],
    loadComponent: () => import('./features/search/search-page').then((m) => m.SearchPage),
    title: 'Search · Config Guardian',
  },
  {
    path: 'account',
    canActivate: [authGuard],
    loadComponent: () => import('./features/account/account-page').then((m) => m.AccountPage),
    title: 'Your account · Config Guardian',
  },
  {
    path: 'settings',
    canActivate: [authGuard],
    loadComponent: () => import('./features/settings/settings-page').then((m) => m.SettingsPage),
    title: 'Settings · Config Guardian',
  },
  {
    // The shell's organization and user menus link straight to a tab, so the
    // tab is addressable as a path segment as well. It redirects to the query
    // form rather than mounting the page a second way: two route entries for
    // one page would remount it on every tab switch between them, refetching,
    // closing dialogs and dropping keyboard focus.
    path: 'settings/:tab',
    redirectTo: tabRedirect('/settings'),
  },
  {
    path: 'account/:tab',
    redirectTo: tabRedirect('/account'),
  },
  {
    // Unauthenticated by design: the invitation token is the credential, and
    // the invitee has no account to sign in with yet. It must precede the
    // wildcard, which would otherwise redirect it to the dashboard.
    path: 'accept-invitation',
    loadComponent: () =>
      import('./features/auth/accept-invitation-page').then((m) => m.AcceptInvitationPage),
    title: 'Accept invitation · Config Guardian',
  },
  { path: '**', redirectTo: '' },
];
