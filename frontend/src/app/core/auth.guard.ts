import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';

import { AuthService, UserRole } from './auth.service';
import { UiStateService } from './ui-state.service';

/** Require an authenticated session, remembering where the user was headed. */
export const authGuard: CanActivateFn = (_route, state) => {
  const auth = inject(AuthService);
  if (auth.isAuthenticated()) {
    return true;
  }
  return inject(Router).createUrlTree(['/login'], { queryParams: { next: state.url } });
};

/** Require at least the given application role. */
export function roleGuard(minimum: UserRole): CanActivateFn {
  return () => {
    const auth = inject(AuthService);
    if (!auth.isAuthenticated()) {
      return inject(Router).createUrlTree(['/login']);
    }
    if (auth.can(minimum)) return true;
    // Said out loud: a link that quietly lands back where it started reads as
    // a broken button.
    inject(UiStateService).raise({
      title: `This page needs the ${minimum} role`,
      detail: `Your account has the ${auth.role()} role. An administrator can change it in Settings, Users.`,
      code: `Role: ${auth.role()}`,
    });
    return inject(Router).createUrlTree(['/']);
  };
}
