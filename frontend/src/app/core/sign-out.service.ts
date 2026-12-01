import { inject, Injectable } from '@angular/core';
import { Router } from '@angular/router';

import { AuthService } from './auth.service';
import { SessionResetService } from './session-reset.service';

/** Signing out from the desktop account menu or the phone's More dialog. */
@Injectable({ providedIn: 'root' })
export class SignOutService {
  private readonly auth = inject(AuthService);
  private readonly reset = inject(SessionResetService);
  private readonly router = inject(Router);

  async signOut(): Promise<void> {
    // End the session server-side, then forget everything it owned. Resetting
    // the organization list alone left the previous user's notifications,
    // overview, change groups, monitoring, search and account panels in place
    // for whoever signed in next.
    try {
      await this.auth.logout();
    } catch {
      // The server could not be told, or refused. The session is over on this
      // device either way, and leaving the user in a shell whose caches belong
      // to them is the worse outcome.
    }
    this.reset.clear();
    await this.router.navigate(['/login']);
  }
}
