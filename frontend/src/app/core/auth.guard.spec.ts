import { TestBed } from '@angular/core/testing';
import { provideRouter, Router, UrlTree } from '@angular/router';

import { roleGuard } from './auth.guard';
import { AuthService, UserRole } from './auth.service';
import { UiStateService } from './ui-state.service';

describe('roleGuard', () => {
  function run(role: UserRole, minimum: UserRole) {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        {
          provide: AuthService,
          useValue: {
            isAuthenticated: () => true,
            role: () => role,
            can: (wanted: UserRole) =>
              ['viewer', 'operator', 'administrator'].indexOf(role) >=
              ['viewer', 'operator', 'administrator'].indexOf(wanted),
          },
        },
      ],
    });
    return TestBed.runInInjectionContext(() =>
      roleGuard(minimum)({} as never, {} as never),
    );
  }

  it('lets a role that is high enough through', () => {
    expect(run('administrator', 'operator')).toBe(true);
    expect(TestBed.inject(UiStateService).error()).toBeNull();
  });

  it('says why when it sends a lower role back to the Overview', () => {
    const result = run('viewer', 'operator');

    expect(result instanceof UrlTree).toBe(true);
    expect(TestBed.inject(Router).serializeUrl(result as UrlTree)).toBe('/');
    const error = TestBed.inject(UiStateService).error();
    expect(error?.title).toBe('This page needs the operator role');
    expect(error?.detail).toContain('viewer');
  });
});
