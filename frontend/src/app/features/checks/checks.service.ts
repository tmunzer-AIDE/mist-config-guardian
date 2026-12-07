import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { orgPath } from '../../core/api';

export type CheckSeverity = 'critical' | 'warning' | 'info';

/** One built-in rule, as it stands for an organization. */
export interface CheckRule {
  id: string;
  title: string;
  severity: CheckSeverity;
  why: string;
  fix: string;
  object_type: string;
  scope: 'org' | 'site' | null;
  enabled: boolean;
  /** Findings of this rule that are open, the accepted ones left out. */
  open: number;
}

/** What a rule found on one object. */
export interface CheckFinding {
  id: string;
  rule_id: string;
  severity: CheckSeverity;
  detail: string;
  object: {
    id: string;
    type: string | null;
    scope: 'org' | 'site' | null;
    name: string | null;
    site_name: string | null;
  };
  first_seen_at: string;
  /** There when the checks first read the organization, or when its rule was switched on. */
  baseline: boolean;
  changed_by: string | null;
  accepted: { at: string; by: string | null; note: string | null } | null;
}

export interface Checks {
  /** When the configuration was last read against the rules, or null before the first time. */
  evaluated_at: string | null;
  counts: { critical: number; warning: number; info: number; accepted: number };
  rules: CheckRule[];
  findings: CheckFinding[];
}

/** An organization's configuration checks. Every write answers with the whole state. */
@Injectable({ providedIn: 'root' })
export class ChecksService {
  private readonly http = inject(HttpClient);

  read(organizationId: string): Promise<Checks> {
    return firstValueFrom(this.http.get<Checks>(orgPath(organizationId, '/policy')));
  }

  /** Read the configuration against the rules now. */
  run(organizationId: string): Promise<Checks> {
    return firstValueFrom(
      this.http.post<Checks>(orgPath(organizationId, '/policy/evaluate'), null),
    );
  }

  setRule(organizationId: string, ruleId: string, enabled: boolean): Promise<Checks> {
    return firstValueFrom(
      this.http.put<Checks>(orgPath(organizationId, `/policy/rules/${ruleId}`), { enabled }),
    );
  }

  accept(organizationId: string, findingId: string, note: string): Promise<Checks> {
    return firstValueFrom(
      this.http.put<Checks>(orgPath(organizationId, `/policy/findings/${findingId}/acceptance`), {
        note: note.trim() || null,
      }),
    );
  }

  reopen(organizationId: string, findingId: string): Promise<Checks> {
    return firstValueFrom(
      this.http.delete<Checks>(orgPath(organizationId, `/policy/findings/${findingId}/acceptance`)),
    );
  }
}
