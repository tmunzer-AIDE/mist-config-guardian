import { HttpClient } from '@angular/common/http';
import { ChangeDetectionStrategy, Component, effect, inject, signal, untracked } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { orgPath } from '../../core/api';
import { ClockService } from '../../core/clock.service';
import { LiveService } from '../../core/live.service';
import { OrganizationContextService } from '../../core/organization-context.service';

interface Report {
  snapshot_id: string;
  snapshot_at: string;
  checked_at: string;
  eligible: number;
  planned: number;
  warnings: number;
  side_content_errors: number;
  issues: { object: string; kind?: string; reason: string }[];
}

interface Diagnostics {
  latest: string | null;
  restore: Report | null;
  since: string | null;
  retention_days: number;
  webhook: {
    received_at: string | null;
    rejected: number;
    delayed: number;
    unmapped: number;
    audits: number;
    ignored: number;
    duplicates: number;
    pending: number;
    failed: number;
  };
}

interface Receipt {
  status: string;
  received_at?: string;
}

@Component({
  selector: 'app-backup-checks',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './backup-checks.html',
})
export class BackupChecks {
  protected readonly clock = inject(ClockService);
  private readonly http = inject(HttpClient);
  private readonly live = inject(LiveService);
  private readonly selected = inject(OrganizationContextService).selected;
  protected readonly data = signal<Diagnostics | null>(null);
  protected readonly checking = signal(false);
  protected readonly looking = signal(false);
  protected readonly error = signal('');
  protected readonly audit = signal('');
  protected readonly receipt = signal<Receipt | null>(null);
  protected readonly refresh = signal(0);
  private owner?: string;
  private generation = 0;
  private read = 0;
  private query = 0;

  constructor() {
    effect(() => {
      const org = this.selected()?.id;
      if (org !== this.owner) {
        this.owner = org;
        this.generation++;
        this.read++;
        this.data.set(null);
        this.checking.set(false);
        this.setAudit('');
        this.error.set('');
      }
      this.live.checked();
      this.live.backup();
      this.refresh();
      if (org) untracked(() => void this.load(org));
    });
  }

  private async load(org: string): Promise<void> {
    const read = ++this.read;
    this.error.set('');
    try {
      const data = await firstValueFrom(this.http.get<Diagnostics>(orgPath(org, '/diagnostics')));
      if (read === this.read) this.data.set(data);
    } catch {
      if (read === this.read) this.error.set('Could not refresh backup diagnostics.');
    }
  }

  protected async check(): Promise<void> {
    const org = this.selected()?.id;
    if (!org || this.checking()) return;
    const generation = this.generation;
    this.checking.set(true);
    this.error.set('');
    try {
      await firstValueFrom(this.http.post<Report>(orgPath(org, '/diagnostics/restore-check'), {}));
      if (generation === this.generation) await this.load(org);
    } catch {
      if (generation === this.generation) this.error.set('Could not complete the restore check.');
    } finally {
      if (generation === this.generation) this.checking.set(false);
    }
  }

  protected setAudit(value: string): void {
    this.query++;
    this.audit.set(value);
    this.receipt.set(null);
    this.looking.set(false);
  }

  protected async lookup(): Promise<void> {
    const org = this.selected()?.id;
    const id = this.audit().trim();
    if (!org || !id || this.looking()) return;
    const query = ++this.query;
    this.looking.set(true);
    this.receipt.set(null);
    this.error.set('');
    try {
      const url = orgPath(org, '/diagnostics/audits/' + encodeURIComponent(id));
      const receipt = await firstValueFrom(this.http.get<Receipt>(url));
      if (query === this.query) this.receipt.set(receipt);
    } catch {
      if (query === this.query) this.error.set('Could not look up this audit.');
    } finally {
      if (query === this.query) this.looking.set(false);
    }
  }
}
