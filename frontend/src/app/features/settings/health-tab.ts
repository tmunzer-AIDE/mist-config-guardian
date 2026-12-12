import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';

import { ClockService } from '../../core/clock.service';
import { ComponentStatus, SystemHealthService } from '../../core/system-health.service';
import { Tone, TONE_PILL } from '../../core/tone';
import { Pill } from '../../shared/status';

/**
 * The service health panel.
 *
 * Every status is carried by its label as well as its colour, because this is
 * the panel someone reads when they already suspect something is wrong and a
 * dot on its own would not survive a screenshot pasted into a ticket.
 */
@Component({
  selector: 'app-health-tab',
  imports: [Pill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './health-tab.html',
})
export class HealthTab {
  private readonly service = inject(SystemHealthService);
  private readonly clock = inject(ClockService);

  protected readonly refreshing = signal(false);
  protected readonly health = this.service.health;

  protected readonly rows = computed(() =>
    (this.health()?.components ?? []).map((component) => ({
      key: component.key,
      label: component.label,
      status: component.status,
      statusLabel: LABELS[component.status],
      pill: TONE_PILL[toneFor(component.status)],
      detail: component.detail,
      latency: component.latency_ms === null ? '' : `${component.latency_ms} ms`,
    })),
  );

  protected readonly aggregate = computed(() => {
    const current = this.health();
    if (!current) {
      return null;
    }
    const degraded = current.components.filter((item) => item.status !== 'ok').length;
    return {
      status: current.status,
      statusLabel: LABELS[current.status],
      pill: TONE_PILL[toneFor(current.status)],
      summary:
        degraded === 0
          ? 'Every component is responding normally.'
          : `${degraded} of ${current.components.length} components ${degraded === 1 ? 'is' : 'are'} not healthy.`,
      checkedAt: this.clock.when(current.checked_at),
    };
  });

  protected async refresh(): Promise<void> {
    if (this.refreshing()) {
      return;
    }
    this.refreshing.set(true);
    try {
      await this.service.load();
    } finally {
      this.refreshing.set(false);
    }
  }
}

const LABELS: Record<ComponentStatus, string> = {
  ok: 'Healthy',
  degraded: 'Degraded',
  failed: 'Failed',
};

function toneFor(status: ComponentStatus): Tone {
  switch (status) {
    case 'ok':
      return 'ok';
    case 'degraded':
      return 'warn';
    default:
      return 'crit';
  }
}
