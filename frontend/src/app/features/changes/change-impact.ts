import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  Injector,
  input,
  signal,
} from '@angular/core';
import { ChangeGroupDetail, ChangeSiteImpact } from '../../core/change-group.model';
import { rememberFocus, restoreFocus } from '../../core/focus';
import { Health, evidenceValue } from '../impact/site-impact.model';
import { metricLabel } from './metric-labels';
import { measuredDegradation } from './change-outcome.model';
import { State } from '../../shared/status';

const mac = (value: string) => value.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
const severityRank: Health[] = ['critical', 'error', 'warning', 'unknown', 'ok'];

@Component({
  imports: [State],
  selector: 'app-change-impact',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './change-impact.html',
})
export class ChangeImpact {
  readonly detail = input.required<ChangeGroupDetail>();
  private readonly element = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly injector = inject(Injector);
  private deviceTrigger: HTMLElement | null = null;
  protected readonly siteId = signal('');
  protected readonly deviceId = signal<string | null>(null);
  protected readonly historical = computed(() => this.detail().impact_known === false);
  protected readonly sites = computed<ChangeSiteImpact[]>(() => {
    const detail = this.detail();
    if (this.historical()) return [];
    if (detail.site_impacts !== undefined) return detail.site_impacts;
    const ids = new Set(
      [
        ...detail.affected_site_ids,
        ...detail.affected_devices.map((d) => d.site_mist_id),
        ...detail.changed_objects.map((o) => o.site_mist_id),
      ].filter((id): id is string => !!id),
    );
    return [...ids].map((id) => ({
      site_id: id,
      site_name: id,
      devices: [],
      unmonitored_devices: detail.affected_devices.filter((d) => d.site_mist_id === id),
    }));
  });
  protected readonly site = computed<ChangeSiteImpact | null>(
    () => this.sites().find((s) => s.site_id === this.siteId()) ?? this.sites()[0] ?? null,
  );
  protected readonly allDevices = computed(
    () =>
      new Set(
        this.sites().flatMap((s) => [
          ...s.devices.map((d) => mac(d.device_id)),
          ...s.unmonitored_devices.map((d) => mac(d.device_mac)),
        ]),
      ).size,
  );
  protected readonly disrupted = computed(
    () =>
      new Set(
        this.sites().flatMap((s) =>
          s.devices.filter((d) => measuredDegradation(d.metrics)).map((d) => mac(d.device_id)),
        ),
      ).size,
  );
  protected readonly uncertain = computed(
    () =>
      new Set(
        this.sites().flatMap((s) => [
          ...s.devices
            .filter((d) => ['unknown', 'error'].includes(d.severity))
            .map((d) => mac(d.device_id)),
          ...s.unmonitored_devices.map((d) => mac(d.device_mac)),
        ]),
      ).size,
  );
  protected readonly impacted = computed(() =>
    this.site()
      ? [
          ...new Set([
            ...this.site()!.devices.map((d) => mac(d.device_id)),
            ...this.site()!.unmonitored_devices.map((d) => mac(d.device_mac)),
          ]),
        ]
      : [],
  );
  /** The site's linked devices, by normalized MAC, with the name to show. */
  protected readonly devices = computed(() => {
    const site = this.site();
    const devices = new Map<string, { id: string; name: string; mac: string }>();
    for (const d of site?.devices ?? []) {
      devices.set(mac(d.device_id), {
        id: mac(d.device_id),
        name: d.device_name,
        mac: d.device_id,
      });
    }
    for (const d of site?.unmonitored_devices ?? []) {
      if (!devices.has(mac(d.device_mac))) {
        devices.set(mac(d.device_mac), {
          id: mac(d.device_mac),
          name: d.device_name,
          mac: d.device_mac,
        });
      }
    }
    return [...devices.values()];
  });
  protected readonly health = computed<Partial<Record<string, Health>>>(() => {
    const result: Partial<Record<string, Health>> = {};
    for (const d of this.site()?.devices ?? []) {
      const id = mac(d.device_id),
        prior = result[id];
      if (!prior || severityRank.indexOf(d.severity) < severityRank.indexOf(prior))
        result[id] = d.severity;
    }
    return result;
  });
  protected readonly selected = computed(() =>
    this.devices().find((d) => d.id === this.deviceId()),
  );
  protected readonly evidence = computed(
    () => this.site()?.devices.filter((d) => mac(d.device_id) === this.deviceId()) ?? [],
  );
  protected readonly label = (value: Health) =>
    ({
      ok: 'No impact observed',
      warning: 'Warning finding',
      critical: 'Critical finding',
      error: 'Collection failed',
      unknown: 'Not established',
    })[value];
  protected readonly kindOf = (value: Health) =>
    ({ ok: 'good', warning: 'warn', critical: 'bad', error: 'bad', unknown: 'off' })[value] ?? 'off';
  protected readonly metric = metricLabel;
  protected readonly value = evidenceValue;
  protected readonly date = (v: string | null) =>
    v ? new Date(v).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : 'Not recorded';
  protected count(site: ChangeSiteImpact) {
    return new Set([
      ...site.devices.map((d) => mac(d.device_id)),
      ...site.unmonitored_devices.map((d) => mac(d.device_mac)),
    ]).size;
  }
  protected affected(site: ChangeSiteImpact) {
    return new Set(
      site.devices.filter((d) => measuredDegradation(d.metrics)).map((d) => mac(d.device_id)),
    ).size;
  }
  protected verdict(site: ChangeSiteImpact) {
    const disrupted = this.affected(site);
    if (disrupted) return `${disrupted} with measured degradation`;
    if (site.devices.some((d) => ['critical', 'warning'].includes(d.severity)))
      return 'Recorded findings · metric degradation not established';
    if (!site.devices.length) return 'No measurements';
    if (
      site.unmonitored_devices.length ||
      site.devices.some((d) => ['unknown', 'error'].includes(d.severity))
    )
      return 'Impact not established';
    return 'No impact observed';
  }
  protected chooseSite(id: string) {
    this.siteId.set(id);
    this.deviceId.set(null);
  }
  protected inspect(id: string) {
    this.deviceTrigger = rememberFocus();
    this.deviceId.set(id);
    afterNextRender(
      () => {
        const panel = this.element.nativeElement.querySelector<HTMLElement>('[data-device-detail]');
        panel?.scrollIntoView({ block: 'nearest' });
        panel?.querySelector<HTMLElement>('h4')?.focus({ preventScroll: true });
      },
      { injector: this.injector },
    );
  }
  protected closeDevice() {
    this.deviceId.set(null);
    afterNextRender(() => restoreFocus(this.deviceTrigger), { injector: this.injector });
  }
  protected deviceName(id: string) {
    return this.devices().find((d) => d.id === id)?.name || id;
  }
}
