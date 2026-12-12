import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import { ChangedObject } from '../../core/change-group.model';
import { OrganizationContextService } from '../../core/organization-context.service';
import { RawConfigurationDiff } from '../history/diff.model';
import { DiffService } from '../history/diff.service';
import { typeLabel } from '../../shared/change-impact';
import { JsonDiffView } from '../../shared/json-diff-view';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { ExplainChange } from '../../shared/explain-change';

@Component({
  selector: 'app-change-configuration',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [JsonDiffView, SkeletonLines, ExplainChange],
  template: `
    @if (objects().length) {
      @if (objects().length > 1) {
        <label class="field object-picker">
          Object
          <select class="input"
            [value]="selected()?.logical_object_id"
            (change)="chosen.set($any($event.target).value)"
          >
            @for (object of objects(); track object.logical_object_id) {
              <option [value]="object.logical_object_id">
                {{ object.object_name }} · {{ object.object_type }}
              </option>
            }
          </select>
        </label>
      }
      @if (selected(); as object) {
        <div class="row between diff-intro">
          <span>
            <strong>{{ object.object_name }}</strong>
            <span class="muted">
              · {{ typeLabel(object.object_type) }} · {{ object.event }} ·
              {{ version(object.before_version) }} →
              {{ version(object.after_version) }}
            </span>
          </span>
          <button class="linkbtn" type="button" (click)="compare.emit(object)">
            Full comparison
          </button>
        </div>
        @if (busy()) {
          <div role="status" aria-label="Loading the values before and after">
            <app-skeleton-lines [lines]="8" />
          </div>
        } @else if (error()) {
          <div class="notice bad" role="alert">
            {{ error() }}
            <button class="btn sm" type="button" (click)="retry.update(increment)">
              Try again
            </button>
          </div>
        } @else if (diff(); as comparison) {
          @if (organizationId(); as org) {
            <app-explain-change
              [organizationId]="org"
              [fromVersionId]="object.before_version_id!"
              [toVersionId]="object.after_version_id!"
            />
          }
          <app-json-diff-view
            [before]="comparison.before"
            [after]="comparison.after"
            [beforeLabel]="version(object.before_version)"
            [afterLabel]="version(object.after_version)"
          />
        } @else {
          <p class="muted">
            {{
              object.before_version_id
                ? 'No version after the change was captured, so the values cannot be compared.'
                : 'No version before the change was captured, so earlier values are unknown.'
            }}
          </p>
          @if (object.changed_fields.length) {
            <div class="row field-tags">
              @for (field of object.changed_fields; track field) {
                <code class="pill plain">{{ field }}</code>
              }
            </div>
          }
        }
      }
    } @else {
      <p class="muted">The audit was received, but no configuration version is linked to it yet.</p>
    }
  `,
  styleUrl: './change-configuration.scss',
})
export class ChangeConfiguration {
  readonly objects = input.required<ChangedObject[]>();
  readonly compare = output<ChangedObject>();
  private readonly orgs = inject(OrganizationContextService);
  private readonly api = inject(DiffService);
  protected readonly organizationId = computed(() => this.orgs.selected()?.id ?? null);
  protected readonly chosen = signal('');
  protected readonly diff = signal<RawConfigurationDiff | null>(null);
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly retry = signal(0);
  protected readonly increment = (n: number) => n + 1;
  protected readonly selected = computed<ChangedObject | undefined>(
    () => this.objects().find((o) => o.logical_object_id === this.chosen()) ?? this.objects()[0],
  );
  protected readonly version = (value: number | null) =>
    value === null ? 'not captured' : `Version ${value}`;
  protected readonly typeLabel = typeLabel;
  constructor() {
    effect((cleanup) => {
      const org = this.orgs.selected()?.id,
        object = this.selected();
      this.retry();
      let active = true;
      cleanup(() => {
        active = false;
      });
      this.diff.set(null);
      this.error.set('');
      this.busy.set(false);
      if (!org || !object?.before_version_id || !object.after_version_id) return;
      this.busy.set(true);
      void this.api.raw(org, object.before_version_id, object.after_version_id).then(
        (diff) => {
          if (active) {
            this.diff.set(diff);
            this.busy.set(false);
          }
        },
        () => {
          if (active) {
            this.error.set('Configuration values could not be loaded.');
            this.busy.set(false);
          }
        },
      );
    });
  }
}
