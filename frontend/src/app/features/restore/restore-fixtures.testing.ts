import { BundleItem, BundleOperation, BundlePreview, RestoreAction } from './restore.model';

/** jsdom has no modal dialogs: open and close them as a browser would, minus the top layer. */
export function polyfillDialog(): void {
  const prototype = HTMLDialogElement.prototype as HTMLDialogElement & { __polyfilled?: boolean };
  if (prototype.__polyfilled) return;
  prototype.showModal = function (this: HTMLDialogElement) {
    this.setAttribute('open', '');
  };
  prototype.close = function (this: HTMLDialogElement) {
    if (!this.hasAttribute('open')) return;
    this.removeAttribute('open');
    this.dispatchEvent(new Event('close'));
  };
  prototype.__polyfilled = true;
}

export const ORGANIZATION = {
  id: 'org-1',
  name: 'TM-LAB',
  status: 'verified',
  service_token_set: true,
  service_token_last_four: 'ab12',
  discovered_privileges: ['admin', 'org'],
};

export function item(id: string, overrides: Partial<BundleItem> = {}): BundleItem {
  return {
    logical_object_id: id,
    scope: 'org',
    object_type: 'networktemplates',
    name: 'Campus access',
    site_mist_id: null,
    group: 'required',
    selected_by_default: true,
    selected: true,
    action: 'update',
    source_version_id: `v-${id}`,
    why: { kind: 'target' },
    notes: [],
    ...overrides,
  };
}

export function action(
  id: string,
  order: number,
  overrides: Partial<RestoreAction> = {},
): RestoreAction {
  return {
    logical_object_id: id,
    source_version_id: `v-${id}`,
    baseline_version_id: null,
    order,
    action: 'update',
    scope: 'org',
    object_type: 'networktemplates',
    object_name: 'Campus access',
    current_mist_id: `mist-${id}`,
    site_mist_id: null,
    configuration: {},
    depends_on: [],
    status: 'pending',
    resulting_mist_id: null,
    error: null,
    outcome_unknown: false,
    reason: 'restore',
    ...overrides,
  };
}

export function preview(overrides: Partial<BundlePreview> = {}): BundlePreview {
  return {
    target: 'obj-1',
    instant: '2026-12-01T07:30:59.999Z',
    groups: { required: [item('obj-1')], recommended: [], optional: [], not_restorable: [] },
    side_content: [],
    notes: [],
    actions: [action('obj-1', 1)],
    warnings: [],
    preflight_errors: [],
    secrets_needed: [],
    secrets_typed: [],
    approval_required: false,
    ...overrides,
  };
}

export function operation(id: string, overrides: Partial<BundleOperation> = {}): BundleOperation {
  return {
    id,
    mode: 'non_destructive',
    include_dependencies: true,
    requested_version_ids: [],
    baseline_snapshot_id: null,
    prepared_until: null,
    superseded_by: null,
    target_at: '2026-12-01T07:30:59.999Z',
    status: 'planned',
    actions: [action('obj-1', 1)],
    warnings: [],
    preflight_errors: [],
    credential_actor: null,
    started_at: null,
    completed_at: null,
    created_at: '2026-12-01T09:00:00Z',
    task_id: null,
    failure_action_order: null,
    approval: null,
    approval_required: false,
    compensation_available: false,
    bundle: {
      logical_object_id: 'obj-1',
      at: '2026-12-01T07:30:59.999Z',
      instant: '2026-12-01T07:30:59.999Z',
      include: [],
      exclude: [],
      items: [item('obj-1')],
      notes: [],
    },
    ...overrides,
  };
}
