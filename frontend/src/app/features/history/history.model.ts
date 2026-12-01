export interface ConfigurationObject {
  id: string;
  scope: 'org' | 'site';
  object_type: string;
  current_mist_id: string;
  site_mist_id: string | null;
  name: string;
  is_deleted: boolean;
  current_version: number;
  updated_at: string;
}

export interface ConfigurationObjectList {
  items: ConfigurationObject[];
  total: number;
}

export type ConfigurationEvent = 'initial' | 'created' | 'updated' | 'deleted' | 'restored';

export interface ConfigurationVersion {
  id: string;
  version: number;
  event: ConfigurationEvent;
  configuration: Record<string, unknown>;
  changed_fields: string[];
  is_deleted: boolean;
  observed_at: string;
  actor: string | null;
  audit_id: string | null;
}

export interface ConfigurationVersionList {
  items: ConfigurationVersion[];
  total: number;
}

/** Query shape for the paged object list. Every field is optional. */
export interface ObjectQuery {
  sort?: 'updated_at' | 'name' | 'object_type' | 'site_mist_id' | 'current_version';
  direction?: 'asc' | 'desc';
  scope?: 'org' | 'site';
  objectType?: string;
  siteId?: string;
  includeDeleted?: boolean;
  /** Free text matched against an object's name or type, server-side. */
  q?: string;
  skip?: number;
  limit?: number;
}

export interface ObjectFacets {
  types: { id: string; name: string; count: number }[];
  sites: { id: string; name: string; count: number }[];
}
