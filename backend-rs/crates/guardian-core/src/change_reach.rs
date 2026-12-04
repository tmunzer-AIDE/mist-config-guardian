//! Which sites an organization-level change reaches, read from the organization's current configuration.
//!
//! A site-level object names its site, and the devices that apply a change name theirs in their events. An
//! organization object names neither: a gateway template reaches the sites assigned to it, a service the gateway
//! templates whose policies use it and so the sites of those, a WLAN the sites its template applies to. Without that
//! walk such a change reaches no site, and the outage detection never looks at it.
//!
//! The walk follows the references every stored version records (the Mist ids its configuration holds) from the
//! changed object back to what holds it, until it meets a site: a site itself, a site-level object, a WLAN template's
//! `applies`, a NAC rule's matching sites or a Mist Edge's site. Services, networks and VPNs are referenced by name
//! rather than id, so for those the first step looks for their name instead.
//!
//! An object that applies to the whole organization reaches every site, which can be many; [`rank`] keeps the sites
//! with the most devices of the families the change reaches, and drops the sites with none, which have nothing to
//! measure.

use crate::change_scope::Family;
use bson::{Bson, Document};
use std::collections::{BTreeMap, BTreeSet};

/// How many links the walk follows from the changed object, such as service, gateway template, site.
pub const MAX_DEPTH: usize = 4;

/// Object types other objects refer to by name rather than by id.
const BY_NAME: &[&str] = &["networks", "services", "vpns"];

/// One object of the organization's current configuration.
#[derive(Debug, Clone, Copy)]
pub struct Holder<'a> {
    /// The registry key, such as `gatewaytemplates`.
    pub object_type: &'a str,
    pub mist_id: &'a str,
    /// The site of a site-level object.
    pub site_id: Option<&'a str>,
    /// The Mist ids its configuration refers to.
    pub references: &'a [String],
    pub configuration: &'a Document,
}

/// The changed organization object, with its configuration on each side as stored.
#[derive(Debug, Clone, Copy)]
pub struct Changed<'a> {
    pub object_type: &'a str,
    pub mist_id: &'a str,
    pub name: &'a str,
    pub before: Option<&'a Document>,
    pub after: Option<&'a Document>,
}

impl Changed<'_> {
    fn sides(&self) -> impl Iterator<Item = &Document> {
        [self.before, self.after].into_iter().flatten()
    }
}

fn is_org_site(holder: &Holder<'_>) -> bool {
    holder.object_type == "sites" && holder.site_id.is_none()
}

fn strings<'a>(document: &'a Document, path: &[&str]) -> Vec<&'a str> {
    let Some((last, parents)) = path.split_last() else {
        return Vec::new();
    };
    let mut current = document;
    for key in parents {
        match current.get_document(key) {
            Ok(next) => current = next,
            Err(_) => return Vec::new(),
        }
    }
    match current.get(last) {
        Some(Bson::String(one)) if !one.is_empty() => vec![one.as_str()],
        Some(Bson::Array(many)) => many
            .iter()
            .filter_map(Bson::as_str)
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// The organization's sites and what each holds, built once for every change of a sweep.
pub struct Inventory<'a> {
    holders: &'a [Holder<'a>],
    sites: BTreeSet<&'a str>,
}

impl<'a> Inventory<'a> {
    pub fn new(holders: &'a [Holder<'a>]) -> Self {
        let sites = holders
            .iter()
            .filter(|h| is_org_site(h))
            .map(|h| h.mist_id)
            .collect();
        Self { holders, sites }
    }

    /// The sites that list this site group.
    fn sites_in_group(&self, group: &str) -> BTreeSet<&'a str> {
        self.holders
            .iter()
            .filter(|h| is_org_site(h) && h.references.iter().any(|r| r == group))
            .map(|h| h.mist_id)
            .collect()
    }

    fn sites_named(&self, sites: &[&str], groups: &[&str]) -> BTreeSet<&'a str> {
        let mut found: BTreeSet<&'a str> = self
            .sites
            .iter()
            .copied()
            .filter(|s| sites.contains(s))
            .collect();
        for group in groups {
            found.extend(self.sites_in_group(group));
        }
        found
    }

    /// The sites a WLAN template applies to: the whole organization or the listed sites and site groups, less its
    /// exceptions.
    fn applies(&self, template: &Document) -> BTreeSet<&'a str> {
        let mut found = if strings(template, &["applies", "org_id"]).is_empty() {
            self.sites_named(
                &strings(template, &["applies", "site_ids"]),
                &strings(template, &["applies", "sitegroup_ids"]),
            )
        } else {
            self.sites.clone()
        };
        let except = self.sites_named(
            &strings(template, &["exceptions", "site_ids"]),
            &strings(template, &["exceptions", "sitegroup_ids"]),
        );
        found.retain(|s| !except.contains(s));
        found
    }

    /// The sites a NAC rule matches: those it names, else every site.
    fn nac_sites(&self, rule: &Document) -> BTreeSet<&'a str> {
        let sites = strings(rule, &["matching", "site_ids"]);
        let groups = strings(rule, &["matching", "sitegroup_ids"]);
        if sites.is_empty() && groups.is_empty() {
            self.sites.clone()
        } else {
            self.sites_named(&sites, &groups)
        }
    }

    /// The sites an object places its configuration at directly, if it is one that does.
    fn placed<'d>(
        &self,
        object_type: &str,
        mist_id: &'d str,
        site_id: Option<&'d str>,
        configuration: &Document,
    ) -> Option<BTreeSet<&'d str>>
    where
        'a: 'd,
    {
        if let Some(site) = site_id {
            return Some(BTreeSet::from([site]));
        }
        let found: BTreeSet<&'d str> = match object_type {
            "sites" => BTreeSet::from([mist_id]),
            "templates" => self.applies(configuration),
            "nacrules" => self.nac_sites(configuration),
            "mxedges" => self.sites_named(&strings(configuration, &["site_id"]), &[]),
            _ => return None,
        };
        Some(found)
    }

    /// Whether a holder's configuration uses this name: as a string value or as a key, at any depth.
    fn names(value: &Bson, name: &str) -> bool {
        match value {
            Bson::String(s) => s == name,
            Bson::Array(items) => items.iter().any(|v| Self::names(v, name)),
            Bson::Document(d) => d.iter().any(|(k, v)| k == name || Self::names(v, name)),
            _ => false,
        }
    }

    /// The sites the change reaches.
    pub fn reach(&self, changed: &Changed<'_>) -> BTreeSet<String> {
        let mut found: BTreeSet<&str> = BTreeSet::new();
        // What the object itself names: a site, a template's sites, a NAC rule's, a Mist Edge's.
        for side in changed.sides() {
            if let Some(sites) = self.placed(changed.object_type, changed.mist_id, None, side) {
                found.extend(sites);
            }
        }
        // An organization WLAN or WxLAN rule goes where its template applies.
        if matches!(changed.object_type, "wlans" | "wxrules") {
            let templates: BTreeSet<&str> = changed
                .sides()
                .flat_map(|side| strings(side, &["template_id"]))
                .collect();
            for holder in self.holders {
                if holder.object_type == "templates" && templates.contains(holder.mist_id) {
                    found.extend(self.applies(holder.configuration));
                }
            }
        }
        // Then everything that holds it, and what holds those.
        let mut visited: BTreeSet<&str> = BTreeSet::from([changed.mist_id]);
        let mut frontier: BTreeSet<&str> = BTreeSet::from([changed.mist_id]);
        let by_name = BY_NAME.contains(&changed.object_type) && !changed.name.is_empty();
        for depth in 0..MAX_DEPTH {
            let mut next: BTreeSet<&str> = BTreeSet::new();
            for holder in self.holders {
                if visited.contains(holder.mist_id) {
                    continue;
                }
                let holds = holder
                    .references
                    .iter()
                    .any(|r| frontier.contains(r.as_str()))
                    || (depth == 0
                        && by_name
                        && holder
                            .configuration
                            .iter()
                            .any(|(k, v)| k != "name" && Self::names(v, changed.name)));
                if !holds {
                    continue;
                }
                match self.placed(
                    holder.object_type,
                    holder.mist_id,
                    holder.site_id,
                    holder.configuration,
                ) {
                    Some(sites) => found.extend(sites),
                    None => {
                        visited.insert(holder.mist_id);
                        next.insert(holder.mist_id);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        found
            .into_iter()
            .filter(|s| self.sites.contains(s))
            .map(str::to_string)
            .collect()
    }

    /// At most `limit` of these sites, those with the most devices of the reached families first; a site with none
    /// is dropped.
    pub fn rank(&self, sites: &BTreeSet<String>, families: &[Family], limit: usize) -> Vec<String> {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for holder in self.holders {
            let (Some(site), "devices") = (holder.site_id, holder.object_type) else {
                continue;
            };
            let family = match holder.configuration.get_str("type") {
                Ok("ap") => Family::Ap,
                Ok("switch") => Family::Switch,
                Ok("gateway") => Family::Gateway,
                _ => continue,
            };
            if families.contains(&family) && sites.contains(site) {
                *counts.entry(site).or_default() += 1;
            }
        }
        let mut ranked: Vec<(&str, usize)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        ranked
            .into_iter()
            .take(limit)
            .map(|(site, _)| site.to_string())
            .collect()
    }
}
