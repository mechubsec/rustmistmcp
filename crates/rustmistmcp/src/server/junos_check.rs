//! Junos catalog validation of `additional_config_cmds` (issue #238).
//!
//! A gateway template or device profile can carry raw Junos `set`/`delete`
//! lines. This checks the lines a patch adds against the embedded Junos API
//! catalog for the models and releases of the org's gateways, so the approver
//! sees unknown paths in the plan. Mist exposes no template-to-device
//! mapping, so the targets are every gateway in the org; that is a superset of
//! the real targets, which keeps the one rejecting case sound.

use std::collections::BTreeSet;

use junos_catalog::{Catalog, ConfigPayload, Family, Resolution, Train, unknown_config_paths};

/// A gateway's reported hardware model and Junos release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub model: String,
    pub version: String,
}

/// Outcome of checking a patch's CLI lines.
#[derive(Debug, Default)]
pub(crate) struct Validation {
    /// Set when every target resolved to one family and train and a path is
    /// unknown there: the plan must be refused.
    pub rejection: Option<String>,
    /// Unknown paths on mixed targets, or notes that nothing could be checked.
    pub warnings: Vec<String>,
}

/// The lines `patch` sets in `additional_config_cmds`, top level and inside
/// `gateway_matching.rules[]`; none when absent or null (merge-patch delete).
pub(crate) fn patched_commands(patch: &serde_json::Value) -> Vec<String> {
    let rules = patch
        .pointer("/gateway_matching/rules")
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    std::iter::once(patch)
        .chain(rules)
        .filter_map(|holder| holder.get("additional_config_cmds")?.as_array())
        .flatten()
        .filter_map(|line| line.as_str().map(str::to_owned))
        .collect()
}

/// Whether a merged object targets gateways: a device profile of another type
/// (switch, ap) carries lines for other catalogs. A missing type is a gateway.
pub(crate) fn is_gateway_object(after: &serde_json::Value) -> bool {
    after
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_none_or(|kind| kind == "gateway")
}

/// Checks `commands` against the catalog for each distinct family and train in
/// `targets`. `complete` is false when the gateway list may be partial, which
/// rules out rejection. Loads only those families (the catalog decodes lazily). Blocking
/// and CPU-bound on first use: call from `spawn_blocking`.
pub(crate) fn validate(
    catalog: &Catalog,
    commands: &[String],
    targets: &[Target],
    complete: bool,
) -> Validation {
    let mut outcome = Validation::default();
    if commands.is_empty() {
        return outcome;
    }
    let mut resolutions: Vec<(Family, Train, Resolution)> = Vec::new();
    let mut unresolved = 0_usize;
    let mut any_inexact = false;
    for target in targets {
        let Some(resolution) = catalog.resolve_config_for(&target.model, &target.version) else {
            unresolved += 1;
            continue;
        };
        any_inexact |= resolution.warning.is_some();
        let key = (resolution.family, resolution.requested);
        if !resolutions
            .iter()
            .any(|(family, train, _)| (*family, *train) == key)
        {
            resolutions.push((key.0, key.1, resolution));
        }
    }
    if unresolved > 0 {
        outcome.warnings.push(format!(
            "{unresolved} gateway(s) are not covered by the Junos catalog (non-Junos model or release below 23.1) and were not checked"
        ));
    }
    if resolutions.is_empty() {
        outcome.warnings.push(
            "additional_config_cmds was not validated: no Junos gateway found to check against"
                .to_owned(),
        );
        return outcome;
    }
    let payload = ConfigPayload::Set(commands.join("\n"));
    let single = resolutions.len() == 1;
    for (family, train, resolution) in &resolutions {
        let unknown = unknown_config_paths(catalog, resolution, &payload);
        if unknown.is_empty() {
            continue;
        }
        let described = unknown
            .iter()
            .map(|path| {
                if path.nearest.is_empty() {
                    format!("`{}`", path.line)
                } else {
                    format!("`{}` (nearest: {})", path.line, path.nearest.join(", "))
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        let strict = unknown.iter().any(|path| path.strict);
        let note = format!("not in the {family} {train} Junos catalog: {described}");
        // Reject only when the answer is unambiguous: one family and train
        // across a complete list of targets, only exact resolutions, and a `set` line (not a
        // delete, whose absence is harmless).
        if single && complete && unresolved == 0 && strict && !any_inexact {
            outcome.rejection = Some(format!("additional_config_cmds has paths {note}"));
            return outcome;
        }
        outcome
            .warnings
            .push(format!("additional_config_cmds paths {note}"));
    }
    outcome
}

/// The distinct targets in a `searchOrgDevices` body (`results[]` with `model`
/// and `version`) and whether the list is complete: false when a row lacks
/// either field or `total` exceeds the rows returned.
pub(crate) fn targets_from_search(body: &serde_json::Value) -> (Vec<Target>, bool) {
    let rows = body
        .get("results")
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let seen: BTreeSet<(String, String)> = rows
        .iter()
        .filter_map(|row| {
            Some((
                row.get("model")?.as_str()?.to_owned(),
                row.get("version")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    let rows_ok = rows.iter().all(|row| {
        row.get("model").is_some_and(serde_json::Value::is_string)
            && row.get("version").is_some_and(serde_json::Value::is_string)
    });
    let total_ok = body
        .get("total")
        .and_then(serde_json::Value::as_u64)
        .is_none_or(|total| total <= rows.len() as u64);
    let targets = seen
        .into_iter()
        .map(|(model, version)| Target { model, version })
        .collect();
    (targets, rows_ok && total_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn srx(version: &str) -> Target {
        Target {
            model: "SRX320".to_owned(),
            version: version.to_owned(),
        }
    }

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|line| (*line).to_owned()).collect()
    }

    #[test]
    fn known_path_passes_and_invented_path_is_rejected_with_suggestion() {
        let catalog = Catalog::embedded();
        let good = validate(
            catalog,
            &lines(&["set system host-name lab1"]),
            &[srx("23.4R2-S3.9")],
            true,
        );
        assert!(
            good.rejection.is_none() && good.warnings.is_empty(),
            "{good:?}"
        );
        let bad = validate(
            catalog,
            &lines(&["set system hostnme lab1"]),
            &[srx("23.4R2-S3.9")],
            true,
        );
        let message = bad.rejection.expect("rejected");
        assert!(
            message.contains("hostnme") && message.contains("nearest"),
            "{message}"
        );
    }

    #[test]
    fn mixed_trains_only_warn() {
        let catalog = Catalog::embedded();
        let outcome = validate(
            catalog,
            &lines(&["set system hostnme lab1"]),
            &[srx("23.4R2-S3.9"), srx("24.4R1.9")],
            true,
        );
        assert!(outcome.rejection.is_none(), "{outcome:?}");
        assert!(!outcome.warnings.is_empty());
    }

    #[test]
    fn incomplete_gateway_list_only_warns() {
        let catalog = Catalog::embedded();
        let outcome = validate(
            catalog,
            &lines(&["set system hostnme lab1"]),
            &[srx("23.4R2-S3.9")],
            false,
        );
        assert!(
            outcome.rejection.is_none() && !outcome.warnings.is_empty(),
            "{outcome:?}"
        );
    }

    #[test]
    fn no_junos_gateway_warns_not_validated() {
        let catalog = Catalog::embedded();
        let ssr = Target {
            model: "SSR120".to_owned(),
            version: "6.3.0".to_owned(),
        };
        let outcome = validate(catalog, &lines(&["set system hostnme x"]), &[ssr], true);
        assert!(outcome.rejection.is_none());
        assert!(
            outcome
                .warnings
                .iter()
                .any(|warning| warning.contains("not validated"))
        );
    }

    #[test]
    fn patch_extraction_and_search_parsing() {
        let patch = serde_json::json!({"additional_config_cmds": ["set a b", 3],
            "gateway_matching": {"rules": [{"additional_config_cmds": ["set c d"]}, {}]}});
        assert_eq!(
            patched_commands(&patch),
            vec!["set a b".to_owned(), "set c d".to_owned()]
        );
        assert!(!is_gateway_object(&serde_json::json!({"type": "switch"})));
        assert!(is_gateway_object(&serde_json::json!({"name": "x"})));
        let (_, complete) = targets_from_search(
            &serde_json::json!({"results": [{"model": null, "version": "23.4R2"}]}),
        );
        assert!(!complete);
        assert!(patched_commands(&serde_json::json!({"additional_config_cmds": null})).is_empty());
        let body = serde_json::json!({"results": [
            {"model": "SRX320", "version": "23.4R2"}, {"model": "SRX320", "version": "23.4R2"}, {"model": "x"}]});
        let (targets, complete) = targets_from_search(&body);
        assert_eq!(targets.len(), 1);
        assert!(!complete, "row without version");
    }
}
