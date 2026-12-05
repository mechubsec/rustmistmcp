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

/// The lines `patch` sets in `additional_config_cmds`, or none when the key is
/// absent or null (merge-patch delete).
pub(crate) fn patched_commands(patch: &serde_json::Value) -> Vec<String> {
    patch
        .get("additional_config_cmds")
        .and_then(serde_json::Value::as_array)
        .map(|lines| {
            lines
                .iter()
                .filter_map(|line| line.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Checks `commands` against the catalog for each distinct family and train in
/// `targets`. Loads only those families (the catalog decodes lazily). Blocking
/// and CPU-bound on first use: call from `spawn_blocking`.
pub(crate) fn validate(catalog: &Catalog, commands: &[String], targets: &[Target]) -> Validation {
    let mut outcome = Validation::default();
    if commands.is_empty() {
        return outcome;
    }
    let mut resolutions: Vec<(Family, Train, Resolution)> = Vec::new();
    let mut unresolved = 0_usize;
    for target in targets {
        let Some(resolution) = catalog.resolve_config_for(&target.model, &target.version) else {
            unresolved += 1;
            continue;
        };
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
        let exact = resolution.warning.is_none();
        let note = format!("not in the {family} {train} Junos catalog: {described}");
        // Reject only when the answer is unambiguous: one family and train
        // across every target, an exact resolution, and a `set` line (not a
        // delete, whose absence is harmless).
        if single && unresolved == 0 && strict && exact {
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
/// and `version`). A row without both is skipped.
pub(crate) fn targets_from_search(body: &serde_json::Value) -> Vec<Target> {
    let seen: BTreeSet<(String, String)> = body
        .get("results")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    Some((
                        row.get("model")?.as_str()?.to_owned(),
                        row.get("version")?.as_str()?.to_owned(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    seen.into_iter()
        .map(|(model, version)| Target { model, version })
        .collect()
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
        );
        assert!(
            good.rejection.is_none() && good.warnings.is_empty(),
            "{good:?}"
        );
        let bad = validate(
            catalog,
            &lines(&["set system hostnme lab1"]),
            &[srx("23.4R2-S3.9")],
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
        );
        assert!(outcome.rejection.is_none(), "{outcome:?}");
        assert!(!outcome.warnings.is_empty());
    }

    #[test]
    fn no_junos_gateway_warns_not_validated() {
        let catalog = Catalog::embedded();
        let ssr = Target {
            model: "SSR120".to_owned(),
            version: "6.3.0".to_owned(),
        };
        let outcome = validate(catalog, &lines(&["set system hostnme x"]), &[ssr]);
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
        let patch = serde_json::json!({"additional_config_cmds": ["set a b", 3]});
        assert_eq!(patched_commands(&patch), vec!["set a b".to_owned()]);
        assert!(patched_commands(&serde_json::json!({"additional_config_cmds": null})).is_empty());
        let body = serde_json::json!({"results": [
            {"model": "SRX320", "version": "23.4R2"}, {"model": "SRX320", "version": "23.4R2"}, {"model": "x"}]});
        assert_eq!(targets_from_search(&body).len(), 1);
    }
}
