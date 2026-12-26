//! Write targets for WAN edge configuration objects.
//!
//! Each write operation is paired with the read that produces the `before`
//! state its digest binds to. That pairing is the reason this module exists:
//! a change set whose `before` came from the wrong read binds its digest to
//! the wrong object's state, which is worse than no digest because the audit
//! record still says the change was digest-bound.

use crate::server::wan::WanObject;

/// Which write a change set performs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WriteVerb {
    /// Create a new object. Has no prior state.
    Create,
    /// Update an existing object.
    Update,
}

/// One write operation and the read that produces its `before` state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WriteTarget {
    /// Catalog operation ID for the write.
    pub write_operation_id: &'static str,
    /// Catalog operation ID for the read that produces `before`.
    ///
    /// For a create this is the read that would fetch the object once it
    /// exists; it is not called at plan time, because a create has no prior
    /// state.
    pub read_operation_id: &'static str,
    /// Path parameter name carrying the object's own identifier.
    pub id_path_name: &'static str,
    /// Whether this object's operations are `privileged_read`/privileged write.
    pub privileged: bool,
}

/// Resolve the write target for an object and verb.
pub(crate) fn write_target(object: WanObject, verb: WriteVerb) -> WriteTarget {
    match (object, verb) {
        (WanObject::Network, WriteVerb::Create) => WriteTarget {
            write_operation_id: "createOrgNetwork",
            read_operation_id: "getOrgNetwork",
            id_path_name: "network_id",
            privileged: false,
        },
        (WanObject::Network, WriteVerb::Update) => WriteTarget {
            write_operation_id: "updateOrgNetwork",
            read_operation_id: "getOrgNetwork",
            id_path_name: "network_id",
            privileged: false,
        },
        (WanObject::Service, WriteVerb::Create) => WriteTarget {
            write_operation_id: "createOrgService",
            read_operation_id: "getOrgService",
            id_path_name: "service_id",
            privileged: false,
        },
        (WanObject::Service, WriteVerb::Update) => WriteTarget {
            write_operation_id: "updateOrgService",
            read_operation_id: "getOrgService",
            id_path_name: "service_id",
            privileged: false,
        },
        (WanObject::ServicePolicy, WriteVerb::Create) => WriteTarget {
            write_operation_id: "createOrgServicePolicy",
            read_operation_id: "getOrgServicePolicy",
            id_path_name: "servicepolicy_id",
            privileged: false,
        },
        (WanObject::ServicePolicy, WriteVerb::Update) => WriteTarget {
            write_operation_id: "updateOrgServicePolicy",
            read_operation_id: "getOrgServicePolicy",
            id_path_name: "servicepolicy_id",
            privileged: false,
        },
        (WanObject::GatewayTemplate, WriteVerb::Create) => WriteTarget {
            write_operation_id: "createOrgGatewayTemplate",
            read_operation_id: "getOrgGatewayTemplate",
            id_path_name: "gatewaytemplate_id",
            privileged: true,
        },
        (WanObject::GatewayTemplate, WriteVerb::Update) => WriteTarget {
            write_operation_id: "updateOrgGatewayTemplate",
            read_operation_id: "getOrgGatewayTemplate",
            id_path_name: "gatewaytemplate_id",
            privileged: true,
        },
        (WanObject::DeviceProfile, WriteVerb::Create) => WriteTarget {
            write_operation_id: "createOrgDeviceProfile",
            read_operation_id: "getOrgDeviceProfile",
            id_path_name: "deviceprofile_id",
            privileged: true,
        },
        (WanObject::DeviceProfile, WriteVerb::Update) => WriteTarget {
            write_operation_id: "updateOrgDeviceProfile",
            read_operation_id: "getOrgDeviceProfile",
            id_path_name: "deviceprofile_id",
            privileged: true,
        },
    }
}

/// Why a patch was refused before a change set was created.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PatchError {
    /// The patch tried to set `mist_configured`.
    MistConfigured,
    /// The patch echoed back the redaction placeholder.
    RedactionPlaceholder,
}

/// The literal `mecmcp_redact` substitutes for a secret-bearing field.
///
/// `mecmcp-redact` (pinned via the `mecmcp-redact` dependency) does not
/// export this as a public constant as of the rev this crate depends on, so
/// it is duplicated here rather than imported. If `mecmcp-redact` starts
/// exporting its `PLACEHOLDER` constant, replace this literal with that.
pub(crate) const REDACTION_PLACEHOLDER: &str = "[REDACTED]";

/// Refuse any patch that echoes the redaction placeholder back, at any depth.
///
/// `plan_mist_change`'s `before`/`after` preview redacts secret-bearing
/// fields to `"[REDACTED]"` before the model ever sees them. If the model
/// copies that literal into a later patch, `merge_patch` would write it
/// straight to the device, permanently destroying the real secret with no
/// way for the approver to notice -- `before` and `after` both render as
/// `"[REDACTED]"` in the preview either way. Refusing the literal forces the
/// model to either omit the field (merge-patch preserves it unchanged) or
/// supply the real value.
///
/// The check is a substring match, not an equality match: some fields (for
/// example `additional_config_cmds`, a list of raw CLI lines) embed the
/// redacted value inside a larger string rather than replacing the whole
/// field, and an equality check would let those reach the write.
pub(crate) fn reject_redaction_placeholder(patch: &serde_json::Value) -> Result<(), PatchError> {
    if placeholder_paths(patch).is_empty() {
        Ok(())
    } else {
        Err(PatchError::RedactionPlaceholder)
    }
}

/// Slash-separated paths of every string that contains the placeholder.
pub(crate) fn placeholder_paths(value: &serde_json::Value) -> Vec<String> {
    fn walk(value: &serde_json::Value, path: String, found: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text) if text.contains(REDACTION_PLACEHOLDER) => {
                found.push(path);
            }
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    walk(value, format!("{path}/{key}"), found);
                }
            }
            serde_json::Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    walk(value, format!("{path}/{index}"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(value, String::new(), &mut found);
    found
}

/// Refuse any patch that touches `mist_configured`, at any depth.
///
/// That field decides whether Mist owns a device's configuration, so changing
/// it decides who may configure the device at all — a different kind of act
/// from changing what a configuration says, and one with fleet-wide reach. It
/// spans two capabilities (`update` and `create`), so no capability-based gate
/// can contain it; refusing the field is the only control that holds. The
/// refusal happens before a change set exists so approval cannot override it.
pub(crate) fn reject_config_authority(patch: &serde_json::Value) -> Result<(), PatchError> {
    match patch {
        serde_json::Value::Object(map) => {
            if map.contains_key("mist_configured") {
                return Err(PatchError::MistConfigured);
            }
            for value in map.values() {
                reject_config_authority(value)?;
            }
            Ok(())
        }
        serde_json::Value::Array(values) => {
            for value in values {
                reject_config_authority(value)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Apply a JSON merge-patch to the object read from Mist.
///
/// All five objects update via `PUT`, which replaces the whole object, so a
/// caller sending only the field it wants changed would silently drop every
/// other field. Merging onto the `before` state removes that hazard. Two
/// behaviours must be documented wherever this is exposed: **arrays replace
/// wholesale** (there is no element-wise edit), and **`null` deletes a field**
/// rather than setting it to null.
pub(crate) fn merge_patch(
    before: &serde_json::Value,
    patch: &serde_json::Value,
) -> serde_json::Value {
    let serde_json::Value::Object(patch_map) = patch else {
        return patch.clone();
    };
    let mut merged = match before {
        serde_json::Value::Object(before_map) => before_map.clone(),
        _ => serde_json::Map::new(),
    };
    for (key, value) in patch_map {
        if value.is_null() {
            merged.remove(key);
        } else if let Some(existing) = merged.get(key) {
            merged.insert(key.clone(), merge_patch(existing, value));
        } else {
            merged.insert(key.clone(), value.clone());
        }
    }
    serde_json::Value::Object(merged)
}

/// Paths where the object read back after a write differs from the plan.
///
/// Empty means the write landed. Fields Mist added are allowed, and
/// `modified_time` is ignored, because Mist sets it on every write. A field the
/// plan removed must be gone.
pub(crate) fn unlanded_paths(
    before: &serde_json::Value,
    after: &serde_json::Value,
    read_back: &serde_json::Value,
) -> Vec<String> {
    fn walk(
        before: Option<&serde_json::Value>,
        after: &serde_json::Value,
        read_back: &serde_json::Value,
        path: &str,
        found: &mut Vec<String>,
    ) {
        let (Some(after_map), Some(read_map)) = (after.as_object(), read_back.as_object()) else {
            if after != read_back {
                found.push(path.to_owned());
            }
            return;
        };
        let before_map = before.and_then(serde_json::Value::as_object);
        for (key, value) in after_map {
            let field = format!("{path}/{key}");
            if field == "/modified_time" {
                continue;
            }
            match read_map.get(key) {
                Some(read) => walk(
                    before_map.and_then(|map| map.get(key)),
                    value,
                    read,
                    &field,
                    found,
                ),
                None => found.push(field),
            }
        }
        for key in before_map.into_iter().flat_map(serde_json::Map::keys) {
            if !after_map.contains_key(key) && read_map.contains_key(key) {
                found.push(format!("{path}/{key}"));
            }
        }
    }
    let mut found = Vec::new();
    walk(Some(before), after, read_back, "", &mut found);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn update_targets_pair_each_write_with_its_own_read() {
        let network = write_target(WanObject::Network, WriteVerb::Update);
        assert_eq!(network.write_operation_id, "updateOrgNetwork");
        assert_eq!(network.read_operation_id, "getOrgNetwork");
        assert_eq!(network.id_path_name, "network_id");
        assert!(!network.privileged);

        let service = write_target(WanObject::Service, WriteVerb::Update);
        assert_eq!(service.write_operation_id, "updateOrgService");
        assert_eq!(service.read_operation_id, "getOrgService");
        assert_eq!(service.id_path_name, "service_id");
        assert!(!service.privileged);

        let service_policy = write_target(WanObject::ServicePolicy, WriteVerb::Update);
        assert_eq!(service_policy.write_operation_id, "updateOrgServicePolicy");
        assert_eq!(service_policy.read_operation_id, "getOrgServicePolicy");
        assert_eq!(service_policy.id_path_name, "servicepolicy_id");
        assert!(!service_policy.privileged);

        let template = write_target(WanObject::GatewayTemplate, WriteVerb::Update);
        assert_eq!(template.write_operation_id, "updateOrgGatewayTemplate");
        assert_eq!(template.read_operation_id, "getOrgGatewayTemplate");
        assert_eq!(template.id_path_name, "gatewaytemplate_id");
        assert!(template.privileged);

        let profile = write_target(WanObject::DeviceProfile, WriteVerb::Update);
        assert_eq!(profile.write_operation_id, "updateOrgDeviceProfile");
        assert_eq!(profile.read_operation_id, "getOrgDeviceProfile");
        assert_eq!(profile.id_path_name, "deviceprofile_id");
        assert!(profile.privileged);
    }

    #[test]
    fn create_targets_use_the_collection_endpoint() {
        let service = write_target(WanObject::Service, WriteVerb::Create);
        assert_eq!(service.write_operation_id, "createOrgService");
        assert_eq!(service.read_operation_id, "getOrgService");

        let profile = write_target(WanObject::DeviceProfile, WriteVerb::Create);
        assert_eq!(profile.write_operation_id, "createOrgDeviceProfile");
        assert!(profile.privileged);
    }

    #[test]
    fn every_object_and_verb_resolves() {
        for object in [
            WanObject::Network,
            WanObject::Service,
            WanObject::ServicePolicy,
            WanObject::GatewayTemplate,
            WanObject::DeviceProfile,
        ] {
            for verb in [WriteVerb::Create, WriteVerb::Update] {
                let target = write_target(object, verb);
                assert!(target.write_operation_id.starts_with(match verb {
                    WriteVerb::Create => "create",
                    WriteVerb::Update => "update",
                }));
                assert!(target.read_operation_id.starts_with("get"));
            }
        }
    }

    #[test]
    fn merge_preserves_unspecified_fields() {
        let before = json!({"name": "branch", "vlan_id": 10, "subnet": "10.0.0.0/24"});
        let patch = json!({"vlan_id": 20});
        assert_eq!(
            merge_patch(&before, &patch),
            json!({"name": "branch", "vlan_id": 20, "subnet": "10.0.0.0/24"})
        );
    }

    #[test]
    fn unlanded_paths_reports_only_what_differs_from_the_plan() {
        let before = json!({"name": "a", "note": "x", "ip": {"mode": "dhcp", "mtu": 1500}, "modified_time": 1});
        let after = json!({"name": "b", "ip": {"mode": "static"}, "modified_time": 1});

        let landed = json!({"id": "1", "name": "b", "ip": {"mode": "static", "vrf": "x"}, "modified_time": 2});
        assert!(unlanded_paths(&before, &after, &landed).is_empty());

        assert_eq!(
            unlanded_paths(&before, &after, &before),
            ["/name", "/ip/mode", "/ip/mtu", "/note"]
        );
        assert_eq!(
            unlanded_paths(&before, &after, &json!({"name": "b"})),
            ["/ip"]
        );
        // Only Mist's own top-level stamp is ignored.
        let nested = json!({"ip": {"modified_time": 1}});
        assert_eq!(
            unlanded_paths(&json!(null), &nested, &json!({"ip": {"modified_time": 2}})),
            ["/ip/modified_time"]
        );
    }

    #[test]
    fn merge_replaces_arrays_wholesale() {
        let before = json!({"servers": ["a", "b", "c"]});
        let patch = json!({"servers": ["z"]});
        assert_eq!(merge_patch(&before, &patch), json!({"servers": ["z"]}));
    }

    #[test]
    fn merge_deletes_on_null() {
        let before = json!({"name": "branch", "note": "temporary"});
        let patch = json!({"note": null});
        assert_eq!(merge_patch(&before, &patch), json!({"name": "branch"}));
    }

    #[test]
    fn merge_recurses_into_nested_objects() {
        let before = json!({"dhcpd": {"enabled": true, "lease": 3600}});
        let patch = json!({"dhcpd": {"lease": 7200}});
        assert_eq!(
            merge_patch(&before, &patch),
            json!({"dhcpd": {"enabled": true, "lease": 7200}})
        );
    }

    #[test]
    fn config_authority_is_refused_at_any_depth() {
        assert_eq!(
            reject_config_authority(&json!({"mist_configured": true})),
            Err(PatchError::MistConfigured)
        );
        assert_eq!(
            reject_config_authority(&json!({"switch": {"mist_configured": false}})),
            Err(PatchError::MistConfigured)
        );
        assert_eq!(
            reject_config_authority(&json!({"devices": [{"mist_configured": true}]})),
            Err(PatchError::MistConfigured)
        );
        assert_eq!(reject_config_authority(&json!({"name": "branch"})), Ok(()));
    }

    #[test]
    fn redaction_placeholder_is_refused_at_any_depth() {
        assert_eq!(
            reject_redaction_placeholder(&json!({"psk": "[REDACTED]"})),
            Err(PatchError::RedactionPlaceholder)
        );
        assert_eq!(
            reject_redaction_placeholder(&json!({
                "tunnel_configs": {"t1": {"provider": "zscaler-ipsec", "psk": "[REDACTED]"}}
            })),
            Err(PatchError::RedactionPlaceholder)
        );
        assert_eq!(
            reject_redaction_placeholder(&json!({
                "radius_config": {"auth_servers": [{"host": "10.0.0.1", "secret": "[REDACTED]"}]}
            })),
            Err(PatchError::RedactionPlaceholder)
        );
        assert_eq!(
            reject_redaction_placeholder(&json!({"name": "branch", "vlan_id": 20})),
            Ok(())
        );
        // The placeholder embedded mid-string (not just as the whole value)
        // must still be refused -- an equality check would miss this.
        assert_eq!(
            reject_redaction_placeholder(&json!({"note": "field is [REDACTED] upstream"})),
            Err(PatchError::RedactionPlaceholder)
        );
        // The repro from review: a CLI line in additional_config_cmds that
        // echoes the placeholder mid-line, rather than as the whole value.
        assert_eq!(
            reject_redaction_placeholder(&json!({
                "additional_config_cmds": ["set system radius-server 10.0.0.1 secret [REDACTED]"]
            })),
            Err(PatchError::RedactionPlaceholder)
        );
    }
}
