//! An update must write the object's stored secrets back unchanged.
//!
//! These drive plan, approve and apply against a stateful fake, because the
//! defect they pin sat between the read and the merge, where neither a redactor
//! test nor a merge test could see it.

use super::*;
use async_trait::async_trait;
use mecmcp_auth::{ActorType, ScopeSet};
use rustmistmcp_core::MistResponse;
use serde_json::{Value, json};
use std::sync::Mutex;

const ORG: &str = "11111111-1111-1111-1111-111111111111";
const TEMPLATE: &str = "33333333-3333-3333-3333-333333333333";
const PSK: &str = "fake-psk-stored-in-mist";

/// GET returns the object; an accepted write replaces it, stamps
/// `modified_time` as Mist does, and is recorded.
struct StatefulMist {
    object: Mutex<Value>,
    writes: Mutex<Vec<Value>>,
    /// Status and body answered to a write. Anything but 200 changes nothing.
    write_answer: Mutex<(u16, Value)>,
    /// Raised instead of answering a write.
    write_error: Mutex<Option<MistError>>,
    /// Every read after an accepted write fails.
    lose_read_back: Mutex<bool>,
    /// A field Mist silently keeps at its old value.
    ignores: Mutex<Option<&'static str>>,
}

#[async_trait]
impl MistClient for StatefulMist {
    async fn execute(&self, request: MistRequest) -> Result<MistResponse, MistError> {
        let mut object = self.object.lock().expect("fake Mist lock");
        if request.json.is_none()
            && *self.lose_read_back.lock().expect("fake Mist lock")
            && !self.writes.lock().expect("fake Mist lock").is_empty()
        {
            return Err(MistError::Service("read lost".to_owned()));
        }
        if let Some(mut body) = request.json {
            if let Some(error) = self.write_error.lock().expect("fake Mist lock").take() {
                return Err(error);
            }
            let (status, answer) = self.write_answer.lock().expect("fake Mist lock").clone();
            if status != 200 {
                return Ok(MistResponse {
                    operation_id: request.operation_id,
                    status,
                    body: MistResponseBody::Json(answer),
                    cursor: None,
                    page: None,
                });
            }
            self.writes
                .lock()
                .expect("fake Mist lock")
                .push(body.clone());
            if let Some(field) = *self.ignores.lock().expect("fake Mist lock") {
                body[field] = object[field].clone();
            }
            body["modified_time"] = json!(object["modified_time"].as_u64().unwrap_or(0) + 1);
            *object = body;
        }
        Ok(MistResponse {
            operation_id: request.operation_id,
            status: 200,
            body: MistResponseBody::Json(object.clone()),
            cursor: None,
            page: None,
        })
    }
}

fn template() -> Value {
    json!({
        "name": "branch",
        "tunnel_configs": {"t1": {"provider": "custom-ipsec", "psk": PSK}},
        "additional_config_cmds": ["set snmp community fake-community-1 authorization read-only"],
        "modified_time": 1_700_000_000,
    })
}

fn setup(object: Value) -> (MistHandler, Arc<StatefulMist>) {
    let mist = Arc::new(StatefulMist {
        object: Mutex::new(object),
        writes: Mutex::default(),
        write_answer: Mutex::new((200, Value::Null)),
        write_error: Mutex::default(),
        lose_read_back: Mutex::default(),
        ignores: Mutex::default(),
    });
    let handler = MistHandler::with_client(
        "https://api.mist.com/",
        vec![ORG.to_owned()],
        BTreeMap::new(),
        mist.clone(),
    )
    .expect("handler");
    (handler, mist)
}

fn caller(name: &str, actor_type: ActorType) -> rmcp::model::Extensions {
    let context = CallerCtx {
        oauth: None,
        verified_proposer: None,
        request_id: uuid::Uuid::new_v4(),
        token_name: name.to_owned(),
        token_created_at: None,
        token_expires_at: None,
        devices: ScopeSet::Allowlist(vec![format!("org/{ORG}")]),
        tools: ScopeSet::Allowlist(
            [
                "plan_mist_change",
                "approve_mist_change_set",
                "apply_mist_change_set",
                "get_mist_change_set",
            ]
            .map(str::to_owned)
            .to_vec(),
        ),
        grant: Some(MistGrant {
            allowed_operations: vec!["getOrgGatewayTemplate".to_owned()],
            actions: vec![MistCapability::PrivilegedRead],
            subjects: vec![MistTarget::org(ORG).expect("target")],
        }),
        provider: None,
        provider_tier: None,
        on_behalf_of: None,
        actor_type,
        client_name: None,
        model_id: None,
        session_id: None,
        oidc_subject: None,
        verified_approver: None,
    };
    let (mut parts, _) = http::Request::new(()).into_parts();
    parts.extensions.insert(context);
    let mut extensions = rmcp::model::Extensions::new();
    extensions.insert(parts);
    extensions
}

fn planner() -> rmcp::model::Extensions {
    caller("planner", ActorType::Agent)
}

fn text(result: &CallToolResult) -> &str {
    &result.content[0].as_text().expect("text result").text
}

async fn plan(handler: &MistHandler, patch: Value) -> CallToolResult {
    handler
        .plan_mist_change(
            Parameters(PlanChangeArgs {
                object: WanObjectArg::GatewayTemplate,
                verb: WriteVerbArg::Update,
                org_id: ORG.to_owned(),
                object_id: Some(TEMPLATE.to_owned()),
                patch,
            }),
            planner(),
        )
        .await
        .expect("plan call")
}

async fn approve(handler: &MistHandler, change_set_id: &str, plan_digest: &str) {
    let approved = handler
        .approve_mist_change_set(
            Parameters(ApproveChangeSetArgs {
                change_set_id: change_set_id.to_owned(),
                plan_digest: plan_digest.to_owned(),
                object: WanObjectArg::GatewayTemplate,
                object_id: Some(TEMPLATE.to_owned()),
            }),
            caller("reviewer", ActorType::Human),
        )
        .await
        .expect("approve call");
    assert_ne!(approved.is_error, Some(true), "{approved:?}");
}

/// The state a change set is stored in.
async fn state(handler: &MistHandler, change_set_id: &str) -> String {
    let device = change_set::object_key(wan::WanObject::GatewayTemplate, Some(TEMPLATE));
    let record = handler.coordinator.change_set(change_set_id, &device).await;
    record.expect("record").state.as_str().to_owned()
}

/// Plan `patch` and have a second principal approve it.
async fn plan_and_approve(handler: &MistHandler, patch: Value) -> String {
    let planned = plan(handler, patch).await;
    assert_ne!(planned.is_error, Some(true), "{planned:?}");
    let planned: Value = serde_json::from_str(text(&planned)).expect("plan JSON");
    let change_set_id = planned["change_set_id"].as_str().expect("id").to_owned();
    approve(
        handler,
        &change_set_id,
        planned["plan_digest"].as_str().expect("digest"),
    )
    .await;
    change_set_id
}

async fn apply(handler: &MistHandler, change_set_id: String) -> CallToolResult {
    handler
        .apply_mist_change_set(
            Parameters(ApplyChangeSetArgs {
                change_set_id,
                object: WanObjectArg::GatewayTemplate,
                object_id: Some(TEMPLATE.to_owned()),
            }),
            planner(),
        )
        .await
        .expect("apply call")
}

#[tokio::test]
async fn an_update_writes_untouched_secrets_back_unchanged() {
    let (handler, mist) = setup(template());

    let change_set_id = plan_and_approve(&handler, json!({"name": "branch-2"})).await;
    let applied = apply(&handler, change_set_id).await;

    let mut expected = template();
    expected["name"] = json!("branch-2");
    assert_eq!(*mist.writes.lock().expect("fake Mist lock"), vec![expected]);
    let applied: Value = serde_json::from_str(text(&applied)).expect("apply JSON");
    assert_eq!(applied["verified"], true, "{applied}");
}

#[tokio::test]
async fn a_secret_changed_after_planning_is_drift() {
    let (handler, mist) = setup(template());

    let change_set_id = plan_and_approve(&handler, json!({"name": "branch-2"})).await;
    mist.object.lock().expect("fake Mist lock")["tunnel_configs"]["t1"]["psk"] =
        json!("fake-psk-rotated");
    let refused = apply(&handler, change_set_id).await;

    assert_eq!(refused.is_error, Some(true), "{refused:?}");
    assert!(text(&refused).contains("modified since planning"));
    assert!(mist.writes.lock().expect("fake Mist lock").is_empty());
}

/// The internal read is raw now, so nothing it feeds may reach a caller.
#[tokio::test]
async fn no_tool_result_carries_the_stored_secrets() {
    let (handler, _mist) = setup(template());

    let planned = plan(&handler, json!({"name": "branch-2"})).await;
    let plan_text = text(&planned).to_owned();
    let planned: Value = serde_json::from_str(&plan_text).expect("plan JSON");
    let change_set_id = planned["change_set_id"].as_str().expect("id").to_owned();
    let inspected = handler
        .get_mist_change_set(
            Parameters(GetChangeSetArgs {
                change_set_id: change_set_id.clone(),
                object: WanObjectArg::GatewayTemplate,
                object_id: Some(TEMPLATE.to_owned()),
            }),
            caller("reviewer", ActorType::Human),
        )
        .await
        .expect("get call");
    approve(
        &handler,
        &change_set_id,
        planned["plan_digest"].as_str().expect("digest"),
    )
    .await;
    let applied = apply(&handler, change_set_id).await;

    for output in [&plan_text, text(&inspected), text(&applied)] {
        assert!(!output.contains(PSK), "{output}");
        assert!(!output.contains("fake-community-1"), "{output}");
    }
    assert!(plan_text.contains("[REDACTED]"), "{plan_text}");
}

/// An object an earlier release already damaged holds the literal placeholder.
/// Writing it back would confirm the damage, so the plan is refused until the
/// patch supplies the real value.
#[tokio::test]
async fn an_object_already_holding_the_placeholder_must_be_repaired() {
    let mut damaged = template();
    damaged["tunnel_configs"]["t1"]["psk"] = json!("[REDACTED]");
    let (handler, mist) = setup(damaged);

    let refused = plan(&handler, json!({"name": "branch-2"})).await;
    assert_eq!(refused.is_error, Some(true), "{refused:?}");
    // Compared whole, because redaction runs on refusals too and could eat it.
    let refusal: Value = serde_json::from_str(text(&refused)).expect("refusal JSON");
    assert_eq!(
        refusal["damaged_fields"],
        json!({"/tunnel_configs/t1/psk": "[REDACTED]"})
    );
    assert!(
        refusal["error"]
            .as_str()
            .expect("error")
            .ends_with("supply them in the patch")
    );

    let repair = json!({"tunnel_configs": {"t1": {"psk": "fake-psk-restored"}}});
    let change_set_id = plan_and_approve(&handler, repair).await;
    apply(&handler, change_set_id).await;
    let writes = mist.writes.lock().expect("fake Mist lock");
    assert_eq!(
        writes[0]["tunnel_configs"]["t1"]["psk"],
        "fake-psk-restored"
    );
}

/// A change set staged by an affected release survives the upgrade in the state
/// file, still carrying redacted `before` and `after`. It must not apply.
#[tokio::test]
async fn a_plan_staged_by_an_affected_release_is_refused() {
    let (handler, mist) = setup(template());
    let mut before = template();
    mecmcp_redact::redact_json_value(&mut before);
    let mut after = before.clone();
    after["name"] = json!("branch-2");
    let staged = change_set::stage_plan(
        &handler.coordinator,
        "planner".to_owned(),
        wan::WanObject::GatewayTemplate,
        Some(TEMPLATE),
        ORG.to_owned(),
        before,
        after,
        None,
    )
    .await
    .expect("staged");
    approve(&handler, &staged.change_set_id, &staged.plan_digest).await;

    let refused = apply(&handler, staged.change_set_id.clone()).await;

    assert_eq!(refused.is_error, Some(true), "{refused:?}");
    // The object in Mist is healthy, so the refusal must not call it damaged.
    assert!(
        text(&refused).contains("nothing was sent to Mist; plan the change again"),
        "{refused:?}"
    );
    assert!(!text(&refused).contains("damaged"), "{refused:?}");
    assert!(mist.writes.lock().expect("fake Mist lock").is_empty());
    assert_eq!(state(&handler, &staged.change_set_id).await, "failed");
    plan_and_approve(&handler, json!({"name": "branch-2"})).await;
}

/// Damage that predates the plan is not drift, so apply checks for itself.
#[tokio::test]
async fn a_pending_plan_for_a_damaged_object_is_refused_at_apply() {
    let mut damaged = template();
    mecmcp_redact::redact_json_value(&mut damaged);
    let (handler, mist) = setup(damaged.clone());
    let mut after = damaged.clone();
    after["name"] = json!("branch-2");
    let staged = change_set::stage_plan(
        &handler.coordinator,
        "planner".to_owned(),
        wan::WanObject::GatewayTemplate,
        Some(TEMPLATE),
        ORG.to_owned(),
        damaged,
        after,
        None,
    )
    .await
    .expect("staged");
    approve(&handler, &staged.change_set_id, &staged.plan_digest).await;

    let refused = apply(&handler, staged.change_set_id).await;

    assert_eq!(refused.is_error, Some(true), "{refused:?}");
    assert!(mist.writes.lock().expect("fake Mist lock").is_empty());
}

/// The digests go to callers who only see redacted values. Two plans for the
/// same change must not share one, or a caller could confirm a guessed secret
/// by comparing, or search for a short one offline.
#[tokio::test]
async fn returned_digests_do_not_confirm_a_guessed_secret() {
    let guess = json!({"tunnel_configs": {"t1": {"psk": PSK}}});

    let unchanged = plan(&setup(template()).0, json!({})).await;
    let guessed = plan(&setup(template()).0, guess).await;

    let unchanged: Value = serde_json::from_str(text(&unchanged)).expect("plan JSON");
    let guessed: Value = serde_json::from_str(text(&guessed)).expect("plan JSON");
    assert_eq!(unchanged["after"], guessed["after"]);
    for field in ["plan_digest", "preview_digest"] {
        assert_ne!(unchanged[field], guessed[field], "{field}");
    }
    let body = serde_json::to_string(&template()).expect("body");
    assert_ne!(
        unchanged["preview_digest"],
        json!(mecmcp_changeset::digest::preview_digest(&body))
    );
}

/// Apply a rename that Mist answers with `status`, returning the refusal and
/// the state the change set ended in.
async fn apply_answered_with(status: u16) -> (String, String) {
    let (handler, mist) = setup(template());
    let change_set_id = plan_and_approve(&handler, json!({"name": "branch-2"})).await;
    *mist.write_answer.lock().expect("fake Mist lock") =
        (status, json!({"detail": format!("bad value {PSK}")}));

    let refused = apply(&handler, change_set_id.clone()).await;

    assert_eq!(refused.is_error, Some(true), "{refused:?}");
    assert_eq!(*mist.object.lock().expect("fake Mist lock"), template());
    let state = state(&handler, &change_set_id).await;
    (text(&refused).to_owned(), state)
}

#[tokio::test]
async fn a_write_mist_rejects_is_failed_with_its_status() {
    let (refusal, state) = apply_answered_with(400).await;

    assert!(
        refusal.contains("Mist rejected the write with HTTP 400"),
        "{refusal}"
    );
    assert!(!refusal.contains(PSK), "{refusal}");
    assert_eq!(state, "failed");
}

/// A gateway error does not say whether Mist applied the write.
#[tokio::test]
async fn a_write_answered_with_a_server_error_is_reported_as_unknown() {
    let (refusal, state) = apply_answered_with(502).await;

    assert!(refusal.contains("may or may not have applied"), "{refusal}");
    assert!(refusal.contains("502"), "{refusal}");
    assert_eq!(state, "failed");
}

#[tokio::test]
async fn an_accepted_write_that_did_not_take_effect_names_the_field() {
    let (handler, mist) = setup(template());
    let patch = json!({"tunnel_configs": {"t1": {"psk": "fake-psk-new"}}});
    let change_set_id = plan_and_approve(&handler, patch).await;
    *mist.ignores.lock().expect("fake Mist lock") = Some("tunnel_configs");

    let applied = apply(&handler, change_set_id).await;

    let applied: Value = serde_json::from_str(text(&applied)).expect("apply JSON");
    assert_eq!(applied["state"], "failed", "{applied}");
    assert_eq!(applied["verified"], false, "{applied}");
    assert_eq!(
        applied["unverified_fields"],
        json!({"/tunnel_configs/t1/psk": "[REDACTED]"})
    );
}

/// Mist, or this server's own budget, refused these: nothing was applied, and
/// saying the outcome is unknown would send someone to look for nothing.
#[tokio::test]
async fn a_write_that_was_never_applied_is_not_reported_as_unknown() {
    for error in [
        MistError::RateLimited {
            retry_after_secs: None,
        },
        MistError::EndpointRetired {
            operation_id: "updateOrgGatewayTemplate".to_owned(),
        },
        MistError::BudgetExhausted {
            used: 1,
            hourly_limit: 1,
            human_reserve: 0,
        },
    ] {
        let (handler, mist) = setup(template());
        let change_set_id = plan_and_approve(&handler, json!({"name": "branch-2"})).await;
        *mist.write_error.lock().expect("fake Mist lock") = Some(error.clone());

        let refused = apply(&handler, change_set_id.clone()).await;

        assert_eq!(refused.is_error, Some(true), "{refused:?}");
        let expected = format!("Mist did not apply the write: {error}");
        assert!(text(&refused).contains(&expected), "{refused:?}");
        assert_eq!(state(&handler, &change_set_id).await, "failed");
    }
}

#[tokio::test]
async fn a_write_that_cannot_be_read_back_is_not_verified() {
    let (handler, mist) = setup(template());
    let change_set_id = plan_and_approve(&handler, json!({"name": "branch-2"})).await;
    *mist.lose_read_back.lock().expect("fake Mist lock") = true;

    let applied = apply(&handler, change_set_id).await;

    let applied: Value = serde_json::from_str(text(&applied)).expect("apply JSON");
    assert_eq!(applied["verified"], false, "{applied}");
    assert_eq!(applied["unverified_fields"], Value::Null, "{applied}");
}

/// `--approval-timeout-secs` bounds the plan itself, not only what the approve
/// answer reports.
#[tokio::test]
async fn a_plan_expires_after_the_configured_approval_timeout() {
    let (mut handler, _) = setup(template());
    let timeout = std::time::Duration::from_secs(120);
    handler.coordinator = load_coordinator(None, false, None, None, timeout).expect("coordinator");
    let planned_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();

    let change_set_id = plan_and_approve(&handler, json!({"name": "branch-2"})).await;

    let device = change_set::object_key(wan::WanObject::GatewayTemplate, Some(TEMPLATE));
    let record = handler
        .coordinator
        .change_set(&change_set_id, &device)
        .await;
    let lifetime = record.expect("record").expires_at_unix - planned_at;
    assert!((120..=125).contains(&lifetime), "{lifetime}");
}

/// Approved by lab mode, then restarted without it: nothing reaches Mist, and
/// the audit trail says the attempt failed instead of leaving it open.
#[tokio::test]
async fn a_lab_mode_approval_is_refused_and_recorded_after_lab_mode_is_off() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_file = dir.path().join("state.json");
    let load = |lab_mode| {
        load_coordinator(
            Some(&state_file),
            lab_mode,
            None,
            None,
            DEFAULT_APPROVAL_TIMEOUT,
        )
        .expect("coordinator")
    };
    let (mut handler, mist) = setup(template());
    handler.coordinator = load(true);
    let planned = plan(&handler, json!({"name": "branch-2"})).await;
    let planned: Value = serde_json::from_str(text(&planned)).expect("plan JSON");
    let change_set_id = planned["change_set_id"].as_str().expect("id").to_owned();
    let device = change_set::object_key(wan::WanObject::GatewayTemplate, Some(TEMPLATE));
    let digest = planned["plan_digest"].as_str().expect("digest").to_owned();
    handler
        .coordinator
        .waive_approval(change_set_id.clone(), device, "planner".to_owned(), digest)
        .await
        .expect("waived");

    // Two loads of one state file must not overlap.
    handler.coordinator =
        load_coordinator(None, false, None, None, DEFAULT_APPROVAL_TIMEOUT).expect("coordinator");
    handler.coordinator = load(false);
    let evidence = Arc::new(mecmcp_audit::recorder::EvidenceRecorder::new(
        mecmcp_audit::recorder::RecorderConfig {
            server_id: "rustmistmcp-test".to_owned(),
            run_id: "lab-mode-off".to_owned(),
            resume_from: None,
            records_per_segment: 64,
        },
    ));
    handler.evidence = Some(evidence.clone());

    let refused = apply(&handler, change_set_id).await;

    assert_eq!(refused.is_error, Some(true), "{refused:?}");
    assert!(text(&refused).contains("lab mode"), "{refused:?}");
    assert!(mist.writes.lock().expect("fake Mist lock").is_empty());
    let segment = evidence.close_current().expect("closed segment");
    let outcomes: Vec<&str> = segment
        .records()
        .iter()
        .filter_map(|record| match record {
            mecmcp_audit::evidence::EvidenceRecord::ResultReceipt(receipt) => {
                Some(receipt.outcome.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(outcomes, ["failure"]);
    plan_and_approve(&handler, json!({"name": "branch-3"})).await;
}
