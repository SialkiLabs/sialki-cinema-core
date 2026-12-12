use super::*;
use crate::gates::blind::{build_blind_packet, mint_findings, redacted_text_safe};
use crate::gates::containment::open_contained_directory;
use crate::gates::context::{load_private_context, DecisionContext, DecisionTime};
use crate::gates::runner::run_script_bytes;
use crate::gates::schemas::KernelSchemas;
use ed25519_dalek::{Signature, VerifyingKey};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const MAX_PACKET_BYTES: usize = 512 * 1024;

pub(super) struct HostTrust(HashMap<String, HostPin>);

struct HostPin {
    public_key: VerifyingKey,
    project_id: String,
    policy_sha256: String,
    host_instance_id: String,
}

fn string_field<'a>(value: &'a Value, key: &str) -> Outcome<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("Required projection field is missing"))
}

fn decode_key(value: &str) -> Option<VerifyingKey> {
    if !digest(value) {
        return None;
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).ok()?;
    }
    VerifyingKey::from_bytes(&key)
        .ok()
        .filter(|key| !key.is_weak())
}

fn unverified() -> KernelError {
    problem(
        "HOST_CONFINEMENT_UNVERIFIED",
        "An approved external host attestation for this delivery is required",
    )
}

impl HostTrust {
    pub(super) fn load(state: &PrivateState) -> Result<Self, String> {
        let file = Path::new(crate::state::HOST_ATTESTERS_FILE);
        let Some(raw) = state.read_private(file, 64 * 1024)? else {
            return Ok(Self(HashMap::new()));
        };
        let body = decode_json(&raw).map_err(|_| "Invalid host trust JSON")?;
        let keys = body["keys"]
            .as_array()
            .filter(|keys| keys.len() <= 256)
            .ok_or("Host trust keys must be an array of at most 256 entries")?;
        if body["version"] != json!(1) || body.as_object().is_none_or(|v| v.len() != 2) {
            return Err("Unsupported host trust file shape".into());
        }
        let mut pins = HashMap::new();
        for item in keys {
            let get = |key| string_field(item, key).map_err(|_| "Missing host trust pin field");
            let key_id = get("key_id")?;
            let host = get("host_instance_id")?;
            let project = get("project_id")?;
            let policy = get("policy_sha256")?;
            let key =
                decode_key(get("public_key_hex")?).ok_or("Invalid Ed25519 host public key")?;
            if item.as_object().is_none_or(|v| v.len() != 5)
                || project_id(project).is_err()
                || project == "PRJ-CANARY-01"
                || key_id.len() > 128
                || host.len() > 128
                || !digest(policy)
            {
                return Err("Invalid host trust pin".into());
            }
            if pins
                .insert(
                    key_id.into(),
                    HostPin {
                        public_key: key,
                        project_id: project.into(),
                        policy_sha256: policy.into(),
                        host_instance_id: host.into(),
                    },
                )
                .is_some()
            {
                return Err("Duplicate host trust key ID".into());
            }
        }
        Ok(Self(pins))
    }
}

impl HostTrust {
    fn verify(
        &self,
        signed: &HostConfinementAttestation,
        expected: &PacketDeliveryReceipt,
        kernel_key: &VerifyingKey,
        expires_at: i64,
    ) -> Outcome<Value> {
        let claims = signed.claims.as_ref().ok_or_else(unverified)?;
        let trusted = self.0.get(&claims.key_id).ok_or_else(unverified)?;
        if claims.version != 1
            || trusted.project_id != expected.project_id
            || trusted.policy_sha256 != claims.policy_sha256
            || trusted.host_instance_id != claims.host_instance_id
            || trusted.public_key == *kernel_key
            || claims.observed_at_unix < expected.delivered_at_unix
            || claims.observed_at_unix > now()
            || claims.observed_at_unix >= expires_at
        {
            return Err(unverified());
        }
        if claims.delivery.as_ref() != Some(expected) {
            return Err(envelope());
        }
        let body = json!({
            "version": claims.version, "key_id": claims.key_id, "policy_sha256": claims.policy_sha256,
            "host_instance_id": claims.host_instance_id, "observed_at_unix": claims.observed_at_unix,
            "delivery": {
                "session_id": expected.session_id, "project_id": expected.project_id,
                "draft_sha256": expected.draft_sha256, "packet_id": expected.packet_id,
                "packet_sha256": expected.packet_sha256, "delivery_id": expected.delivery_id,
                "delivered_at_unix": expected.delivered_at_unix, "byte_count": expected.byte_count,
            },
        });
        let canonical = canonicalize(&body).map_err(|_| unverified())?;
        let mut bytes = b"sialki-host-confinement-v1\0".to_vec();
        bytes.extend_from_slice(canonical.as_bytes());
        let sig = Signature::from_slice(&signed.signature_ed25519).map_err(|_| unverified())?;
        trusted
            .public_key
            .verify_strict(&bytes, &sig)
            .map_err(|_| unverified())?;
        Ok(
            json!({"claims": body, "signature_ed25519_hex": crate::journal::hex(&signed.signature_ed25519)}),
        )
    }
}

fn seal(value: &mut Value, key: &str) -> Outcome<()> {
    value
        .as_object_mut()
        .ok_or_else(|| invalid("Projection field must be an object"))?
        .remove(key);
    value[key] =
        json!(sha256_canonical(value).map_err(|_| invalid("Projection could not be hashed"))?);
    Ok(())
}

fn timestamp() -> Outcome<String> {
    OffsetDateTime::from_unix_timestamp(now())
        .map_err(|_| storage())?
        .format(&Rfc3339)
        .map_err(|_| storage())
}

fn contains_workspace_path(value: &Value, workspace: &str) -> bool {
    match value {
        Value::String(text) => text.replace('\\', "/").to_ascii_lowercase().contains(workspace),
        Value::Array(items) => items.iter().any(|value| contains_workspace_path(value, workspace)),
        Value::Object(fields) => fields.values().any(|value| contains_workspace_path(value, workspace)),
        _ => false,
    }
}

pub(super) struct PacketWork {
    root: ProjectRoot,
    private: Arc<PrivateState>,
    session: String,
    token: Option<SeatTokenClaims>,
    input: PacketInput,
}

enum PacketInput {
    Mint {
        req: PacketMintRequest,
        draft: (String, String, Vec<u8>),
        workspace: String,
        report_id: String,
        packet_id: String,
    },
    Read {
        packet_id: String,
        sha: String,
        bytes: Vec<u8>,
    },
}

pub(super) struct CheckedPacket {
    root: ProjectRoot,
    session: String,
    token: Option<SeatTokenClaims>,
    packet_id: String,
    sha: String,
    bytes: Vec<u8>,
    expiry: Option<DecisionTime>,
    read: bool,
}

fn check_packet(
    packet: &Value,
    context: Option<&DecisionContext>,
) -> Outcome<Option<DecisionTime>> {
    let (findings, expiry) = mint_findings(packet, context);
    if !findings.is_empty() {
        return Err(packet_blocked());
    }
    Ok(expiry)
}

fn packet_blocked() -> KernelError {
    problem("I10_BLOCKED", "The blind packet failed admission")
}

impl PacketWork {
    pub(super) fn validate(self) -> Outcome<CheckedPacket> {
        let context = load_private_context(&self.root, &self.private).map_err(|_| {
            problem(
                "CONTEXT_INVALID",
                "Runtime context or evidence admission failed",
            )
        })?;
        let read = matches!(self.input, PacketInput::Read { .. });
        let (packet_id, sha, bytes, expiry) = match self.input {
            PacketInput::Mint {
                req,
                draft,
                workspace,
                report_id,
                packet_id,
            } => {
                let (bytes, expiry) = validate_mint(
                    req,
                    draft,
                    &workspace,
                    report_id,
                    &packet_id,
                    context.as_ref(),
                )?;
                let sha = sha256_bytes(&bytes);
                (packet_id, sha, bytes, expiry)
            }
            PacketInput::Read {
                packet_id,
                sha,
                bytes,
            } => {
                if sha != sha256_bytes(&bytes) {
                    return Err(envelope());
                }
                let packet = decode_json(&bytes).map_err(|_| envelope())?;
                let expiry = check_packet(&packet["packet"], context.as_ref())?;
                (packet_id, sha, bytes, expiry)
            }
        };
        Ok(CheckedPacket {
            root: self.root,
            session: self.session,
            token: self.token,
            packet_id,
            sha,
            bytes,
            expiry,
            read,
        })
    }
}

fn validate_mint(
    req: PacketMintRequest,
    (kind, sha, bytes): (String, String, Vec<u8>),
    workspace: &str,
    report_id: String,
    packet_id: &str,
    context: Option<&DecisionContext>,
) -> Outcome<(Vec<u8>, Option<DecisionTime>)> {
    if !context.is_some_and(DecisionContext::graph_complete) {
        return Err(problem(
            "I10_BLOCKED",
            "Independent complete context is required to mint a blind packet",
        ));
    }
    if sha256_bytes(&bytes) != sha {
        return Err(storage());
    }
    let projection = decode_json(&req.projection_json)?;
    let fields = [
        "format",
        "locked_parent_contract",
        "rubric",
        "redacted_source",
        "evidence",
    ];
    if projection
        .as_object()
        .is_none_or(|map| map.keys().any(|name| !fields.contains(&name.as_str())))
    {
        return Err(invalid("Blind projection contains unknown fields"));
    }
    let format = string_field(&projection, "format")?;
    let redacted = string_field(&projection, "redacted_source")?;
    if !redacted_text_safe(redacted) || contains_workspace_path(&projection, workspace) {
        return Err(envelope());
    }
    let checked = run_script_bytes(&bytes, &kind).map_err(|_| storage())?;
    if checked.checks.iter().any(|row| {
        matches!(
            row.status,
            Status::Fail | Status::Blocked | Status::Untested
        )
    }) {
        return Err(problem(
            "PREFLIGHT_BLOCKED",
            "The exact candidate needs a passing preflight",
        ));
    }
    let candidate = json!({
        "project_id": req.project_id, "artifact_id": req.draft_id,
        "revision_id": format!("REV-{sha}"), "content_sha256": sha,
        "dependency_manifest_sha256": checked.candidate.dependency_manifest_sha256,
    });
    let mut rubric = projection["rubric"].clone();
    seal(&mut rubric, "content_sha256")?;
    let mut findings = Vec::new();
    for finding in checked
        .checks
        .into_iter()
        .filter(|row| row.status == Status::Pass)
    {
        findings.push(json!({
            "rule_id": finding.rule, "status": "PASS",
            "evidence_sha256": sha256_canonical(&json!(finding.evidence)).map_err(|_| storage())?,
        }));
    }
    let mut preflight = json!({
        "report_id": report_id, "runner_version": ENGINE_VERSION,
        "candidate": candidate, "checked_at": timestamp()?, "status": "PASS", "checks": findings,
    });
    seal(&mut preflight, "report_sha256")?;
    let packet = build_blind_packet(
        &req.project_id,
        format,
        packet_id,
        &candidate,
        &projection["locked_parent_contract"],
        &rubric,
        &preflight,
        projection.get("evidence"),
    )
    .map_err(|_| envelope())?;
    let expiry = check_packet(&packet, context)?;
    let raw = canonicalize(&json!({"packet": packet, "redacted_source": redacted}))
        .map_err(|_| storage())?
        .into_bytes();
    if raw.len() > MAX_PACKET_BYTES {
        return Err(invalid("Serialized blind packet exceeds 512 KiB"));
    }
    Ok((raw, expiry))
}

impl Service {
    pub(super) fn prepare_mint(
        &mut self,
        req: PacketMintRequest,
        token: Option<&SeatTokenClaims>,
    ) -> Outcome<Box<PacketWork>> {
        let session = self
            .sessions
            .get(&req.project_id)
            .ok_or_else(denied)?
            .clone();
        if req.projection_json.len() > MAX_PACKET_BYTES {
            return Err(invalid("Blind projection exceeds 512 KiB"));
        }
        self.reconcile_audit(&req.project_id)?;
        let root = self.project_root(&req.project_id)?;
        let draft = self.draft_row(&req.project_id, &req.draft_id, token)?;
        let workspace = self
            .installation
            .real_path()
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        Ok(Box::new(PacketWork {
            root,
            private: self.private.clone(),
            session,
            token: token.cloned(),
            input: PacketInput::Mint {
                req,
                draft,
                workspace,
                report_id: self.new_id("RPT")?,
                packet_id: self.new_id("PKT")?,
            },
        }))
    }

    pub(super) fn packet(&self, project: &str, id: &str) -> Outcome<(String, Vec<u8>)> {
        let (sha, bytes) = self.packet_row(project, id)?;
        if sha != sha256_bytes(&bytes) {
            return Err(envelope());
        }
        Ok((sha, bytes))
    }

    fn packet_row(&self, project: &str, id: &str) -> Outcome<(String, Vec<u8>)> {
        let (_, sha, bytes) = self
            .ledger
            .artifact(project, id)
            .map_err(|_| envelope())?
            .filter(|row| row.0 == "blind_packet")
            .ok_or_else(envelope)?;
        Ok((sha, bytes))
    }
}

impl Service {
    pub(super) fn prepare_read(
        &self,
        req: PacketReadRequest,
        token: &SeatTokenClaims,
    ) -> Outcome<Box<PacketWork>> {
        if req.project_id != token.project_id || req.packet_id != token.packet_id {
            return Err(envelope());
        }
        let (sha, bytes) = self.packet_row(&req.project_id, &req.packet_id)?;
        if sha != token.packet_sha256 {
            return Err(envelope());
        }
        Ok(Box::new(PacketWork {
            root: self.project_root(&req.project_id)?,
            private: self.private.clone(),
            session: token.session_id.clone(),
            token: Some(token.clone()),
            input: PacketInput::Read {
                packet_id: req.packet_id,
                sha,
                bytes,
            },
        }))
    }

    pub(super) fn finish_packet(&mut self, packet: CheckedPacket) -> Outcome<Reply> {
        self.finish_packet_with(packet, |_| OffsetDateTime::now_utc())
    }

    pub(super) fn finish_packet_with(
        &mut self,
        packet: CheckedPacket,
        clock: impl FnOnce(&Self) -> OffsetDateTime,
    ) -> Outcome<Reply> {
        let project = packet.root.project_id();
        self.private.verify().map_err(|_| storage())?;
        open_contained_directory(Path::new("."), &packet.root, false)
            .map_err(|_| storage())?
            .ok_or_else(storage)?;
        self.check_session(project, &packet.session)?;
        if !packet.read {
            self.reconcile_audit(project)?;
        }
        let now = clock(self);
        if let Some(token) = &packet.token {
            self.active_claims_at(token, now.unix_timestamp())?;
        }
        if packet
            .expiry
            .is_some_and(|until| DecisionTime::from_utc(now) >= until)
        {
            return Err(packet_blocked());
        }
        if !packet.read {
            self.ledger
                .insert_artifact(&NewArtifact {
                    artifact_id: &packet.packet_id,
                    project_id: project,
                    kind: "blind_packet",
                    sha256: &packet.sha,
                    content: &packet.bytes,
                    text: "",
                    created_at_unix: now.unix_timestamp(),
                })
                .map_err(|_| storage())?;
            return Ok(Reply::PacketMint(PacketMintResult {
                packet_id: packet.packet_id,
                packet_sha256: packet.sha,
            }));
        }
        let token = packet.token.as_ref().ok_or_else(denied)?;
        let delivery = if let Some(previous) = self.deliveries.get(&token.token_id) {
            previous.clone()
        } else {
            let record = PacketDeliveryReceipt {
                session_id: token.session_id.clone(),
                project_id: token.project_id.clone(),
                draft_sha256: token.draft_sha256.clone(),
                packet_id: token.packet_id.clone(),
                packet_sha256: packet.sha,
                delivery_id: self.new_id("READ")?,
                delivered_at_unix: now.unix_timestamp(),
                byte_count: packet.bytes.len() as u64,
            };
            self.deliveries
                .insert(token.token_id.clone(), record.clone());
            record
        };
        Ok(Reply::PacketRead(PacketReadResult {
            projection_json: packet.bytes,
            delivery: Some(delivery),
        }))
    }

    pub(super) fn submit_finding(
        &mut self,
        req: BlindFindingRequest,
        token: &SeatTokenClaims,
    ) -> Outcome<Reply> {
        if req.project_id != token.project_id
            || req.packet_id != token.packet_id
            || req.finding_json.len() > MAX_PACKET_BYTES
        {
            return Err(envelope());
        }
        self.reconcile_audit(&req.project_id)?;
        let delivery = self
            .deliveries
            .get(&token.token_id)
            .ok_or_else(unverified)?;
        if self.consumed.contains(&token.token_id) {
            return Err(envelope());
        }
        let attestation = req.attestation.as_ref().ok_or_else(unverified)?;
        let evidence = self.trust.verify(
            attestation,
            delivery,
            &self.key.verifying_key(),
            token.expires_at_unix,
        )?;
        let (sha, bytes) = self.packet(&req.project_id, &req.packet_id)?;
        if sha != token.packet_sha256 {
            return Err(envelope());
        }
        let packet = decode_json(&bytes).map_err(|_| envelope())?;
        let finding = decode_json(&req.finding_json).map_err(|_| envelope())?;
        if !KernelSchemas::shared()
            .validate(&finding, "blind-critic-packet", Some("review"))
            .is_empty()
            || finding["project_id"].as_str() != Some(&token.project_id)
            || finding["packet_id"].as_str() != Some(&token.packet_id)
            || finding["packet_sha256"] != packet["packet"]["packet_sha256"]
            || finding["candidate"] != packet["packet"]["candidate"]
        {
            return Err(envelope());
        }
        let review_id = finding["review_id"].as_str().ok_or_else(envelope)?;
        let journal = self.journal(&req.project_id).map_err(|_| envelope())?;
        let replay = self.replay(&req.project_id, &journal)?;
        if replay.records.iter().any(|record| {
            let payload = record.payload();
            payload["action"] == json!("blind_finding")
                && (payload["delivery_id"].as_str() == Some(&delivery.delivery_id)
                    || payload["review_id"].as_str() == Some(review_id))
        }) {
            return Err(envelope());
        }
        let saved = self.append(
            &req.project_id,
            &journal,
            &replay,
            &json!({
                "action": "blind_finding", "review_id": review_id, "packet_id": req.packet_id,
                "delivery_id": delivery.delivery_id, "finding": finding, "attestation": evidence,
            }),
        )?;
        self.consumed.insert(token.token_id.clone());
        Ok(Reply::BlindReviewSubmit(SubmitBlindReviewResponse {
            review_id: review_id.to_owned(),
            accepted: true,
            journal_entry_sha256: saved.event_sha256,
        }))
    }
}
