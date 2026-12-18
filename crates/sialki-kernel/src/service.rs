//! Authorized dispatch bound to one local kernel launch.

mod blind;
mod interchange;
mod operations;
mod protected_journal;
#[cfg(test)]
mod tests;

use crate::canonical::{canonicalize, parse_ijson, sha256_bytes, sha256_canonical};
use crate::gates::containment::ProjectRoot;
use crate::gates::report::{Finding, Status, ENGINE_VERSION};
use crate::journal::{ReplayState, WorkJournal, MAX_ENTRIES};
use crate::ledger::{Ledger, NewArtifact};
use crate::seats::{sign_claims, verify_claims};
use crate::state::PrivateState;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sialki_proto::v1::kernel_request::Operation;
use sialki_proto::v1::kernel_response::Result as Reply;
use sialki_proto::v1::*;
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type Outcome<T> = Result<T, KernelError>;

/// Run the same admission and print pipeline for a local studio draft.
pub fn render_studio_pdf(fountain: &[u8]) -> Result<Vec<u8>, KernelError> {
    interchange::convert(fountain, "fountain", "pdf")
}

pub fn studio_print(fountain: &[u8]) -> Outcome<(Vec<u8>, usize)> {
    interchange::render_pdf(fountain, "fountain")
}

pub fn studio_export(fountain: &[u8], fdx: bool) -> Outcome<Vec<u8>> {
    interchange::convert(fountain, "fountain", if fdx { "fdx" } else { "fountain" })
}

pub fn studio_report(raw: &[u8], format: &str) -> Outcome<GateReport> {
    let output = crate::gates::runner::run_script_bytes(raw, format)
        .map_err(|_| invalid("Invalid script"))?;
    report_at(
        output.checks,
        &output.candidate.content_sha256,
        now(),
        Some(raw),
    )
}

enum Dispatch {
    Complete(Box<Reply>),
    Packet(Box<blind::PacketWork>),
}

pub struct Service {
    installation: ProjectRoot,
    ledger: Ledger,
    private: Arc<PrivateState>,
    key: SigningKey,
    controller_secret: [u8; 32],
    counter: u64,
    sessions: HashMap<String, String>,
    issued: HashMap<String, SeatTokenClaims>,
    deliveries: HashMap<String, PacketDeliveryReceipt>,
    consumed: std::collections::HashSet<String>,
    unwritten_audit: HashMap<String, Vec<String>>,
    journal_event_limit: usize,
    trust: blind::HostTrust,
}

fn problem(code: &str, message: &str) -> KernelError {
    KernelError {
        code: code.into(),
        message: message.into(),
    }
}

fn denied() -> KernelError {
    problem(
        "CAPABILITY_DENIED",
        "A valid capability for this operation is required",
    )
}

fn envelope() -> KernelError {
    problem(
        "BLIND_ENVELOPE_VIOLATION",
        "A critic may use only its bound blind packet",
    )
}

fn storage() -> KernelError {
    problem(
        "STORAGE_ERROR",
        "The local record could not be read or committed",
    )
}

fn audit_write_failed() -> KernelError {
    problem(
        "AUDIT_WRITE_FAILED",
        "The capability was disabled. Audit reconciliation is required.",
    )
}

fn invalid(message: &str) -> KernelError {
    problem("INVALID_ARGUMENT", message)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_json(bytes: &[u8]) -> Outcome<Value> {
    let raw = std::str::from_utf8(bytes).map_err(|_| invalid("Expected UTF-8 JSON"))?;
    parse_ijson(raw).map_err(|_| invalid("Expected unambiguous JSON"))
}

fn project_id(id: &str) -> Outcome<()> {
    let suffix = id.strip_prefix("PRJ-").unwrap_or("");
    if suffix.is_empty()
        || suffix.len() > 96
        || !suffix.as_bytes()[0].is_ascii_alphanumeric()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(invalid(
            "Expected a PRJ identifier using uppercase letters, digits, hyphens or underscores",
        ));
    }
    Ok(())
}

fn mode_name(mode: i32) -> Outcome<&'static str> {
    match PrivacyMode::try_from(mode) {
        Ok(PrivacyMode::Sovereign) => Ok("SOVEREIGN"),
        Ok(PrivacyMode::Hybrid) => Ok("HYBRID"),
        Ok(PrivacyMode::Lite) => Ok("LITE"),
        _ => Err(invalid("Unknown privacy mode")),
    }
}

const MCP_REPORT: &str = "1.1.0";
const STUDIO_REPORT: &str = "2.0.0";

#[derive(Debug, PartialEq)]
struct EvidenceSpan {
    first: u32,
    last: u32,
}

impl EvidenceSpan {
    fn parse(text: &str, source: &[u8]) -> Option<Self> {
        fn decimal(s: &str) -> Option<u32> {
            if s.is_empty()
                || (s.len() > 1 && s.starts_with('0'))
                || !s.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            s.parse().ok()
        }
        let (lines, bytes) = text.strip_prefix('L')?.split_once('@')?;
        let (a, b) = lines.split_once("-L")?;
        let (start, end) = bytes.split_once(':')?;
        let (first, last) = (decimal(a)?, decimal(b)?);
        let (start, end) = (decimal(start)? as usize, decimal(end)? as usize);
        if first == 0 || last < first || end < start || end > source.len() {
            return None;
        }
        // Match the parser's full line offsets, including a possible final empty line.
        let mut offset = 0;
        for (i, line) in source.split(|&b| b == b'\n').enumerate() {
            let n = i + 1;
            if n == first as usize && offset != start {
                return None;
            }
            offset += line.len();
            if n == last as usize {
                return (offset == end).then_some(Self { first, last });
            }
            offset += 1;
        }
        None
    }
}

fn gate_report(checks: Vec<Finding>, sha: &str) -> Outcome<GateReport> {
    report_at(checks, sha, now(), None)
}

fn report_at(
    checks: Vec<Finding>,
    sha: &str,
    timestamp: i64,
    source: Option<&[u8]>,
) -> Outcome<GateReport> {
    let mut report = GateReport {
        draft_sha256: sha.into(),
        generated_at_unix: timestamp,
        schema_version: if source.is_some() {
            STUDIO_REPORT
        } else {
            MCP_REPORT
        }
        .into(),
        engine_version: ENGINE_VERSION.into(),
        ..GateReport::default()
    };
    for item in checks {
        let status = match item.status {
            Status::Pass => CheckStatus::Pass,
            Status::Fail => {
                report.failure_count += 1;
                CheckStatus::Fail
            }
            Status::Blocked => {
                report.blocked_count += 1;
                CheckStatus::Blocked
            }
            Status::Warn => CheckStatus::Warn,
            Status::Untested => CheckStatus::Untested,
        };
        let span = source.and_then(|raw| {
            item.evidence
                .iter()
                .find_map(|s| EvidenceSpan::parse(s, raw))
        });
        report.checks.push(GateViolation {
            line: span.as_ref().map_or(0, |s| s.first),
            line_end: span.map(|s| s.last),
            rule_id: item.rule,
            status: status as i32,
            message: item.message,
            ..GateViolation::default()
        });
    }
    (report.exit_code, report.process_exit_code) = if report.blocked_count != 0 {
        (GateExitCode::Blocked as i32, 3)
    } else if report.failure_count != 0 {
        (GateExitCode::ValidationFail as i32, 2)
    } else {
        (GateExitCode::Pass as i32, 0)
    };
    report.report_sha256 = sha256_canonical(&json!({
        "exit_code": report.exit_code, "process_exit_code": report.process_exit_code,
        "checks": report.checks.iter().map(|row| {
            let mut check = json!({
                "rule_id": row.rule_id, "status": row.status, "message": row.message,
                "line": row.line, "column": row.column
            });
            if source.is_some() {
                check["line_end"] = json!(row.line_end.unwrap_or_default());
            }
            check
        }).collect::<Vec<_>>(),
        "failure_count": report.failure_count, "blocked_count": report.blocked_count,
        "schema_version": report.schema_version, "engine_version": report.engine_version,
        "draft_sha256": report.draft_sha256, "generated_at_unix": report.generated_at_unix,
    }))
    .map_err(|_| storage())?;
    Ok(report)
}

fn blocked(rule: &str, message: &str) -> Finding {
    Finding {
        rule: rule.into(),
        status: Status::Blocked,
        evidence: vec![],
        message: message.into(),
    }
}

fn ledger_check_result(replay: Outcome<ReplayState>) -> Outcome<Reply> {
    let checks = match replay {
        Ok(snapshot) => snapshot.integrity_findings(),
        Err(_) => vec![blocked("I-07", "The journal disagrees with its protected head")],
    };
    Ok(Reply::LedgerCheck(LedgerCheckResult {
        gate_report: Some(gate_report(checks, "")?),
    }))
}

impl Service {
    pub fn open(root: &Path, state_dir: &Path, seed: [u8; 32], controller_secret: [u8; 32]) -> Result<Self, String> {
        let installation = ProjectRoot::new("PRJ-CORE", root).map_err(|err| err.to_string())?;
        let private = PrivateState::open(state_dir, &installation)?;
        let trust = blind::HostTrust::load(&private)?;
        let ledger = Ledger::open_private(&private)?;
        Ok(Self {
            installation,
            ledger,
            private: Arc::new(private),
            key: SigningKey::from_bytes(&seed),
            controller_secret,
            counter: 0,
            sessions: HashMap::new(),
            issued: HashMap::new(),
            deliveries: HashMap::new(),
            consumed: Default::default(),
            unwritten_audit: HashMap::new(),
            journal_event_limit: MAX_ENTRIES / 2,
            trust,
        })
    }

    fn new_id(&mut self, prefix: &str) -> Outcome<String> {
        self.counter = self.counter.checked_add(1).ok_or_else(storage)?;
        let signature = self
            .key
            .sign(format!("{prefix}:{}", self.counter).as_bytes());
        Ok(format!(
            "{prefix}-{}",
            &sha256_bytes(&signature.to_bytes())[..32]
        ))
    }

    fn project_root(&self, project: &str) -> Outcome<ProjectRoot> {
        project_id(project)?;
        self.installation
            .child_open(project, &Path::new("projects").join(project))
            .map_err(|_| storage())
    }

    fn journal(&self, project: &str) -> Outcome<WorkJournal> {
        WorkJournal::new(
            Path::new("journal"),
            &self.project_root(project)?,
            "JRN-CORE",
        )
        .map(|journal| journal.with_session_capacity(self.journal_event_limit))
        .map_err(|_| storage())
    }

    fn check_session(&self, project: &str, session: &str) -> Outcome<()> {
        if self.sessions.get(project).is_some_and(|id| id == session) {
            Ok(())
        } else {
            Err(denied())
        }
    }

    fn active_claims(&self, token: &SeatTokenClaims) -> Outcome<()> {
        self.active_claims_at(token, now())
    }

    fn active_claims_at(&self, token: &SeatTokenClaims, current: i64) -> Outcome<()> {
        if current < token.issued_at_unix
            || current >= token.expires_at_unix
            || self.issued.get(&token.token_id) != Some(token)
            || !verify_claims(&self.key.verifying_key(), token)
        {
            return Err(denied());
        }
        self.check_session(&token.project_id, &token.session_id)
    }

    pub fn handle(&mut self, request: KernelRequest) -> KernelResponse {
        let reply = self.dispatch(request).and_then(|work| match work {
            Dispatch::Complete(reply) => Ok(*reply),
            Dispatch::Packet(work) => self.finish_packet(work.validate()?),
        });
        Self::response(reply)
    }

    pub fn handle_shared(service: &Mutex<Self>, request: KernelRequest) -> io::Result<KernelResponse> {
        Self::handle_shared_with(service, request, |work| work.validate())
    }

    fn handle_shared_with(
        service: &Mutex<Self>,
        request: KernelRequest,
        validate: impl FnOnce(blind::PacketWork) -> Outcome<blind::CheckedPacket>,
    ) -> io::Result<KernelResponse> {
        let lock = || {
            service
                .lock()
                .map_err(|_| io::Error::other("Kernel service lock failed"))
        };
        let work = {
            let mut service = lock()?;
            service.dispatch(request)
        };
        let reply = match work {
            Ok(Dispatch::Packet(work)) => match validate(*work) {
                Ok(packet) => lock()?.finish_packet(packet),
                Err(error) => Err(error),
            },
            Ok(Dispatch::Complete(reply)) => Ok(*reply),
            Err(error) => Err(error),
        };
        Ok(Self::response(reply))
    }

    fn response(reply: Outcome<Reply>) -> KernelResponse {
        match reply {
            Ok(reply) => KernelResponse {
                result: Some(reply),
                error: None,
            },
            Err(error) => KernelResponse {
                result: None,
                error: Some(error),
            },
        }
    }

    fn dispatch(&mut self, request: KernelRequest) -> Outcome<Dispatch> {
        use Operation::*;
        let operation = request
            .operation
            .ok_or_else(|| invalid("Missing operation"))?;
        if !matches!(operation, SeatRevoke(_) | SessionClose(_)) {
            self.private.verify().map_err(|_| storage())?;
        }
        let proof = request.controller_proof.as_slice();
        let controller = !proof.is_empty() && bool::from(proof.ct_eq(&self.controller_secret));
        let token = request.seat_token.as_ref();
        if !proof.is_empty() && (!controller || token.is_some()) {
            return Err(denied());
        }
        if let Some(token) = token {
            self.active_claims(token)?;
            if token.seat_role == SeatRole::Critic as i32 {
                return match operation {
                    PacketRead(req) => self.prepare_read(req, token).map(Dispatch::Packet),
                    BlindReviewSubmit(req) => self
                        .submit_finding(req, token)
                        .map(Box::new)
                        .map(Dispatch::Complete),
                    _ => Err(envelope()),
                };
            }
        }
        match operation {
            Ping(_) => Ok(Dispatch::Complete(Box::new(Reply::Ping(PingResult {})))),
            ModeList(_) => Ok(Dispatch::Complete(Box::new(Reply::ModeList(ModeListResult {
                modes: vec![
                    PrivacyMode::Sovereign as i32,
                    PrivacyMode::Hybrid as i32,
                    PrivacyMode::Lite as i32,
                ],
            })))),
            operation if controller || token.is_some() => self.project_operation(operation, token),
            _ => Err(denied()),
        }
    }

    fn project_operation(
        &mut self,
        operation: Operation,
        token: Option<&SeatTokenClaims>,
    ) -> Outcome<Dispatch> {
        use Operation::*;
        let allowed = |project: &str, roles: &[SeatRole]| {
            if token.is_none_or(|seat| {
                seat.project_id == project
                    && roles.iter().any(|role| *role as i32 == seat.seat_role)
            }) {
                Ok(())
            } else {
                Err(denied())
            }
        };
        let chair = SeatRole::Chair;
        let architect = SeatRole::StoryArchitect;
        let writer = SeatRole::Writer;
        let preprod = SeatRole::Preprod;
        let reply = match operation {
            ProjectInit(req) if token.is_none() => self.init_project(req),
            SeatIssue(req) if token.is_none() => self.issue(req),
            SeatRevoke(req) if token.is_none() => self.revoke(req),
            SessionClose(req) if token.is_none() => self.close_session(req),
            DraftSubmit(req) => {
                allowed(&req.project_id, &[chair, writer])?;
                if token.is_some_and(|seat| seat.draft_sha256 != sha256_bytes(&req.source)) {
                    return Err(denied());
                }
                self.submit_draft(req)
            }
            GateValidate(req) => {
                allowed(&req.project_id, &[chair, architect, writer, preprod])?;
                self.validate(req, token)
            }
            CanonQuery(req) => {
                allowed(&req.project_id, &[chair, architect, preprod])?;
                self.query(req)
            }
            PacketMint(req) => {
                allowed(&req.project_id, &[chair])?;
                return self.prepare_mint(req, token).map(Dispatch::Packet);
            }
            LedgerCheck(req) => {
                allowed(&req.project_id, &[chair, architect, preprod])?;
                let journal = self.journal(&req.project_id)?;
                ledger_check_result(self.replay(&req.project_id, &journal))
            }
            ProvenanceExport(req) => {
                allowed(&req.project_id, &[chair, preprod])?;
                self.provenance(req)
            }
            ExportInterchange(req) => {
                allowed(&req.project_id, &[chair, preprod])?;
                self.export(req, token)
            }
            _ => Err(denied()),
        }?;
        Ok(Dispatch::Complete(Box::new(reply)))
    }
}
