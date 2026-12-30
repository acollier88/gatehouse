//! Agent-socket handling: the submit → decide → (maybe) execute pipeline.

use std::sync::Arc;

use base64::Engine;
use gatehouse_proto::{
    AgentMsg, ApprovalEnvelope, DaemonMsg, DecisionStatus, GateRequest, Operation, SigScheme, Tier,
};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::audit::now_unix;
use crate::ipc::{self, LocalListener};
use crate::state::Pending;
use crate::Ctx;

type Writer = Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Unpin + Send>>>;

async fn send(w: &Writer, msg: &DaemonMsg) {
    let mut line = serde_json::to_string(msg).expect("serializable");
    line.push('\n');
    let _ = w.lock().await.write_all(line.as_bytes()).await;
}

pub async fn run(listener: LocalListener, ctx: Arc<Ctx>) {
    loop {
        match ipc::accept(&listener).await {
            Ok((read, write)) => {
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    let w: Writer = Arc::new(tokio::sync::Mutex::new(write));
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        match serde_json::from_str::<AgentMsg>(&line) {
                            Ok(AgentMsg::Submit { request, execute }) => {
                                handle_submit(&w, &ctx, request, execute).await;
                            }
                            Err(e) => {
                                send(
                                    &w,
                                    &DaemonMsg::Error {
                                        message: format!("bad message: {e}"),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                });
            }
            Err(e) => {
                warn!("agent ipc accept failed: {e}");
            }
        }
    }
}

async fn handle_submit(w: &Writer, ctx: &Arc<Ctx>, mut request: GateRequest, execute: bool) {
    // Env passthrough is a policy decision, not the requester's. Narrow the
    // request *before* digesting so the summary every approver reads, and
    // the digest they approve, name exactly the variables that will pass.
    let wanted = std::mem::take(&mut request.env_allowlist);
    request.env_allowlist = ctx.policy.exec.effective_env(&wanted);
    if wanted.len() != request.env_allowlist.len() {
        let dropped: Vec<&String> = wanted
            .iter()
            .filter(|n| !request.env_allowlist.contains(n))
            .collect();
        warn!("dropping env vars not in policy [exec] env_passthrough: {dropped:?}");
    }
    let digest = match request.digest() {
        Ok(d) => d,
        Err(e) => {
            send(
                w,
                &DaemonMsg::Error {
                    message: e.to_string(),
                },
            )
            .await;
            return;
        }
    };
    let summary = request.summary();
    let (mut tier, mut rule) = ctx.policy.resolve(
        &request,
        gatehouse_proto::policy::Mode::from_execute(execute),
    );

    if grant_lifts(&ctx.policy, &ctx.state, tier, &request, execute) {
        tier = Tier::Allow;
        rule = "session grant".into();
    }

    let decision = |status| DaemonMsg::Decision {
        digest: digest.clone(),
        tier,
        status,
        summary: summary.clone(),
    };

    match tier {
        Tier::Deny => {
            info!("deny [{}] {summary} ({rule})", &digest[..8]);
            ctx.audit(&digest, &summary, tier, "denied", &rule);
            send(w, &decision(DecisionStatus::Denied)).await;
        }
        Tier::Allow => {
            info!("allow [{}] {summary} ({rule})", &digest[..8]);
            ctx.audit(&digest, &summary, tier, "allowed", &rule);
            send(w, &decision(DecisionStatus::Allowed)).await;
            if execute {
                run_child(w, &ctx.policy, &request).await;
            }
        }
        Tier::Ask | Tier::AskStrong => {
            let (tx, rx) = oneshot::channel();
            let nonce = new_nonce();
            let duplicate = {
                let mut pending = ctx.state.pending.lock().unwrap();
                if pending.contains_key(&digest) {
                    true
                } else {
                    pending.insert(
                        digest.clone(),
                        Pending {
                            request: request.clone(),
                            tier,
                            nonce: nonce.clone(),
                            submitted: std::time::Instant::now(),
                            tx,
                        },
                    );
                    false
                }
            };
            if duplicate {
                send(
                    w,
                    &DaemonMsg::Error {
                        message: "identical request already pending approval".into(),
                    },
                )
                .await;
                return;
            }
            ctx.audit(&digest, &summary, tier, "pending", &rule);
            send(w, &decision(DecisionStatus::Pending)).await;
            let _ = ctx.pending_wake.send(crate::PendingWake {
                digest_prefix: digest[..8].to_string(),
                summary: summary.clone(),
                tier: format!("{tier:?}").to_ascii_lowercase(),
                harness: request.harness.clone(),
            });
            let short = &digest[..8];
            if tier == Tier::AskStrong && ctx.passkeys_enrolled() {
                if let Some(url) = ctx.approval_url() {
                    // `short` is the verification code the approval page
                    // shows; the human compares the two.
                    warn!(
                        "APPROVAL NEEDED [{short}] {summary} — passkey required; \
                         confirm the approval page shows code {short}: {url}"
                    );
                    if ctx.auto_open {
                        open_browser(&url);
                    }
                } else {
                    warn!("APPROVAL NEEDED [{short}] {summary} — approval page not up yet");
                }
            } else {
                warn!("APPROVAL NEEDED [{short}] {summary} — run: gate approve {short}");
                if tier == Tier::AskStrong {
                    warn!(
                        "[{short}] tier is ask-strong but no passkey is enrolled; \
                         operator approval will be recorded as unattested \
                         (run `gate enroll` to fix)"
                    );
                }
            }

            let approval = match tokio::time::timeout(ctx.approval_timeout, rx).await {
                Ok(Ok(Some(envelope))) => {
                    // Bind the approval to this exact request before release.
                    let structurally_ok = envelope.check(&digest, now_unix()).is_ok();
                    let nonce_ok = envelope.nonce == nonce;
                    if !structurally_ok || !nonce_ok {
                        warn!("[{short}] approval envelope rejected (binding/expiry)");
                        None
                    } else {
                        Some(envelope)
                    }
                }
                Ok(Ok(None)) => None,
                // Sender dropped (daemon-side denial path) or timeout.
                Ok(Err(_)) => None,
                Err(_) => {
                    ctx.state.pending.lock().unwrap().remove(&digest);
                    warn!("[{short}] approval timed out; denying");
                    None
                }
            };

            // Defence in depth for the ctl-side check: an unattested envelope
            // never releases an ask-strong request while a passkey exists.
            let approval = approval.filter(|env| {
                let ok = !(tier == Tier::AskStrong
                    && env.scheme == SigScheme::None
                    && ctx.passkeys_enrolled());
                if !ok {
                    warn!(
                        "[{short}] unattested approval refused for ask-strong (passkey enrolled)"
                    );
                }
                ok
            });

            if let Some(envelope) = approval {
                let (outcome, via) = approval_audit_label(tier, &envelope);
                info!("{outcome} [{short}] {summary} via {via}");
                ctx.audit(&digest, &summary, tier, outcome, &via);
                send(w, &decision(DecisionStatus::Allowed)).await;
                if execute {
                    run_child(w, &ctx.policy, &request).await;
                }
            } else {
                info!("denied [{short}] {summary}");
                ctx.audit(&digest, &summary, tier, "denied", "operator");
                send(w, &decision(DecisionStatus::Denied)).await;
            }
        }
    }
}

/// Session grants lift `ask` to `allow` for exec ops and nothing else. They are
/// created over the ctl socket without any attestation, so letting one lift
/// `ask_strong` would let anything that reaches ctl (`gate grant "git push*"`)
/// stand in for the passkey. Deny is never lifted either.
///
/// Grants also cannot override `advisory_only`: if the same request would be
/// allowed in decision-only mode (hook / `gate ask`) but asks when the broker
/// would execute it, a grant must not turn that ask into an allow. Otherwise
/// `gate grant "git status*"` would put broker-run git back on the allow tier.
fn grant_lifts(
    policy: &gatehouse_proto::Policy,
    state: &crate::state::Shared,
    tier: Tier,
    request: &GateRequest,
    execute: bool,
) -> bool {
    if tier != Tier::Ask {
        return false;
    }
    if execute {
        let (advisory, _) = policy.resolve(request, gatehouse_proto::policy::Mode::DecisionOnly);
        if advisory == Tier::Allow {
            return false;
        }
    }
    match &request.op {
        Operation::Exec { argv, .. } => state.grant_matches_argv(argv),
        _ => false,
    }
}

/// Audit `(decision, via)` for a released request. Operator ctl approvals
/// carry no signature; an ask-strong one only happens when no passkey is
/// enrolled (the documented fallback) and gets its own decision string so
/// it cannot be mistaken for an attested release when reading the log.
fn approval_audit_label(tier: Tier, envelope: &ApprovalEnvelope) -> (&'static str, String) {
    match (envelope.scheme, tier) {
        (SigScheme::None, Tier::AskStrong) => (
            "approved-unattested",
            format!(
                "{} (unattested: ask-strong approved without a passkey; none enrolled)",
                envelope.key_id
            ),
        ),
        (SigScheme::None, _) => ("approved", format!("{} (unattested)", envelope.key_id)),
        (scheme, _) => ("approved", format!("{scheme:?}:{}", envelope.key_id)),
    }
}

/// Environment variables always passed through to children (from the
/// daemon's own environment), on top of the request's explicit allowlist.
/// `PATH` is not among them: children get the policy's trusted exec path.
const BASE_ENV: &[&str] = &["HOME", "TERM", "LANG", "USER", "SHELL", "TMPDIR"];

/// Broker-executes: the daemon runs the approved argv itself and streams
/// output back. The agent never gets to run the command in its own context.
///
/// The program is resolved by [`Policy::resolve_program`]: a bare name only
/// against the trusted `[exec] path`, never the daemon's `PATH` or the
/// request cwd; that resolved path is what gets executed.
async fn run_child(w: &Writer, policy: &gatehouse_proto::Policy, request: &GateRequest) {
    let Operation::Exec { argv, cwd } = &request.op else {
        return;
    };
    let Some(program) = argv.first().and_then(|p| policy.resolve_program(p, cwd)) else {
        send(
            w,
            &DaemonMsg::Error {
                message: format!(
                    "spawn failed: `{}` not found in the trusted exec path \
                     (policy [exec] path)",
                    argv.first().map(String::as_str).unwrap_or("")
                ),
            },
        )
        .await;
        send(w, &DaemonMsg::Exit { code: 127 }).await;
        return;
    };
    let mut cmd = tokio::process::Command::new(&program);
    // Keep the requested argv[0] as the child's argv[0] (busybox-style
    // multi-call binaries dispatch on it).
    #[cfg(unix)]
    cmd.arg0(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Ok(path) = std::env::join_paths(policy.exec_path()) {
        cmd.env("PATH", path);
    }
    // Re-filter here too, so no caller can hand run_child an unvetted list.
    let passed = policy.exec.effective_env(&request.env_allowlist);
    for key in BASE_ENV
        .iter()
        .copied()
        .chain(passed.iter().map(String::as_str))
    {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    // Own process group, so a timeout can kill everything the child spawned.
    #[cfg(unix)]
    cmd.process_group(0);
    // Start suspended so the child cannot spawn a grandchild before it is
    // assigned to a job object; resumed after assignment.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP);
    }

    #[cfg(windows)]
    let job = winjob::Job::new();

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            send(
                w,
                &DaemonMsg::Error {
                    message: format!("spawn failed: {e}"),
                },
            )
            .await;
            send(w, &DaemonMsg::Exit { code: 127 }).await;
            return;
        }
    };
    let pid = child.id();
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        if let Some(job) = &job {
            let _ = job.assign(child.as_raw_handle());
        }
        if let Some(pid) = pid {
            winjob::resume_process(pid);
        }
    }

    let limit = OutputLimit::new(policy.exec.max_output_bytes);
    let mut stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let (out_w, err_w) = (w.clone(), w.clone());
    let (out_l, err_l) = (limit.clone(), limit.clone());
    let mut out_task = tokio::spawn(async move {
        pump(&mut stdout, &out_w, false, &out_l).await;
    });
    let mut err_task = tokio::spawn(async move {
        pump(&mut stderr, &err_w, true, &err_l).await;
    });

    let timeout = std::time::Duration::from_secs(policy.exec.timeout_secs.max(1));
    let finished = tokio::time::timeout(timeout, async {
        let _ = (&mut out_task).await;
        let _ = (&mut err_task).await;
        child.wait().await
    })
    .await;
    let code = match finished {
        Ok(status) => status.ok().map(exit_code).unwrap_or(-1),
        Err(_) => {
            #[cfg(windows)]
            if let Some(job) = &job {
                job.terminate();
            }
            kill_tree(pid, &mut child).await;
            out_task.abort();
            err_task.abort();
            warn!("child timed out after {}s; killed", timeout.as_secs());
            let note = format!(
                "\n[gatehouse: killed after {}s timeout (policy [exec] timeout_secs)]\n",
                timeout.as_secs()
            );
            send(w, &stderr_msg(note.as_bytes())).await;
            EXIT_TIMED_OUT
        }
    };
    send(w, &DaemonMsg::Exit { code }).await;
}

/// Exit code reported when the broker killed the child for running too
/// long, matching coreutils `timeout(1)`.
pub const EXIT_TIMED_OUT: i32 = 124;

/// Exit code for a status, with Unix signals mapped to `128 + signo` like a
/// shell does (otherwise a signal death has no code and looked like 0 to
/// `gate`, which clamps negatives).
fn exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    status.code().unwrap_or(-1)
}

/// Kill the child and, on Unix, its whole process group (the child was
/// made a group leader at spawn). On Windows the job object is terminated
/// by the caller before this runs; this still kills the direct child as a
/// fallback if job assignment failed.
async fn kill_tree(pid: Option<u32>, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = pid.and_then(|p| i32::try_from(p).ok()) {
        // SAFETY: plain syscall; a negative pid addresses the process group.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// Windows job-object helpers: assign the suspended child, then resume it,
/// and on timeout terminate every process in the job.
#[cfg(windows)]
mod winjob {
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::RawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    pub struct Job(HANDLE);

    // The handle is only used from the submit task that created it.
    unsafe impl Send for Job {}

    impl Job {
        pub fn new() -> Option<Self> {
            unsafe {
                let h = CreateJobObjectW(ptr::null(), ptr::null());
                if h.is_null() {
                    None
                } else {
                    Some(Job(h))
                }
            }
        }

        pub fn assign(&self, process: RawHandle) -> bool {
            unsafe { AssignProcessToJobObject(self.0, process as HANDLE) != 0 }
        }

        pub fn terminate(&self) {
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub fn resume_process(pid: u32) {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap.is_null() {
                return;
            }
            let mut te: THREADENTRY32 = zeroed();
            te.dwSize = size_of::<THREADENTRY32>() as u32;
            if Thread32First(snap, &mut te) != 0 {
                loop {
                    if te.th32OwnerProcessID == pid {
                        let th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                        if !th.is_null() {
                            ResumeThread(th);
                            CloseHandle(th);
                        }
                    }
                    if Thread32Next(snap, &mut te) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
    }
}

/// Combined stdout+stderr byte budget shared by both pumps.
#[derive(Clone)]
struct OutputLimit {
    max: u64,
    used: Arc<std::sync::atomic::AtomicU64>,
    marked: Arc<std::sync::atomic::AtomicBool>,
}

impl OutputLimit {
    fn new(max: u64) -> Self {
        Self {
            max,
            used: Arc::default(),
            marked: Arc::default(),
        }
    }

    /// How many of the next `n` bytes may still be forwarded.
    fn take(&self, n: usize) -> usize {
        use std::sync::atomic::Ordering;
        let before = self.used.fetch_add(n as u64, Ordering::SeqCst);
        self.max.saturating_sub(before).min(n as u64) as usize
    }

    /// True exactly once, the first time output is cut.
    fn first_truncation(&self) -> bool {
        !self.marked.swap(true, std::sync::atomic::Ordering::SeqCst)
    }
}

fn stderr_msg(bytes: &[u8]) -> DaemonMsg {
    DaemonMsg::Stderr {
        b64: base64::engine::general_purpose::STANDARD.encode(bytes),
    }
}

async fn pump<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    w: &Writer,
    is_err: bool,
    limit: &OutputLimit,
) {
    use tokio::io::AsyncReadExt;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut buf = vec![0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let keep = limit.take(n);
                if keep > 0 {
                    let data = b64.encode(&buf[..keep]);
                    let msg = if is_err {
                        DaemonMsg::Stderr { b64: data }
                    } else {
                        DaemonMsg::Stdout { b64: data }
                    };
                    send(w, &msg).await;
                }
                // Past the cap: keep draining so the child never blocks on a
                // full pipe (the timeout bounds how long that can go on).
                if keep < n && limit.first_truncation() {
                    let note = format!(
                        "\n[gatehouse: output truncated at {} bytes (policy [exec] max_output_bytes)]\n",
                        limit.max
                    );
                    send(w, &stderr_msg(note.as_bytes())).await;
                }
            }
        }
    }
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// Unpredictable per pending approval: the nonce feeds the derived WebAuthn
/// ceremony challenge, so guessing it would let a challenge be precomputed.
fn new_nonce() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    use gatehouse_proto::{CtlMsg, CtlResp, Policy};
    use tokio::io::AsyncReadExt;

    use crate::state::Grant;

    fn default_policy() -> Policy {
        toml::from_str(gatehouse_proto::policy::DEFAULT_POLICY).unwrap()
    }

    fn exec(argv: &[&str]) -> GateRequest {
        GateRequest {
            harness: "test".into(),
            session_id: "s".into(),
            env_allowlist: vec![],
            op: Operation::Exec {
                argv: argv.iter().map(|s| s.to_string()).collect(),
                cwd: std::env::temp_dir().to_string_lossy().into_owned(),
            },
        }
    }

    /// Run one submit to completion and return every message the daemon sent.
    async fn submit(ctx: &Arc<Ctx>, req: GateRequest, execute: bool) -> Vec<DaemonMsg> {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let w: Writer = Arc::new(tokio::sync::Mutex::new(Box::new(server)));
        handle_submit(&w, ctx, req, execute).await;
        drop(w);
        let mut buf = String::new();
        client.read_to_string(&mut buf).await.unwrap();
        buf.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn statuses(msgs: &[DaemonMsg]) -> Vec<(Tier, DecisionStatus)> {
        msgs.iter()
            .filter_map(|m| match m {
                DaemonMsg::Decision { tier, status, .. } => Some((*tier, *status)),
                _ => None,
            })
            .collect()
    }

    fn grant(ctx: &Arc<Ctx>, glob: &str) -> CtlResp {
        crate::ctl::handle(
            ctx,
            CtlMsg::Grant {
                argv_glob: glob.into(),
                ttl_secs: 60,
            },
            Instant::now(),
        )
    }

    fn last_audit_decision(path: &std::path::Path) -> (String, String) {
        let text = std::fs::read_to_string(path).unwrap();
        let v: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        (
            v["decision"].as_str().unwrap().to_string(),
            v["rule"].as_str().unwrap().to_string(),
        )
    }

    /// Regression: `gate grant "*"` used to lift every ask-strong request to
    /// allow, bypassing the passkey entirely.
    #[tokio::test]
    async fn grant_star_is_rejected() {
        let (ctx, _) = crate::test_ctx(default_policy(), Duration::from_millis(100), vec![]);
        assert!(matches!(grant(&ctx, "*"), CtlResp::Error { .. }));
        assert!(matches!(grant(&ctx, "* *"), CtlResp::Error { .. }));
        assert!(ctx.state.grant_snapshot().is_empty());
    }

    #[tokio::test]
    async fn grants_never_lift_ask_strong() {
        let (ctx, _) = crate::test_ctx(default_policy(), Duration::from_millis(100), vec![]);
        // A validated grant naming the program exactly...
        assert!(matches!(grant(&ctx, "git push*"), CtlResp::Ok { .. }));
        // ...and even a `*` grant planted behind validation's back.
        ctx.state.grants.lock().unwrap().push(Grant {
            argv_glob: "*".into(),
            expires: Instant::now() + Duration::from_secs(60),
        });
        let msgs = submit(&ctx, exec(&["git", "push", "origin", "main"]), false).await;
        assert_eq!(
            statuses(&msgs),
            vec![
                (Tier::AskStrong, DecisionStatus::Pending),
                (Tier::AskStrong, DecisionStatus::Denied)
            ],
            "ask-strong must stay pending and time out, never be granted"
        );
        // Deny is not liftable either.
        let msgs = submit(&ctx, exec(&["sudo", "ls"]), false).await;
        assert_eq!(statuses(&msgs), vec![(Tier::Deny, DecisionStatus::Denied)]);
    }

    /// Regression: broker-executed git in an agent-writable repo is code
    /// execution via repo config, so `gate run -- git status` must not be
    /// auto-allowed; the advisory decision (hook mode) still is.
    #[tokio::test]
    async fn broker_run_git_asks_but_advisory_git_allows() {
        let (ctx, _) = crate::test_ctx(default_policy(), Duration::from_millis(100), vec![]);
        let msgs = submit(&ctx, exec(&["git", "status"]), true).await;
        assert_eq!(
            statuses(&msgs),
            vec![
                (Tier::Ask, DecisionStatus::Pending),
                (Tier::Ask, DecisionStatus::Denied)
            ]
        );
        assert!(exit_of(&msgs).is_none(), "nothing may have been executed");
        let msgs = submit(&ctx, exec(&["git", "status"]), false).await;
        assert_eq!(
            statuses(&msgs),
            vec![(Tier::Allow, DecisionStatus::Allowed)]
        );
    }

    #[tokio::test]
    async fn grants_still_lift_plain_ask() {
        let (ctx, _) = crate::test_ctx(default_policy(), Duration::from_millis(100), vec![]);
        assert!(matches!(grant(&ctx, "frobnicate *"), CtlResp::Ok { .. }));
        let msgs = submit(&ctx, exec(&["frobnicate", "x"]), false).await;
        assert_eq!(
            statuses(&msgs),
            vec![(Tier::Allow, DecisionStatus::Allowed)]
        );
    }

    /// A grant must not undo `advisory_only`: broker-run `git status` asks
    /// even when `gate grant "git status*"` is live.
    #[tokio::test]
    async fn grants_do_not_override_advisory_only() {
        let (ctx, _) = crate::test_ctx(default_policy(), Duration::from_millis(100), vec![]);
        assert!(matches!(grant(&ctx, "git status*"), CtlResp::Ok { .. }));
        let msgs = submit(&ctx, exec(&["git", "status"]), true).await;
        assert_eq!(
            statuses(&msgs),
            vec![
                (Tier::Ask, DecisionStatus::Pending),
                (Tier::Ask, DecisionStatus::Denied)
            ],
            "grant must not auto-allow broker-executed git status"
        );
        assert!(exit_of(&msgs).is_none(), "nothing may have been executed");
        // Advisory git status is already allow; the grant is irrelevant.
        let msgs = submit(&ctx, exec(&["git", "status"]), false).await;
        assert_eq!(
            statuses(&msgs),
            vec![(Tier::Allow, DecisionStatus::Allowed)]
        );
    }

    /// Spawn a submit, wait for it to be pending, return its digest.
    async fn spawn_pending(
        ctx: &Arc<Ctx>,
        req: GateRequest,
    ) -> (String, tokio::task::JoinHandle<Vec<DaemonMsg>>) {
        let digest = req.digest().unwrap();
        let c = ctx.clone();
        let task = tokio::spawn(async move { submit(&c, req, false).await });
        for _ in 0..200 {
            if ctx.state.pending.lock().unwrap().contains_key(&digest) {
                return (digest, task);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("request never became pending");
    }

    /// No passkey enrolled: ctl approval of ask-strong is the documented
    /// fallback, and the audit log must say it was unattested.
    #[tokio::test]
    async fn unattested_ask_strong_approval_is_labelled_in_audit() {
        let (ctx, audit) = crate::test_ctx(default_policy(), Duration::from_secs(5), vec![]);
        let (digest, task) = spawn_pending(&ctx, exec(&["git", "push"])).await;
        let resp = crate::ctl::handle(
            &ctx,
            CtlMsg::Approve {
                digest_prefix: digest[..8].into(),
            },
            Instant::now(),
        );
        assert!(matches!(resp, CtlResp::Ok { .. }), "{resp:?}");
        let msgs = task.await.unwrap();
        assert_eq!(statuses(&msgs).last().unwrap().1, DecisionStatus::Allowed);
        let (decision, rule) = last_audit_decision(&audit);
        assert_eq!(decision, "approved-unattested");
        assert!(rule.contains("unattested"), "{rule}");
    }

    #[tokio::test]
    async fn unattested_plain_ask_approval_says_so_in_audit() {
        let (ctx, audit) = crate::test_ctx(default_policy(), Duration::from_secs(5), vec![]);
        let (digest, task) = spawn_pending(&ctx, exec(&["frobnicate"])).await;
        crate::ctl::handle(
            &ctx,
            CtlMsg::Approve {
                digest_prefix: digest[..8].into(),
            },
            Instant::now(),
        );
        task.await.unwrap();
        let (decision, rule) = last_audit_decision(&audit);
        assert_eq!(decision, "approved");
        assert_eq!(rule, "operator-ctl (unattested)");
    }

    fn stdout_of(msgs: &[DaemonMsg]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD;
        msgs.iter()
            .filter_map(|m| match m {
                DaemonMsg::Stdout { b64: d } => Some(b64.decode(d).unwrap()),
                _ => None,
            })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .collect()
    }

    fn exit_of(msgs: &[DaemonMsg]) -> Option<i32> {
        msgs.iter().find_map(|m| match m {
            DaemonMsg::Exit { code } => Some(*code),
            _ => None,
        })
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("gh-srv-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Plant a program named `name` in `dir`. Unix gets a shell script;
    /// Windows gets a tiny rustc-built `.exe` (`win_src`).
    fn plant_prog(dir: &std::path::Path, name: &str, unix_body: &str, win_src: &str) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = win_src;
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{unix_body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        {
            let _ = unix_body;
            let src = dir.join(format!("{name}.rs"));
            std::fs::write(&src, win_src).unwrap();
            let exe = dir.join(format!("{name}.exe"));
            let status = std::process::Command::new("rustc")
                .args(["--edition", "2021", "-o"])
                .arg(&exe)
                .arg(&src)
                .status()
                .expect("rustc must be on PATH to build Windows test programs");
            assert!(status.success(), "rustc failed for {name}");
        }
    }

    fn process_alive(pid: u32) -> bool {
        #[cfg(unix)]
        {
            libc::pid_t::try_from(pid)
                .ok()
                .is_some_and(|p| unsafe { libc::kill(p, 0) } == 0)
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, FALSE};
            use windows_sys::Win32::System::Threading::{
                GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            };
            unsafe {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if h.is_null() {
                    return false;
                }
                let mut code = 0u32;
                let ok = GetExitCodeProcess(h, &mut code);
                CloseHandle(h);
                ok != 0 && code == 259 // STILL_ACTIVE
            }
        }
    }

    /// The broker executes the trusted-path resolution of a bare name, never
    /// a same-named file in the requester's cwd, and children get the
    /// trusted path as PATH rather than the daemon's.
    #[tokio::test]
    async fn run_child_executes_the_trusted_program() {
        let trusted = scratch("trusted");
        let cwd = scratch("cwd");
        plant_prog(
            &trusted,
            "frob",
            "echo trusted:$PATH",
            r#"fn main() { println!("trusted:{}", std::env::var("PATH").unwrap_or_default()); }"#,
        );
        plant_prog(
            &cwd,
            "frob",
            "echo pwned",
            r#"fn main() { println!("pwned"); }"#,
        );
        let mut policy: Policy = toml::from_str(
            r#"
            [[rules]]
            name = "frob"
            tier = "allow"
            argv0 = ["frob"]
            "#,
        )
        .unwrap();
        policy.exec.path = vec![trusted.to_string_lossy().into_owned()];
        let (ctx, _) = crate::test_ctx(policy, Duration::from_millis(100), vec![]);
        let mut req = exec(&["frob"]);
        if let Operation::Exec { cwd: c, .. } = &mut req.op {
            *c = cwd.to_string_lossy().into_owned();
        }
        let msgs = submit(&ctx, req, true).await;
        assert_eq!(
            stdout_of(&msgs).trim(),
            format!("trusted:{}", trusted.display())
        );
        assert_eq!(exit_of(&msgs), Some(0));

        // `./frob` is not the allow rule's frob: it falls to ask, and times out.
        let mut req = exec(&["./frob"]);
        if let Operation::Exec { cwd: c, .. } = &mut req.op {
            *c = cwd.to_string_lossy().into_owned();
        }
        let msgs = submit(&ctx, req, true).await;
        assert_eq!(statuses(&msgs).last().unwrap().1, DecisionStatus::Denied);
        assert!(stdout_of(&msgs).is_empty());
    }

    fn stderr_of(msgs: &[DaemonMsg]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD;
        msgs.iter()
            .filter_map(|m| match m {
                DaemonMsg::Stderr { b64: d } => Some(b64.decode(d).unwrap()),
                _ => None,
            })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .collect()
    }

    /// A policy allowing one test program, run from a trusted temp dir (plus
    /// the system dirs so a Unix script can use sleep/echo).
    fn prog_policy(
        name: &str,
        unix_body: &str,
        win_src: &str,
        exec_toml: &str,
    ) -> (Policy, std::path::PathBuf) {
        let trusted = scratch("bin");
        plant_prog(&trusted, name, unix_body, win_src);
        let mut policy: Policy = toml::from_str(&format!(
            "[exec]\n{exec_toml}\n[[rules]]\nname = \"t\"\ntier = \"allow\"\nargv0 = [\"{name}\"]\n"
        ))
        .unwrap();
        let mut path = vec![trusted.to_string_lossy().into_owned()];
        #[cfg(unix)]
        path.extend(["/bin".to_string(), "/usr/bin".to_string()]);
        #[cfg(windows)]
        {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            path.push(format!(r"{root}\System32"));
        }
        policy.exec.path = path;
        (policy, trusted)
    }

    /// Issue #10: a child that never exits is killed, with its descendants,
    /// and the requester sees exit 124 plus a note on stderr.
    #[tokio::test]
    async fn timeout_kills_child_and_its_process_group() {
        let pidfile = scratch("pid").join("grandchild.pid");
        let pidfile_s = pidfile.to_string_lossy().into_owned();
        let unix_body = format!("sleep 300 &\necho $! > {pidfile_s}\nsleep 300");
        let win_src = r#"
            fn main() {
                if std::env::args().nth(1).as_deref() == Some("--sleep") {
                    std::thread::sleep(std::time::Duration::from_secs(300));
                    return;
                }
                let pidfile = std::env::args().nth(1).expect("pidfile");
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("--sleep")
                    .spawn()
                    .unwrap();
                std::fs::write(&pidfile, child.id().to_string()).unwrap();
                std::thread::sleep(std::time::Duration::from_secs(300));
            }
        "#;
        let (policy, _) = prog_policy("hang", &unix_body, win_src, "timeout_secs = 1");
        let (ctx, _) = crate::test_ctx(policy, Duration::from_millis(100), vec![]);
        let started = Instant::now();
        let req = {
            #[cfg(windows)]
            {
                let mut req = exec(&["hang"]);
                if let Operation::Exec { argv, .. } = &mut req.op {
                    argv.push(pidfile_s.clone());
                }
                req
            }
            #[cfg(not(windows))]
            {
                exec(&["hang"])
            }
        };
        let msgs = submit(&ctx, req, true).await;
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(exit_of(&msgs), Some(EXIT_TIMED_OUT));
        assert!(
            stderr_of(&msgs).contains("killed after 1s timeout"),
            "{msgs:?}"
        );

        let grandchild: u32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut alive = true;
        for _ in 0..100 {
            if !process_alive(grandchild) {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !alive,
            "background grandchild {grandchild} survived the timeout"
        );
    }

    #[tokio::test]
    async fn output_is_capped_with_a_marker() {
        let (policy, _) = prog_policy(
            "chatty",
            "i=0; while [ $i -lt 2000 ]; do echo 0123456789; i=$((i+1)); done; echo done >&2",
            r#"
            fn main() {
                for _ in 0..2000 { println!("0123456789"); }
                eprintln!("done");
            }
            "#,
            "max_output_bytes = 100",
        );
        let (ctx, _) = crate::test_ctx(policy, Duration::from_millis(100), vec![]);
        let msgs = submit(&ctx, exec(&["chatty"]), true).await;
        let out = stdout_of(&msgs);
        assert_eq!(out.len(), 100, "stdout should be cut at the cap");
        let err = stderr_of(&msgs);
        assert!(err.contains("output truncated at 100 bytes"), "{err}");
        assert!(!err.contains("done"), "stderr counts toward the same cap");
        // The child ran to completion (drained, not blocked or killed).
        assert_eq!(exit_of(&msgs), Some(0));
    }

    /// Env passthrough: only names the policy lists reach the child, and the
    /// decision summary (what approvers read) names exactly those.
    #[tokio::test]
    async fn env_passthrough_is_filtered_by_policy_and_shown_in_summary() {
        // Edition 2021: set_var is safe; names are unique to this test.
        std::env::set_var("GH_TEST_PASS_OK", "visible");
        std::env::set_var("GH_TEST_PASS_SECRET", "leaked");
        let (policy, _) = prog_policy(
            "envy",
            "echo ok=$GH_TEST_PASS_OK secret=$GH_TEST_PASS_SECRET path=$PATH",
            r#"
            fn main() {
                let ok = std::env::var("GH_TEST_PASS_OK").unwrap_or_default();
                let secret = std::env::var("GH_TEST_PASS_SECRET").unwrap_or_default();
                let path = std::env::var("PATH").unwrap_or_default();
                println!("ok={ok} secret={secret} path={path}");
            }
            "#,
            "env_passthrough = [\"GH_TEST_PASS_OK\"]",
        );
        let (ctx, _) = crate::test_ctx(policy, Duration::from_millis(100), vec![]);
        let mut req = exec(&["envy"]);
        req.env_allowlist = vec![
            "GH_TEST_PASS_SECRET".into(),
            "GH_TEST_PASS_OK".into(),
            "PATH".into(),
        ];
        let msgs = submit(&ctx, req, true).await;
        let out = stdout_of(&msgs);
        assert!(out.starts_with("ok=visible secret="), "{out}");
        assert!(!out.contains("leaked"));
        let summary = msgs
            .iter()
            .find_map(|m| match m {
                DaemonMsg::Decision { summary, .. } => Some(summary.clone()),
                _ => None,
            })
            .unwrap();
        assert!(summary.ends_with("with env GH_TEST_PASS_OK"), "{summary}");
        assert!(!summary.contains("SECRET"));
    }

    #[test]
    fn signal_deaths_are_not_reported_as_success() {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(exit_code(std::process::ExitStatus::from_raw(9)), 128 + 9);
            assert_eq!(exit_code(std::process::ExitStatus::from_raw(3 << 8)), 3);
        }
    }

    /// With a passkey enrolled the ctl path refuses ask-strong, and an
    /// unattested envelope pushed straight at the waiter is refused too.
    #[tokio::test]
    async fn passkey_enrolled_refuses_unattested_ask_strong() {
        let pk = crate::relay_client::tests::synthetic_passkey();
        let (ctx, audit) = crate::test_ctx(default_policy(), Duration::from_secs(5), vec![pk]);
        let (digest, task) = spawn_pending(&ctx, exec(&["git", "push"])).await;
        let resp = crate::ctl::handle(
            &ctx,
            CtlMsg::Approve {
                digest_prefix: digest[..8].into(),
            },
            Instant::now(),
        );
        assert!(matches!(resp, CtlResp::Error { .. }), "{resp:?}");

        let (_, pending) = ctx.state.take_pending(&digest).unwrap();
        let now = crate::audit::now_unix();
        let _ = pending.tx.send(Some(ApprovalEnvelope {
            digest: digest.clone(),
            nonce: pending.nonce.clone(),
            issued_at: now,
            expires_at: now + 60,
            key_id: "operator-ctl".into(),
            scheme: SigScheme::None,
            sig: String::new(),
        }));
        let msgs = task.await.unwrap();
        assert_eq!(statuses(&msgs).last().unwrap().1, DecisionStatus::Denied);
        assert_eq!(last_audit_decision(&audit).0, "denied");
    }
}
