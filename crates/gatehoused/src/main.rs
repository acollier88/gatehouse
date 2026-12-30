mod apns;
mod audit;
mod binding;
mod certs;
mod ctl;
mod devices;
mod enroll;
mod ipc;
mod phone;
mod policy;
mod relay;
mod relay_client;
mod server;
mod setup;
mod state;
mod web;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use gatehouse_proto::{paths, Tier};
use tracing::{info, warn};
use webauthn_rs::prelude::Passkey;

use audit::Audit;
use phone::load_phone_passkeys;
use policy::Policy;
use relay_client::DialConfig;
use state::Shared;

#[derive(Parser)]
#[command(name = "gatehoused", about = "Gatehouse approval broker daemon")]
struct Args {
    #[command(subcommand)]
    cmd: Option<Cmd>,

    /// Seconds a pending request waits for approval before being denied.
    #[arg(long, default_value_t = 300, global = true)]
    approval_timeout_secs: u64,
    /// Don't auto-open the approval page when an ask-strong request arrives.
    #[arg(long, global = true)]
    no_open: bool,
    /// Dial out to a phone approval relay (mTLS daemon URL, or phone URL with --relay-token).
    #[arg(long, global = true)]
    relay_url: Option<String>,
    /// Device enrollment token for hosted / token-auth relays.
    #[arg(long, global = true)]
    relay_token: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate mTLS certs + phone token for the approval relay.
    ///
    /// Interactive when run in a TTY with no host flags: detects Tailscale
    /// and asks whether to use it. Re-run with `--force` to change URLs later.
    RelayInit {
        /// WebAuthn RP ID (hostname phones will see).
        #[arg(long)]
        rp_id: Option<String>,
        /// Public origin phones use, e.g. https://box.tailnet.ts.net:8787
        #[arg(long)]
        origin: Option<String>,
        /// Auto-fill rp_id/origin from `tailscale status` MagicDNS name.
        #[arg(long)]
        tailscale: bool,
        /// Hosted / integrator mode (token daemon auth on the phone port).
        #[arg(long)]
        hosted: bool,
        /// Daemon control-plane auth: mtls | token | both.
        #[arg(long)]
        daemon_auth: Option<String>,
        /// Port embedded in the generated https:// origin (default 8787).
        #[arg(long, default_value_t = 8787)]
        phone_port: u16,
        /// Port suggested for --relay-url (default 8788).
        #[arg(long, default_value_t = 8788)]
        daemon_port: u16,
        /// Phone HTTPS listen address stored in config.
        #[arg(long, default_value = "0.0.0.0:8787")]
        listen: String,
        /// Daemon mTLS listen address stored in config.
        #[arg(long, default_value = "0.0.0.0:8788")]
        daemon_listen: String,
        /// Overwrite existing material (re-setup / change hostname).
        #[arg(long)]
        force: bool,
        /// Keep the existing phone URL token when re-running with --force.
        #[arg(long)]
        keep_token: bool,
        /// Never prompt (scripts); requires --tailscale or --rp-id/--origin.
        #[arg(long)]
        yes: bool,
    },
    /// Print the current relay phone URL and transport.
    RelayShow,
    /// Run the phone approval relay (PWA + mTLS / token daemon port).
    Relay {
        #[arg(long, default_value = "0.0.0.0:8787")]
        listen: String,
        #[arg(long, default_value = "0.0.0.0:8788")]
        daemon_listen: String,
    },
    /// Enroll a broker device for token-auth / hosted relays (run on relay host).
    DeviceEnroll {
        #[arg(long, default_value = "laptop")]
        label: String,
        /// HTTPS base the daemon will dial (usually the phone origin).
        #[arg(long)]
        endpoint: Option<String>,
        /// Also write `device.json` (daemon credential) locally.
        #[arg(long)]
        write: bool,
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// Write `device.json` for an already-enrolled device_id.
    DeviceCred {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// List enrolled relay devices.
    DeviceList,
}

pub struct Ctx {
    pub policy: Policy,
    pub state: Shared,
    pub approval_timeout: Duration,
    pub passkeys: Mutex<Vec<Passkey>>,
    pub phone_passkeys: Mutex<Vec<Passkey>>,
    pub http: OnceLock<web::HttpInfo>,
    /// Phone console URL when a relay is configured (`origin/?t=token`).
    pub phone_url: OnceLock<String>,
    /// One-time codes gating passkey enrollment on both approval channels.
    pub enroll_codes: enroll::EnrollCodes,
    pub auto_open: bool,
    audit: Mutex<Audit>,
    /// Best-effort APNs wake. Subscribers (relay client) must not treat this as approval.
    pub pending_wake: tokio::sync::broadcast::Sender<PendingWake>,
}

#[derive(Clone, Debug)]
pub struct PendingWake {
    pub digest_prefix: String,
    pub summary: String,
    pub tier: String,
    pub harness: String,
}

impl Ctx {
    pub fn passkeys_enrolled(&self) -> bool {
        !self.passkeys.lock().unwrap().is_empty() || !self.phone_passkeys.lock().unwrap().is_empty()
    }

    /// Prefer the phone relay URL when available; else localhost page.
    pub fn approval_url(&self) -> Option<String> {
        if let Some(u) = self.phone_url.get() {
            return Some(u.clone());
        }
        self.http.get().map(|i| web::page_url(i.port, &i.token))
    }
}

fn load_passkeys() -> Vec<Passkey> {
    std::fs::read_to_string(paths::passkeys_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn save_passkeys(keys: &[Passkey]) {
    let path = paths::passkeys_path();
    let write = || -> anyhow::Result<()> {
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, serde_json::to_string_pretty(keys)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    };
    if let Err(e) = write() {
        warn!("failed to persist passkeys: {e}");
    }
}

impl Ctx {
    /// Audit failures are logged, never fatal: refusing to work because the
    /// log disk hiccuped would just teach users to disable the broker.
    pub fn audit(&self, digest: &str, summary: &str, tier: Tier, decision: &str, rule: &str) {
        if let Err(e) = self
            .audit
            .lock()
            .unwrap()
            .record(digest, summary, tier, decision, rule)
        {
            warn!("audit write failed: {e}");
        }
    }
}

/// A daemon context for unit tests: no listeners, audit log in a fresh temp
/// dir (returned so tests can read it back).
#[cfg(test)]
pub fn test_ctx(
    policy: Policy,
    approval_timeout: Duration,
    passkeys: Vec<Passkey>,
) -> (Arc<Ctx>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("gatehouse-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("audit.jsonl");
    let ctx = Arc::new(Ctx {
        policy,
        state: Shared::default(),
        approval_timeout,
        passkeys: Mutex::new(passkeys),
        phone_passkeys: Mutex::new(vec![]),
        http: OnceLock::new(),
        phone_url: OnceLock::new(),
        enroll_codes: enroll::EnrollCodes::default(),
        auto_open: false,
        audit: Mutex::new(Audit::open(&audit_path).unwrap()),
        pending_wake: tokio::sync::broadcast::channel(8).0,
    });
    (ctx, audit_path)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // rustls 0.23 requires an explicit process-wide provider when more than
    // one backend is linked (ring via us, aws-lc via transitive deps).
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_target(false)
        .compact()
        .init();
    let args = Args::parse();

    match args.cmd {
        Some(Cmd::RelayInit {
            rp_id,
            origin,
            tailscale,
            hosted,
            daemon_auth,
            phone_port,
            daemon_port,
            listen,
            daemon_listen,
            force,
            keep_token,
            yes,
        }) => setup::run_relay_init(setup::InitOpts {
            rp_id,
            origin,
            listen,
            daemon_listen,
            phone_port,
            daemon_port,
            tailscale,
            hosted,
            daemon_auth,
            force,
            keep_token,
            yes,
        }),
        Some(Cmd::RelayShow) => setup::show_relay(),
        Some(Cmd::Relay {
            listen,
            daemon_listen,
        }) => {
            let listen: SocketAddr = listen.parse()?;
            let daemon_listen: SocketAddr = daemon_listen.parse()?;
            relay::run(listen, daemon_listen).await
        }
        Some(Cmd::DeviceEnroll {
            label,
            endpoint,
            write,
            dest,
        }) => {
            let _ = devices::require_relay_config()?;
            let rec = devices::enroll(&label)?;
            let endpoint = endpoint.unwrap_or_else(|| {
                certs::RelayMaterial::load()
                    .map(|m| m.config.origin.clone())
                    .unwrap_or_else(|_| "https://YOUR_RELAY_HOST:8787".into())
            });
            if write {
                devices::write_daemon_cred(&rec, &endpoint, dest.as_deref())?;
            } else {
                devices::print_pair_instructions(&rec, &endpoint);
            }
            Ok(())
        }
        Some(Cmd::DeviceCred {
            device_id,
            endpoint,
            write,
            dest,
        }) => {
            let rec = devices::find(&device_id)?;
            if write {
                devices::write_daemon_cred(&rec, &endpoint, dest.as_deref())?;
            } else {
                devices::print_pair_instructions(&rec, &endpoint);
            }
            Ok(())
        }
        Some(Cmd::DeviceList) => devices::list(),
        None => run_daemon(args).await,
    }
}

/// Write the current default if none exists. If the on-disk file is the
/// unmodified pre-hardening default, replace it (keeping a backup) so
/// existing installs pick up the tightened allow rules. Customised files
/// are left alone; stale allow-tier holes are warned about instead.
fn load_or_install_policy(policy_path: &std::path::Path) -> anyhow::Result<Policy> {
    if !policy_path.exists() {
        std::fs::create_dir_all(policy_path.parent().unwrap())?;
        std::fs::write(policy_path, policy::DEFAULT_POLICY)?;
        info!("wrote default policy to {}", policy_path.display());
    } else {
        let text = std::fs::read_to_string(policy_path)?;
        if policy::is_pre_hardening_default(&text) {
            let bak = policy_path.with_file_name("policy.toml.pre-hardening");
            std::fs::write(&bak, text.as_bytes())?;
            std::fs::write(policy_path, policy::DEFAULT_POLICY)?;
            warn!(
                "replaced unmodified pre-hardening policy at {} with the current \
                 default (backup {}); broker-run git now asks and file readers \
                 are confined to the workspace",
                policy_path.display(),
                bak.display()
            );
        }
    }
    let policy = Policy::load(policy_path)?;
    for w in policy::stale_allow_rule_warnings(&policy) {
        warn!("policy {}: {w}", policy_path.display());
    }
    for p in policy.writable_exec_path_entries() {
        warn!(
            "policy [exec] path {} is group- or world-writable and will be ignored",
            p.display()
        );
    }
    Ok(policy)
}

async fn run_daemon(args: Args) -> anyhow::Result<()> {
    let policy_path = paths::policy_path();
    let policy = load_or_install_policy(&policy_path)?;
    info!(
        "policy loaded: {} rules, default tier {}",
        policy.rules.len(),
        policy.default_tier
    );

    std::fs::create_dir_all(paths::runtime_dir())?;
    let (agent, agent_ep) = ipc::bind_agent().await?;
    let (ctl, ctl_ep) = ipc::bind_ctl().await?;
    info!("audit log: {}", paths::audit_path().display());

    let passkeys = load_passkeys();
    let phone_passkeys = load_phone_passkeys();
    info!(
        "passkeys enrolled: local={} phone={}",
        passkeys.len(),
        phone_passkeys.len()
    );
    let ctx = Arc::new(Ctx {
        policy,
        state: Shared::default(),
        approval_timeout: Duration::from_secs(args.approval_timeout_secs),
        passkeys: Mutex::new(passkeys),
        phone_passkeys: Mutex::new(phone_passkeys),
        http: OnceLock::new(),
        phone_url: OnceLock::new(),
        enroll_codes: enroll::EnrollCodes::default(),
        auto_open: !args.no_open,
        audit: Mutex::new(Audit::open(&paths::audit_path())?),
        pending_wake: tokio::sync::broadcast::channel(32).0,
    });

    let started = Instant::now();
    let dial = DialConfig::resolve(args.relay_url.clone(), args.relay_token.clone())?;
    if dial.is_some() {
        info!("relay dial-out configured");
    }
    tokio::select! {
        _ = server::run(agent, ctx.clone()) => {}
        _ = ctl::run(ctl, ctx.clone(), started) => {}
        r = web::run(ctx.clone()) => {
            if let Err(e) = r {
                warn!("web server exited: {e}");
            }
        }
        r = async {
            if let Some(cfg) = dial {
                relay_client::run(ctx.clone(), cfg).await
            } else {
                std::future::pending::<anyhow::Result<()>>().await
            }
        } => {
            if let Err(e) = r {
                warn!("relay client exited: {e}");
            }
        }
        _ = tokio::signal::ctrl_c() => {
            info!("shutting down");
        }
    }
    let _ = std::fs::remove_file(paths::http_info_path());
    ipc::cleanup(&agent_ep, &ctl_ep);
    Ok(())
}

#[cfg(test)]
mod policy_install_tests {
    use super::*;

    fn scratch_policy() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gh-pol-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("policy.toml")
    }

    #[test]
    fn missing_policy_gets_the_current_default() {
        let path = scratch_policy();
        let p = load_or_install_policy(&path).unwrap();
        assert!(path.exists());
        assert!(policy::stale_allow_rule_warnings(&p).is_empty());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(policy::policy_text_equivalent(
            &text,
            policy::DEFAULT_POLICY
        ));
    }

    #[test]
    fn unmodified_pre_hardening_default_is_migrated() {
        let path = scratch_policy();
        std::fs::write(&path, policy::PRE_HARDENING_DEFAULT_POLICY).unwrap();
        let p = load_or_install_policy(&path).unwrap();
        assert!(policy::stale_allow_rule_warnings(&p).is_empty());
        let bak = path.with_file_name("policy.toml.pre-hardening");
        assert!(bak.exists());
        let bak_text = std::fs::read_to_string(&bak).unwrap();
        assert!(policy::is_pre_hardening_default(&bak_text));
        // Broker-run git asks under the migrated policy.
        let req = gatehouse_proto::GateRequest {
            harness: "t".into(),
            session_id: "s".into(),
            env_allowlist: vec![],
            op: gatehouse_proto::Operation::Exec {
                argv: vec!["git".into(), "status".into()],
                cwd: std::env::temp_dir().to_string_lossy().into_owned(),
            },
        };
        assert_eq!(
            p.resolve(&req, gatehouse_proto::policy::Mode::BrokerExecutes)
                .0,
            gatehouse_proto::Tier::Ask
        );
    }

    #[test]
    fn customised_stale_policy_is_kept_and_warned() {
        let path = scratch_policy();
        let custom = format!(
            "{}\n# operator comment\n",
            policy::PRE_HARDENING_DEFAULT_POLICY
        );
        std::fs::write(&path, &custom).unwrap();
        let p = load_or_install_policy(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), custom);
        assert!(!policy::stale_allow_rule_warnings(&p).is_empty());
        assert!(!path.with_file_name("policy.toml.pre-hardening").exists());
    }
}
