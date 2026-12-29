pub mod applied;
pub mod identity;
pub mod network;
pub mod persist;
pub mod store;
pub mod types;

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;
use openraft::{BasicNode, Config as RaftConfig, Raft};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

use crate::cluster::network::{ClusterNetworkFactory, RpcRequest, RpcResponse};
use crate::cluster::store::{LogStore, StateMachine};
use crate::cluster::types::{ClientRequest, ConfigVersion, NodeId, TypeConfig};
use crate::config::FileSet;

pub type ClusterRaft = Raft<TypeConfig>;

// Wire-frame limits — every length-prefixed read is capped before allocating so a
// peer-supplied length cannot drive a multi-gigabyte allocation (DoS).
/// How long an unauthenticated peer has to get past the first step: the
/// first-byte peek, the TLS accept, or the join request itself. It must not
/// cover anything after that — a joiner's promotion waits up to
/// PROMOTE_TIMEOUT for log catch-up, and cancelling it leaves the node a
/// learner for good.
pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Join requests/responses are small JSON (secret + node id, or a few PEMs).
pub(crate) const MAX_JOIN_FRAME: usize = 64 * 1024; // 64 KiB
/// Raft AppendEntries / InstallSnapshot can be larger; still bounded.
pub(crate) const MAX_RPC_FRAME: usize = 64 * 1024 * 1024; // 64 MiB

/// Read a 4-byte big-endian length prefix, reject lengths above `max`, then read
/// exactly that many bytes. Caps the allocation a remote peer can force.
pub(crate) async fn read_frame<R>(reader: &mut R, max: usize) -> std::io::Result<Vec<u8>>
where
    R: AsyncReadExt + Unpin,
{
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await?;
    let rlen = u32::from_be_bytes(hdr) as usize;
    if rlen > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame length {rlen} exceeds maximum {max}"),
        ));
    }
    let mut buf = vec![0u8; rlen];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

// Join-channel encryption
//
// The join exchange happens over plain TCP before any mTLS identity exists, so it
// must protect both the request and the response: the response carries the new
// node's private key and the cluster CA. We derive a symmetric AEAD key from the
// shared secret and encrypt both directions. A passive eavesdropper on the segment
// learns nothing; an active attacker without the secret cannot decrypt the request
// or forge a response. Successful AEAD decryption is itself proof that the peer
// holds the secret — so the secret is never transmitted, not even encrypted.
//
// Residual risk: if the shared secret is low-entropy, a captured exchange is open
// to offline brute force. Operators must use a high-entropy token (e.g. the output
// of `openssl rand -hex 32`). This is documented in the cluster setup docs.

const JOIN_KEY_CONTEXT: &[u8] = b"keel-cluster-join-v1\0";

/// Derive the AEAD key for the join channel from the shared secret.
fn join_key(secret: &str) -> ring::aead::LessSafeKey {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(JOIN_KEY_CONTEXT);
    ctx.update(secret.as_bytes());
    let digest = ctx.finish();
    // SHA-256 output (32 bytes) is exactly a ChaCha20-Poly1305 key.
    let unbound = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, digest.as_ref())
        .expect("32-byte key is valid for CHACHA20_POLY1305");
    ring::aead::LessSafeKey::new(unbound)
}

/// Seal `plaintext` as `nonce(12) || ciphertext || tag` using a fresh random nonce.
fn join_seal(key: &ring::aead::LessSafeKey, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    use ring::rand::SecureRandom;
    let mut nonce_bytes = [0u8; ring::aead::NONCE_LEN];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("rng failure"))?;
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut in_out)
        .map_err(|_| anyhow::anyhow!("seal failure"))?;
    let mut out = Vec::with_capacity(ring::aead::NONCE_LEN + in_out.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Open a `nonce(12) || ciphertext || tag` frame. Returns None on any auth failure
/// (wrong secret or tampering) without distinguishing the cause.
fn join_open(key: &ring::aead::LessSafeKey, framed: &[u8]) -> Option<Vec<u8>> {
    if framed.len() < ring::aead::NONCE_LEN {
        return None;
    }
    let (nonce_bytes, ciphertext) = framed.split_at(ring::aead::NONCE_LEN);
    let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce_bytes).ok()?;
    let mut in_out = ciphertext.to_vec();
    let plaintext = key.open_in_place(nonce, ring::aead::Aad::empty(), &mut in_out).ok()?;
    Some(plaintext.to_vec())
}

// Options

pub struct ClusterOpts {
    pub node_id: NodeId,
    /// Peer listener bind address; `None` when `node.hcl` has no `cluster`
    /// section, and nothing listens.
    pub cluster_addr: Option<String>,
    /// Address announced to the other nodes (`cluster.advertise`, or the bind address).
    pub advertise: String,
    /// `keel.state_dir`: node ID, certificates, `members.hcl`, and `raft/`.
    pub state_dir: std::path::PathBuf,
    /// Forced recovery: keep the stored state, make this node the only member.
    pub force_new_cluster: bool,
    /// This node's `node.hcl`, which every config version is built against.
    pub node_file: String,
    /// The replicated config directory (`keel.config_dir`).
    pub config_dir: std::path::PathBuf,
    /// The config directory as it was when the process started, before any
    /// committed version could be written over it.
    pub startup_files: FileSet,
    pub secret: Option<String>,
    /// `cluster.join`: members to join through when there is no stored state.
    pub join: Vec<String>,
}

// Cluster handle

#[derive(Clone)]
pub struct ClusterHandle {
    /// Becomes Some once ClusterService::start() completes Raft initialization.
    pub raft: Arc<Mutex<Option<Arc<ClusterRaft>>>>,
    /// ACME accounts committed to the cluster, one per issuer.
    pub acme_accounts_rx: watch::Receiver<crate::cluster::types::AcmeAccountMap>,
    /// The committed config version; fires on every new one.
    pub config_rx: watch::Receiver<Option<ConfigVersion>>,
    /// This node's `node.hcl`, which every config version is built against.
    pub node_file: Arc<String>,
    /// The replicated config directory (`keel.config_dir`).
    pub config_dir: std::path::PathBuf,
    /// Current replicated ACME certificate map; updated on commit and snapshot.
    pub certs_rx: watch::Receiver<crate::cluster::types::CertMap>,
    /// Current replicated HTTP-01 challenge map; updated on commit and snapshot.
    pub challenges_rx: watch::Receiver<crate::cluster::types::ChallengeMap>,
    /// The cluster-wide control CA, once committed; updated on commit and snapshot.
    pub control_ca_rx: watch::Receiver<crate::cluster::types::ControlCaPair>,
    /// Backend addresses drained through the cluster.
    pub drained_rx: watch::Receiver<crate::cluster::types::DrainedSet>,
    /// mTLS client config for peer RPCs (set together with `raft`). Used by the
    /// control plane to forward commands (e.g. stepdown) to the leader.
    pub client_tls: Arc<Mutex<Option<Arc<rustls::ClientConfig>>>>,
}

impl ClusterHandle {
    pub async fn raft(&self) -> Option<Arc<ClusterRaft>> {
        self.raft.lock().await.clone()
    }

    pub async fn client_tls(&self) -> Option<Arc<rustls::ClientConfig>> {
        self.client_tls.lock().await.clone()
    }

    /// Commit a new control CA through the leader: every node adopts it and
    /// re-keys its remote control listener, revoking every operator credential.
    pub async fn revoke_operator_credentials(&self) -> Result<()> {
        let (Some(raft), Some(tls)) = (self.raft().await, self.client_tls().await) else {
            anyhow::bail!("cluster not yet initialized");
        };
        match leader_addr(&raft)? {
            None => replace_control_ca(&raft).await,
            Some(leader) => crate::cluster::network::send_revoke(&leader, tls).await,
        }
    }

    /// Remove member `node_id` for good, through the leader; see [`apply_remove`].
    pub async fn remove(&self, node_id: NodeId) -> Result<String> {
        let (Some(raft), Some(tls)) = (self.raft().await, self.client_tls().await) else {
            anyhow::bail!("cluster not yet initialized");
        };
        match leader_addr(&raft)? {
            None => apply_remove(&raft, node_id).await,
            Some(leader) => crate::cluster::network::send_remove(&leader, tls, node_id).await,
        }
    }

    /// Commit a drain of `address` through the leader (`drain`), or its
    /// return to service: every node and its workers follow.
    pub async fn set_drained(&self, address: String, drain: bool) -> Result<()> {
        let (Some(raft), Some(tls)) = (self.raft().await, self.client_tls().await) else {
            anyhow::bail!("cluster not yet initialized");
        };
        match leader_addr(&raft)? {
            None => commit_drained(&raft, address, drain).await,
            Some(leader) => crate::cluster::network::send_drained(&leader, tls, address, drain).await,
        }
    }

    /// Commit `files` as the next config version; see [`push_config`].
    pub async fn push_config(&self, files: FileSet) -> Result<u64> {
        let (Some(raft), Some(tls)) = (self.raft().await, self.client_tls().await) else {
            anyhow::bail!("cluster not yet initialized");
        };
        push_config(&raft, tls, &self.node_file, files).await
    }
}

/// `None` when this node is the leader; otherwise the leader's peer address.
fn leader_addr(raft: &ClusterRaft) -> Result<Option<String>> {
    let m = raft.metrics().borrow().clone();
    if m.current_leader == Some(m.id) {
        return Ok(None);
    }
    m.current_leader
        .and_then(|l| m.membership_config.membership().nodes().find(|(id, _)| **id == l).map(|(_, n)| n.addr.clone()))
        .map(Some)
        .context("no leader known; try again")
}

// Certificate helpers

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    key_pem: String,
}

impl Ca {
    fn generate() -> Result<Self> {
        let key = KeyPair::generate()?;
        let key_pem = key.serialize_pem();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(rcgen::DnType::CommonName, "Keel Cluster CA");
        let cert = params.self_signed(&key)?;
        let cert_pem = cert.pem();
        let issuer = Issuer::new(params, key);
        Ok(Self { issuer, cert_pem, key_pem })
    }

    /// The CA as committed to Raft.
    fn from_pems(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let key = KeyPair::from_pem(key_pem).context("parse cluster CA key")?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(|e| anyhow::anyhow!("parse cluster CA cert: {e}"))?;
        Ok(Self { issuer, cert_pem: cert_pem.to_owned(), key_pem: key_pem.to_owned() })
    }

    fn issue_node_cert(&self, node_id: NodeId) -> Result<(String, String)> {
        let node_key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("keel-node-{node_id}"));
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            "keel-cluster".try_into().map_err(|e| anyhow::anyhow!("SAN: {e:?}"))?,
        )];
        let node_cert = params.signed_by(&node_key, &self.issuer)?;
        Ok((node_cert.pem(), node_key.serialize_pem()))
    }
}

fn parse_certs(pem: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem.as_bytes()).filter_map(Result::ok).collect()
}

fn parse_key(pem: &str) -> Option<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).ok()
}

fn build_client_tls(
    node_cert_pem: &str,
    node_key_pem: &str,
    ca_cert_pem: &str,
) -> Result<Arc<rustls::ClientConfig>> {
    crate::tls::install_default_provider();

    let mut root_store = rustls::RootCertStore::empty();
    for c in parse_certs(ca_cert_pem) {
        root_store.add(c).map_err(|e| anyhow::anyhow!("invalid CA cert: {e}"))?;
    }

    let cfg = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(root_store)
        .with_client_auth_cert(
            parse_certs(node_cert_pem),
            parse_key(node_key_pem).context("missing node private key")?,
        )?;

    Ok(Arc::new(cfg))
}

fn build_server_tls(
    node_cert_pem: &str,
    node_key_pem: &str,
    ca_cert_pem: &str,
) -> Result<Arc<rustls::ServerConfig>> {
    crate::tls::install_default_provider();

    let mut root_store = rustls::RootCertStore::empty();
    for c in parse_certs(ca_cert_pem) {
        root_store.add(c).map_err(|e| anyhow::anyhow!("invalid CA cert: {e}"))?;
    }

    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(root_store),
        crate::tls::crypto_provider(),
    )
    .build()?;

    let cfg = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            parse_certs(node_cert_pem),
            parse_key(node_key_pem).context("missing node private key")?,
        )?;

    Ok(Arc::new(cfg))
}

// Join protocol

#[derive(Serialize, Deserialize, Debug)]
struct JoinRequest {
    node_id: NodeId,
    addr: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct JoinResponse {
    ca_cert_pem: String,
    node_cert_pem: String,
    node_key_pem: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
enum JoinEnvelope {
    Ok(JoinResponse),
    Err { message: String },
}

/// Why a join attempt failed — decides whether retrying can ever help.
enum JoinError {
    /// Transient network trouble (listener not up yet, connection reset, …).
    Retryable(anyhow::Error),
    /// Retrying cannot succeed: wrong secret, protocol mismatch, or an explicit
    /// rejection from the cluster.
    Fatal(anyhow::Error),
}

/// Connect to a bootstrap node and get cluster certs. Returns (ca, cert, key) PEMs.
async fn do_join(
    join_addr: &str,
    secret: &str,
    node_id: NodeId,
    my_addr: &str,
) -> std::result::Result<(String, String, String), JoinError> {
    let mut stream = TcpStream::connect(join_addr)
        .await
        .map_err(|e| JoinError::Retryable(anyhow::anyhow!("cannot connect to {join_addr}: {e}")))?;

    let key = join_key(secret);
    let req = JoinRequest { node_id, addr: my_addr.to_owned() };
    let body = serde_json::to_vec(&req)
        .map_err(|e| JoinError::Fatal(e.into()))
        .and_then(|b| join_seal(&key, &b).map_err(JoinError::Fatal))?;

    let send = async {
        stream.write_all(&(body.len() as u32).to_be_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await?;
        read_frame(&mut stream, MAX_JOIN_FRAME).await
    };
    // A member that cannot get the join committed (no majority reachable)
    // never answers; ask again rather than wait for good.
    let buf = tokio::time::timeout(JOIN_ANSWER_TIMEOUT, send)
        .await
        .map_err(|_| JoinError::Retryable(anyhow::anyhow!("no answer from {join_addr} within {}s", JOIN_ANSWER_TIMEOUT.as_secs())))?
        .map_err(|e| JoinError::Retryable(e.into()))?;

    // A frame that fails to decrypt means the secrets differ — retrying with the
    // same secret can never succeed.
    let plaintext = join_open(&key, &buf).ok_or_else(|| {
        JoinError::Fatal(anyhow::anyhow!(
            "join response decryption failed — wrong cluster secret?"
        ))
    })?;

    match serde_json::from_slice::<JoinEnvelope>(&plaintext).map_err(|e| JoinError::Fatal(e.into()))? {
        JoinEnvelope::Ok(resp) => Ok((resp.ca_cert_pem, resp.node_cert_pem, resp.node_key_pem)),
        JoinEnvelope::Err { message } => {
            Err(JoinError::Fatal(anyhow::anyhow!("join rejected: {message}")))
        }
    }
}

/// How long a joiner waits for the member's answer, which comes once the
/// leader has committed the joiner as a learner.
const JOIN_ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Initial delay between join attempts; doubles per failure up to the max.
const JOIN_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_secs(1);
const JOIN_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(30);

/// Retry `do_join` with exponential backoff until it succeeds, fails fatally, or
/// shutdown is requested (returns `Ok(None)` in that case). Nodes are commonly
/// started simultaneously by a supervisor, so "the bootstrap listener is not up
/// yet" is the normal case, not an error worth dying over.
async fn join_with_retry(
    targets: &[String],
    secret: &str,
    node_id: NodeId,
    my_addr: &str,
    shutdown: &mut pingora::server::ShutdownWatch,
) -> Result<Option<(String, String, String)>> {
    let mut delay = JOIN_RETRY_INITIAL;
    let mut attempt = 1u32;
    loop {
        // Several targets (members a node remembers) are tried in turn.
        let join_addr = &targets[(attempt as usize - 1) % targets.len()];
        match do_join(join_addr, secret, node_id, my_addr).await {
            Ok(certs) => return Ok(Some(certs)),
            Err(JoinError::Fatal(e)) => {
                return Err(e.context("cluster join failed (not retryable)"));
            }
            Err(JoinError::Retryable(e)) => {
                warn!(
                    attempt,
                    retry_in_secs = delay.as_secs(),
                    error = %format!("{e:#}"),
                    "cluster: join attempt failed; retrying"
                );
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return Ok(None);
                        }
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
                delay = (delay * 2).min(JOIN_RETRY_MAX);
                attempt += 1;
            }
        }
    }
}

// Peer RPC listener

/// Node ID in a node certificate's Common Name, `keel-node-<id>`.
fn node_id_from_cn(cn: &str) -> Option<NodeId> {
    cn.strip_prefix("keel-node-")?.parse().ok()
}

/// The node a request claims to come from, when it names one. A peer speaks
/// only for itself: Raft messages carry the sender's vote, and a node steps
/// only itself down. A forwarded join names the joiner, not the sender.
fn claimed_sender(req: &RpcRequest) -> Option<NodeId> {
    match req {
        RpcRequest::AppendEntries(r) => r.vote.leader_id().voted_for(),
        RpcRequest::Vote(r) => r.vote.leader_id().voted_for(),
        RpcRequest::InstallSnapshot(r) => r.vote.leader_id().voted_for(),
        RpcRequest::StepDown { node_id } => Some(*node_id),
        RpcRequest::Join { .. }
        | RpcRequest::PushConfig { .. }
        | RpcRequest::RevokeOperatorCredentials
        | RpcRequest::Drain { .. }
        | RpcRequest::Activate { .. }
        | RpcRequest::Remove { .. }
        | RpcRequest::Elect => None,
    }
}

/// What a peer request needs besides the Raft node: this node's client TLS
/// (to forward) and its `node.hcl` (to check a pushed config).
#[derive(Clone)]
struct PeerCtx {
    tls: Arc<rustls::ClientConfig>,
    node_file: Arc<String>,
    /// Removed members, whose certificates are refused.
    retired: watch::Receiver<crate::cluster::types::RetiredSet>,
}

/// Dispatches one mTLS peer connection to the Raft node.
async fn handle_peer(stream: tokio_rustls::server::TlsStream<TcpStream>, raft: Arc<ClusterRaft>, ctx: PeerCtx) {
    // Any certificate from the cluster CA passes the handshake; the node ID it
    // names is what a request may claim to come from.
    let peer_id = crate::tls::peer_common_name(stream.get_ref().1).as_deref().and_then(node_id_from_cn);
    let (mut read_half, write_half) = tokio::io::split(stream);
    let mut write_half = write_half;

    let buf = match read_frame(&mut read_half, MAX_RPC_FRAME).await {
        Ok(b) => b,
        Err(_) => return,
    };

    let request = serde_json::from_slice::<RpcRequest>(&buf);
    let impersonates = request.as_ref().ok().and_then(claimed_sender).filter(|claimed| Some(*claimed) != peer_id);
    // Refused once out of the membership too: a leader removing itself
    // retires its ID first and must still replicate its own removal.
    let retired = peer_id.filter(|id| {
        ctx.retired.borrow().contains(id)
            && !raft.metrics().borrow().membership_config.membership().nodes().any(|(member, _)| member == id)
    });
    let request = match (impersonates, retired) {
        (Some(claimed), _) => {
            warn!(claimed, certificate = ?peer_id, "cluster: peer request refused: sender does not match its certificate");
            Err(format!("request from node {claimed} with the certificate of node {peer_id:?}"))
        }
        // Logged at debug: a removed node that still runs keeps asking.
        (None, Some(id)) => {
            debug!(node_id = id, "cluster: peer request refused: node was removed from the cluster");
            Err(format!("node {id} was removed from this cluster"))
        }
        (None, None) => request.map_err(|e| e.to_string()),
    };

    let resp_bytes = match request {
        Ok(RpcRequest::AppendEntries(req)) => match raft.append_entries(req).await {
            Ok(r) => serde_json::to_vec(&RpcResponse::<_> { ok: Some(r), err: None }).unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(e.to_string()) }).unwrap(),
        },
        Ok(RpcRequest::Vote(req)) => match raft.vote(req).await {
            Ok(r) => serde_json::to_vec(&RpcResponse::<_> { ok: Some(r), err: None }).unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(e.to_string()) }).unwrap(),
        },
        Ok(RpcRequest::InstallSnapshot(req)) => match raft.install_snapshot(req).await {
            Ok(r) => serde_json::to_vec(&RpcResponse::<_> { ok: Some(r), err: None }).unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(e.to_string()) }).unwrap(),
        },
        Ok(RpcRequest::StepDown { node_id }) => match apply_stepdown(&raft, node_id).await {
            Ok(message) => serde_json::to_vec(&RpcResponse::<_> {
                ok: Some(crate::cluster::network::StepDownReply { message }),
                err: None,
            })
            .unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(format!("{e:#}")) }).unwrap(),
        },
        Ok(RpcRequest::Join { node_id, addr }) => {
            let refused = admit_joiner(Arc::clone(&raft), node_id, addr).await.err();
            serde_json::to_vec(&RpcResponse::<_> {
                ok: Some(crate::cluster::network::JoinReply { refused }),
                err: None,
            })
            .unwrap()
        }
        Ok(RpcRequest::Elect) => match start_election(&raft, peer_id).await {
            Ok(()) => serde_json::to_vec(&RpcResponse::<_> {
                ok: Some(crate::cluster::network::StepDownReply { message: "election started".into() }),
                err: None,
            })
            .unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(format!("{e:#}")) }).unwrap(),
        },
        Ok(RpcRequest::RevokeOperatorCredentials) => match replace_control_ca(&raft).await {
            Ok(()) => serde_json::to_vec(&RpcResponse::<_> {
                ok: Some(crate::cluster::network::StepDownReply { message: "revoked".into() }),
                err: None,
            })
            .unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(format!("{e:#}")) }).unwrap(),
        },
        Ok(RpcRequest::Remove { node_id }) => match apply_remove(&raft, node_id).await {
            Ok(message) => serde_json::to_vec(&RpcResponse::<_> {
                ok: Some(crate::cluster::network::StepDownReply { message }),
                err: None,
            })
            .unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(format!("{e:#}")) }).unwrap(),
        },
        Ok(RpcRequest::Drain { address }) => drained_reply(commit_drained(&raft, address, true).await),
        Ok(RpcRequest::Activate { address }) => drained_reply(commit_drained(&raft, address, false).await),
        Ok(RpcRequest::PushConfig { files }) => match push_config(&raft, ctx.tls, &ctx.node_file, files).await {
            Ok(version) => serde_json::to_vec(&RpcResponse::<_> {
                ok: Some(crate::cluster::network::PushReply { version }),
                err: None,
            })
            .unwrap(),
            Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(format!("{e:#}")) }).unwrap(),
        },
        Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(e) }).unwrap(),
    };

    let len = resp_bytes.len() as u32;
    let _ = write_half.write_all(&len.to_be_bytes()).await;
    let _ = write_half.write_all(&resp_bytes).await;
    let _ = write_half.flush().await;
}

/// Handles one plain-TCP join request from a new node.
async fn handle_join(
    mut stream: TcpStream,
    deadline: tokio::time::Instant,
    expected_secret: &str,
    ca: &Ca,
    raft: Arc<ClusterRaft>,
    peer_tls: Arc<rustls::ClientConfig>,
    retired: watch::Receiver<crate::cluster::types::RetiredSet>,
) {
    let result = async {
        let key = join_key(expected_secret);
        // Only the unauthenticated read is bounded. Everything after the AEAD
        // open is work for a peer that has proven it holds the secret.
        let buf = tokio::time::timeout_at(deadline, read_frame(&mut stream, MAX_JOIN_FRAME))
            .await
            .map_err(|_| {
                anyhow::anyhow!("join request not received within {}s", HANDSHAKE_TIMEOUT.as_secs())
            })??;

        // Successful AEAD decryption proves the peer holds the shared secret. On
        // failure, still send a sealed rejection: a genuine joiner with the wrong
        // secret cannot decrypt it and fails fast ("wrong cluster secret?") instead
        // of retrying an early-EOF forever. An attacker learns nothing beyond the
        // rejection itself, which the dropped connection already revealed.
        let Some(plaintext) = join_open(&key, &buf) else {
            warn!("cluster: join rejected — could not decrypt request (invalid secret)");
            let envelope = JoinEnvelope::Err { message: "invalid secret".to_owned() };
            let resp = join_seal(&key, &serde_json::to_vec(&envelope)?)?;
            stream.write_all(&(resp.len() as u32).to_be_bytes()).await?;
            stream.write_all(&resp).await?;
            stream.flush().await?;
            return Ok(());
        };

        let req: JoinRequest = serde_json::from_slice(&plaintext)?;

        // Membership changes happen on the leader; any other member forwards
        // the join there and issues the certificate itself. A leader that
        // cannot be asked is not a refusal: close without an answer, and the
        // joiner retries.
        let m = raft.metrics().borrow().clone();
        let admitted = if retired.borrow().contains(&req.node_id) {
            Err(format!(
                "node {} was removed from this cluster; to join as a new node, delete node_id and raft/ in its state directory",
                req.node_id
            ))
        } else if m.current_leader == Some(m.id) {
            admit_joiner(Arc::clone(&raft), req.node_id, req.addr.clone()).await
        } else {
            let leader_addr = m.current_leader.and_then(|l| {
                m.membership_config.membership().nodes().find(|(id, _)| **id == l).map(|(_, n)| n.addr.clone())
            });
            let Some(leader_addr) = leader_addr else {
                anyhow::bail!("join from node {} while no leader is known; the joiner retries", req.node_id);
            };
            crate::cluster::network::send_join(&leader_addr, peer_tls, req.node_id, req.addr.clone()).await?
        };
        let envelope = match admitted.and_then(|()| ca.issue_node_cert(req.node_id).map_err(|e| e.to_string())) {
            Ok((cert_pem, key_pem)) => {
                JoinEnvelope::Ok(JoinResponse {
                    ca_cert_pem: ca.cert_pem.clone(),
                    node_cert_pem: cert_pem,
                    node_key_pem: key_pem,
                })
            }
            Err(message) => {
                warn!(node_id = req.node_id, addr = req.addr, "cluster: join rejected: {message}");
                JoinEnvelope::Err { message }
            }
        };

        let resp = join_seal(&key, &serde_json::to_vec(&envelope)?)?;
        stream.write_all(&(resp.len() as u32).to_be_bytes()).await?;
        stream.write_all(&resp).await?;
        stream.flush().await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;

    if let Err(e) = result {
        error!(error = %e, "cluster: join handler error");
    }
}

/// Leader side of a join, whichever member received it: check a known node
/// ID, add the joiner as a learner, and promote it to voter in the background
/// once its log has caught up. Without promotion the bootstrap node stays the
/// only voter and the quorum model (3 nodes = 2 of 3) never holds. `Err` is a
/// refusal, sent to the joiner.
async fn admit_joiner(raft: Arc<ClusterRaft>, node_id: NodeId, addr: String) -> std::result::Result<(), String> {
    admit_known_id(&raft, node_id, &addr).await?;
    let deadline = tokio::time::Instant::now() + JOIN_MEMBERSHIP_TIMEOUT;
    let added = when_membership_free(deadline, || raft.add_learner(node_id, BasicNode { addr: addr.clone() }, false));
    tokio::time::timeout(JOIN_COMMIT_TIMEOUT, added)
        .await
        .map_err(|_| format!("adding node {node_id} did not commit within {}s; is a majority reachable?", JOIN_COMMIT_TIMEOUT.as_secs()))?
        .map_err(|e| format!("cannot add node {node_id} as learner: {e}"))?;
    info!(node_id, addr, "cluster: node joined");
    tokio::spawn(promote_to_voter(raft, node_id, addr));
    Ok(())
}

/// How long the leader waits for a member's registered address to answer
/// before it treats a joiner with that member's node ID as the member, moved.
const REGISTERED_ADDR_PROBE: std::time::Duration = std::time::Duration::from_secs(2);

/// A join under an ID that is already a member comes from that node after it
/// lost its Raft state (from its registered address), from that node moved to
/// a new address, or from a copy of its state directory. A copy is told apart
/// by the registered address still answering, and refused. Otherwise the old
/// member is removed, so the node joins again as a learner and is promoted once
/// its log has caught up — never re-admitted as a voter that forgot its log.
async fn admit_known_id(raft: &ClusterRaft, node_id: NodeId, addr: &str) -> std::result::Result<(), String> {
    let m = raft.metrics().borrow().clone();
    let membership = m.membership_config.membership();
    let Some(old) = membership.nodes().find(|(id, _)| **id == node_id).map(|(_, n)| n.addr.clone()) else {
        return Ok(());
    };
    // A node with stored state restarts from it and never joins, so a join
    // under a member's ID means that node lost its state: it must not come
    // back as a voter that forgot its votes and log. From the same address,
    // it is that node restarting; from another, it has moved or is a copy.
    let answers = old != addr
        && tokio::time::timeout(REGISTERED_ADDR_PROBE, TcpStream::connect(&old))
            .await
            .is_ok_and(|r| r.is_ok());
    if answers {
        return Err(format!(
            "node ID {node_id} is a member at {old}, which still answers; {addr} holds a copy of its state directory"
        ));
    }

    let ids = std::collections::BTreeSet::from([node_id]);
    let change = if membership.voter_ids().any(|v| v == node_id) {
        openraft::ChangeMembers::RemoveVoters(ids)
    } else {
        openraft::ChangeMembers::RemoveNodes(ids)
    };
    let deadline = tokio::time::Instant::now() + JOIN_MEMBERSHIP_TIMEOUT;
    let removed = when_membership_free(deadline, || raft.change_membership(change.clone(), false));
    match tokio::time::timeout_at(deadline, removed).await {
        Ok(Ok(_)) => {
            info!(node_id, old, new = addr, "cluster: member lost its state or moved; joins again as learner");
            Ok(())
        }
        Ok(Err(e)) => Err(format!("cannot remove node ID {node_id} at {old}: {e}")),
        Err(_) => Err(format!("removing node ID {node_id} at {old} did not commit; no quorum?")),
    }
}

/// How long the leader waits for a new learner's log to catch up before giving
/// up on promoting it (it stays a learner and holds no quorum weight).
const PROMOTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a join waits for the cluster to accept the learner entry.
const JOIN_MEMBERSHIP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the leader waits for a joiner's membership change to commit.
const JOIN_COMMIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

type MembershipResult = std::result::Result<
    openraft::raft::ClientWriteResponse<TypeConfig>,
    openraft::error::RaftError<NodeId, openraft::error::ClientWriteError<NodeId, BasicNode>>,
>;

/// Raft commits one membership change at a time, and openraft refuses a second
/// while the first is uncommitted. Every node of a new cluster starts at once,
/// so joins overlap: a refused change is retried until `deadline` rather than
/// leaving the joiner a learner for good. The busy window is one commit.
// The error is openraft's own, passed through unchanged from its API.
#[allow(clippy::result_large_err)]
async fn when_membership_free<F, Fut>(deadline: tokio::time::Instant, mut change: F) -> MembershipResult
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = MembershipResult>,
{
    use openraft::error::{ChangeMembershipError, ClientWriteError, RaftError};
    loop {
        match change().await {
            Err(RaftError::APIError(ClientWriteError::ChangeMembershipError(ChangeMembershipError::InProgress(_))))
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            other => return other,
        }
    }
}

/// Wait for a newly joined learner to catch up, then promote it to voter so it
/// counts toward quorum. Failures are logged, never fatal — the node keeps
/// working as a learner.
async fn promote_to_voter(raft: Arc<ClusterRaft>, node_id: NodeId, addr: String) {
    let m = raft.metrics().borrow().clone();
    if m.membership_config.membership().voter_ids().any(|v| v == node_id) {
        return;
    }

    let deadline = tokio::time::Instant::now() + PROMOTE_TIMEOUT;
    // Blocking add_learner returns once the leader sees the learner's log caught
    // up — replication retries internally while the joiner finishes starting.
    let caught_up = when_membership_free(deadline, || raft.add_learner(node_id, BasicNode { addr: addr.clone() }, true));
    match tokio::time::timeout_at(deadline, caught_up).await {
        Err(_) => {
            warn!(
                node_id,
                "cluster: learner did not catch up within {}s; leaving as learner",
                PROMOTE_TIMEOUT.as_secs()
            );
            return;
        }
        Ok(Err(e)) => {
            warn!(node_id, error = %e, "cluster: add_learner failed; leaving as learner");
            return;
        }
        Ok(Ok(_)) => {}
    }

    let ids = std::collections::BTreeSet::from([node_id]);
    let promote = when_membership_free(deadline, || {
        raft.change_membership(openraft::ChangeMembers::AddVoterIds(ids.clone()), false)
    });
    match promote.await {
        Ok(_) => info!(node_id, "cluster: node promoted to voter"),
        Err(e) => warn!(node_id, error = %e, "cluster: voter promotion failed; node remains a learner"),
    }
}

// Starting from stored state

/// How a node enters the cluster.
enum Start {
    /// From its stored Raft state.
    Restore,
    /// As the first member of a new cluster.
    Bootstrap,
    /// Through one of these members.
    Join(Vec<String>),
}

/// Open the node's Raft store. A store that cannot be read is set aside and
/// replaced with an empty one: the node then rejoins rather than refusing to
/// start, and its listeners keep serving meanwhile. A node whose stored
/// address differs from `advertise` has moved: alone, it rewrites its own
/// membership; with others, it sets the store aside and rejoins as a learner
/// at the new address. `--force-new-cluster` makes this node the only member.
fn open_store(opts: &ClusterOpts) -> Result<(Arc<persist::Disk>, persist::Loaded)> {
    let dir = opts.state_dir.join("raft");
    let (mut disk, mut loaded) = match persist::Disk::open(&dir) {
        Ok(opened) => opened,
        Err(e) => {
            let aside = persist::set_aside(&dir, "corrupt")?;
            error!(
                error = %format!("{e:#}"),
                aside = %aside.display(),
                "cluster: Raft store unreadable and set aside; this node rejoins the cluster and keeps serving meanwhile"
            );
            persist::Disk::open(&dir)?
        }
    };

    let stored_addr = loaded
        .membership()
        .and_then(|m| m.nodes().find(|(id, _)| **id == opts.node_id).map(|(_, n)| n.addr.clone()));
    if let Some(old) = stored_addr.filter(|a| *a != opts.advertise) {
        let alone = loaded.membership().is_some_and(|m| m.nodes().all(|(id, _)| *id == opts.node_id));
        if alone {
            persist::force_single_member(&disk, &mut loaded, opts.node_id, &opts.advertise)?;
            info!(old, new = opts.advertise, "cluster: announced address changed; membership updated");
        } else {
            drop(disk); // releases the store's file lock before the move
            let aside = persist::set_aside(&dir, "moved")?;
            info!(
                old,
                new = opts.advertise,
                aside = %aside.display(),
                "cluster: announced address changed; rejoining the cluster at the new address"
            );
            (disk, loaded) = persist::Disk::open(&dir)?;
        }
    }

    if opts.force_new_cluster {
        if loaded.is_empty() {
            anyhow::bail!("--force-new-cluster keeps this node's stored state, and it has none");
        }
        persist::force_single_member(&disk, &mut loaded, opts.node_id, &opts.advertise)?;
        warn!("cluster: forced recovery: this node is now the only member; other nodes join it with --join");
    }
    Ok((disk, loaded))
}

/// Stored state wins: a node with a store restarts from it and never
/// bootstraps again. One exception is refused rather than ignored: a node
/// alone in its stored cluster whose `node.hcl` says to join others started
/// a cluster of its own by mistake. Without a store, `cluster.join` and the
/// members it remembers are where it joins; with neither it starts a cluster
/// of one.
fn decide_start(opts: &ClusterOpts, loaded: &persist::Loaded) -> Result<Start> {
    let join: Vec<String> = opts.join.iter().filter(|a| **a != opts.advertise).cloned().collect();
    if !loaded.is_empty() {
        let alone = loaded.membership().is_some_and(|m| m.nodes().all(|(id, _)| *id == opts.node_id));
        if alone && !join.is_empty() {
            anyhow::bail!(
                "this node is the only member of the cluster stored in {}, but node.hcl lists cluster.join: \
                 it started a cluster of its own earlier. To join, stop keel, remove {} and start it again",
                opts.state_dir.join("raft").display(),
                opts.state_dir.join("raft").display()
            );
        }
        info!("cluster: restarting from stored state");
        return Ok(Start::Restore);
    }
    let remembered = identity::read_members(&opts.state_dir)?.unwrap_or_default();
    let others: Vec<String> = remembered
        .members
        .iter()
        .filter(|m| m.node_id != opts.node_id)
        .map(|m| m.addr.clone())
        .collect();
    if !others.is_empty() {
        warn!(members = others.len(), "cluster: no Raft state but known members; rejoining as a learner");
    }
    if !join.is_empty() || !others.is_empty() {
        return Ok(Start::Join(join.into_iter().chain(others).collect()));
    }
    if !remembered.members.is_empty() {
        warn!("cluster: no Raft state for this one-member cluster; starting it again: drain state and history are gone");
    }
    Ok(Start::Bootstrap)
}

/// Exit the control worker when the Raft core stops with a fatal error: the
/// node would otherwise keep serving with a control plane that applies
/// nothing. The master restarts the control worker, which restarts Raft
/// from the stored state.
async fn exit_when_raft_stops(raft: Arc<ClusterRaft>, shutdown: pingora::server::ShutdownWatch) {
    let mut metrics = raft.metrics();
    loop {
        if let Err(fatal) = &metrics.borrow().running_state {
            error!(error = %fatal, "cluster: Raft stopped; restarting the control worker");
            std::process::exit(1);
        }
        // A core task that panicked drops the channel instead.
        if metrics.changed().await.is_err() {
            if !*shutdown.borrow() {
                error!("cluster: Raft stopped; restarting the control worker");
                std::process::exit(1);
            }
            return;
        }
    }
}

/// Rewrite `members.hcl` whenever the membership changes.
async fn keep_members_file(raft: Arc<ClusterRaft>, state_dir: std::path::PathBuf) {
    let mut metrics = raft.metrics();
    let mut written: Option<identity::MemberList> = None;
    loop {
        let list = {
            let m = metrics.borrow();
            let membership = m.membership_config.membership();
            let voters: std::collections::BTreeSet<NodeId> = membership.voter_ids().collect();
            let members = membership
                .nodes()
                .map(|(id, n)| identity::Member {
                    node_id: *id,
                    addr: n.addr.clone(),
                    role: if voters.contains(id) { "voter" } else { "learner" }.to_owned(),
                })
                .collect();
            identity::MemberList { members }
        };
        if !list.members.is_empty() && written.as_ref() != Some(&list) {
            match identity::write_members(&state_dir, &list) {
                Ok(()) => written = Some(list),
                Err(e) => warn!(error = %format!("{e:#}"), "cluster: cannot write members.hcl"),
            }
        }
        if metrics.changed().await.is_err() {
            return;
        }
    }
}

// Cluster service

pub struct ClusterService {
    opts: ClusterOpts,
    raft_slot: Arc<Mutex<Option<Arc<ClusterRaft>>>>,
    tls_slot: Arc<Mutex<Option<Arc<rustls::ClientConfig>>>>,
    config_tx: Arc<watch::Sender<Option<ConfigVersion>>>,
    certs_tx: Arc<watch::Sender<crate::cluster::types::CertMap>>,
    challenges_tx: Arc<watch::Sender<crate::cluster::types::ChallengeMap>>,
    control_ca_tx: Arc<watch::Sender<crate::cluster::types::ControlCaPair>>,
    cluster_ca_tx: Arc<watch::Sender<crate::cluster::types::ClusterCaPair>>,
    acme_accounts_tx: Arc<watch::Sender<crate::cluster::types::AcmeAccountMap>>,
    drained_tx: Arc<watch::Sender<crate::cluster::types::DrainedSet>>,
    retired_tx: Arc<watch::Sender<crate::cluster::types::RetiredSet>>,
}

#[async_trait]
impl pingora::services::background::BackgroundService for ClusterService {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        if let Err(e) = self.run(&mut shutdown).await {
            // Exit rather than keep serving as a zombie: the operator asked for
            // cluster mode, and a node whose control plane is dead looks healthy
            // to a supervisor while silently never receiving config changes.
            error!(error = %format!("{e:#}"), "cluster: fatal error — exiting");
            std::process::exit(1);
        }
    }
}

impl ClusterService {
    async fn run(&self, shutdown: &mut pingora::server::ShutdownWatch) -> Result<()> {
        let opts = &self.opts;

        // A non-empty shared secret is mandatory wherever peers can connect.
        // Without it the join listener would hand a CA-signed mTLS identity to
        // any peer that can reach the cluster port: a full cluster takeover.
        // Config validation refuses a `cluster` block without one.
        let secret = opts.secret.as_deref().unwrap_or("").to_owned();
        if opts.cluster_addr.is_some() && secret.is_empty() {
            anyhow::bail!("cluster.secret is required; refusing to start with an open join listener");
        }

        let (disk, loaded) = open_store(opts)?;
        let start = decide_start(opts, &loaded)?;

        let (tls, ca) = match &start {
            Start::Restore => {
                let tls = identity::load_node_tls(&opts.state_dir)?.with_context(|| {
                    format!(
                        "{} holds Raft state but no node certificate; move the raft/ directory aside to rejoin",
                        opts.state_dir.display()
                    )
                })?;
                (tls, None)
            }
            Start::Bootstrap => {
                // The cluster CA is committed to Raft below; every member then
                // issues node certificates from that copy.
                let ca = Ca::generate().context("CA generation failed")?;
                let (node_cert_pem, node_key_pem) = ca.issue_node_cert(opts.node_id)?;
                let tls = identity::NodeTls { ca_cert_pem: ca.cert_pem.clone(), node_cert_pem, node_key_pem };
                (tls, Some(ca))
            }
            Start::Join(targets) => {
                let Some((ca_cert_pem, node_cert_pem, node_key_pem)) =
                    join_with_retry(targets, &secret, opts.node_id, &opts.advertise, shutdown).await?
                else {
                    // Shutdown requested while still trying to join.
                    return Ok(());
                };
                (identity::NodeTls { ca_cert_pem, node_cert_pem, node_key_pem }, None)
            }
        };
        if !matches!(start, Start::Restore) {
            identity::save_node_tls(&opts.state_dir, &tls)?;
        }
        let identity::NodeTls { ca_cert_pem, node_cert_pem, node_key_pem } = tls;

        let sm = StateMachine::default();
        sm.set_config_tx(Arc::clone(&self.config_tx));
        sm.set_certs_tx(Arc::clone(&self.certs_tx));
        sm.set_challenges_tx(Arc::clone(&self.challenges_tx));
        sm.set_control_ca_tx(Arc::clone(&self.control_ca_tx));
        sm.set_cluster_ca_tx(Arc::clone(&self.cluster_ca_tx));
        sm.set_acme_accounts_tx(Arc::clone(&self.acme_accounts_tx));
        sm.set_drained_tx(Arc::clone(&self.drained_tx));
        sm.set_retired_tx(Arc::clone(&self.retired_tx));
        sm.persisted(Arc::clone(&disk), loaded.snapshot.as_ref())?;

        let log_store = LogStore::persisted(disk, &loaded);
        // Openraft gives each replication call the heartbeat interval as its
        // deadline, and every peer RPC here is a fresh TCP + TLS connection:
        // its 50ms default dropped calls mid-handshake on a busy node, and a
        // joining learner never caught up. The log carries config, not
        // traffic, so etcd-like timings cost nothing that matters.
        let raft_config = RaftConfig {
            heartbeat_interval: 250,
            election_timeout_min: 1000,
            election_timeout_max: 2000,
            install_snapshot_timeout: 10_000,
            ..Default::default()
        };
        let raft_config = Arc::new(raft_config.validate().context("Raft config")?);

        let client_tls = build_client_tls(&node_cert_pem, &node_key_pem, &ca_cert_pem)?;
        *self.tls_slot.lock().await = Some(Arc::clone(&client_tls));
        let net_factory = ClusterNetworkFactory { tls: Arc::clone(&client_tls) };

        let raft = Arc::new(
            Raft::new(opts.node_id, raft_config, net_factory, log_store, sm.clone())
                .await
                .map_err(|e| anyhow::anyhow!("Raft init: {e:?}"))?,
        );

        if let Some(ca) = &ca {
            let members = BTreeMap::from([(opts.node_id, BasicNode { addr: opts.advertise.clone() })]);
            raft.initialize(members).await.map_err(|e| anyhow::anyhow!("cluster: initialize: {e}"))?;
            info!(node_id = opts.node_id, "cluster: bootstrapped as leader");
            tokio::spawn(commit_cluster_ca(Arc::clone(&raft), ca.cert_pem.clone(), ca.key_pem.clone()));
        }
        tokio::spawn(keep_members_file(Arc::clone(&raft), opts.state_dir.clone()));
        tokio::spawn(exit_when_raft_stops(Arc::clone(&raft), shutdown.clone()));
        let node_file = Arc::new(opts.node_file.clone());
        tokio::spawn(reconcile_config(
            Arc::clone(&raft),
            Arc::clone(&client_tls),
            Arc::clone(&node_file),
            opts.state_dir.clone(),
            opts.startup_files.clone(),
            self.config_tx.subscribe(),
        ));

        // Publish the raft handle so ControlServer can use it.
        *self.raft_slot.lock().await = Some(Arc::clone(&raft));

        let Some(cluster_addr) = &opts.cluster_addr else {
            // A node without a `cluster` block has no peers to talk to.
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            info!("cluster: shutting down");
            raft.shutdown().await.ok();
            return Ok(());
        };
        let server_tls = build_server_tls(&node_cert_pem, &node_key_pem, &ca_cert_pem)?;
        let acceptor = TlsAcceptor::from(server_tls);
        let listener = TcpListener::bind(cluster_addr)
            .await
            .with_context(|| format!("cannot bind cluster addr {cluster_addr}"))?;

        info!(addr = cluster_addr, "cluster: peer listener ready");

        let cluster_ca_rx = self.cluster_ca_tx.subscribe();

        // A stopping leader hands leadership over first, with the peer
        // listener still open: the election it asks for needs this node's
        // answers.
        let mut handing_over: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            tokio::select! {
                _ = shutdown.changed(), if handing_over.is_none() => {
                    if *shutdown.borrow() {
                        handing_over = Some(tokio::spawn(hand_over(Arc::clone(&raft), Arc::clone(&client_tls))));
                    }
                }
                _ = async { handing_over.as_mut().expect("guarded").await }, if handing_over.is_some() => break,
                result = listener.accept() => {
                    match result {
                        Ok((stream, peer_addr)) => {
                            let raft2 = Arc::clone(&raft);
                            let acceptor2 = acceptor.clone();
                            let secret2 = secret.clone();
                            let ca_pems = cluster_ca_rx.borrow().clone();
                            let peer_tls = Arc::clone(&client_tls);
                            let peer_ctx = PeerCtx {
                                tls: Arc::clone(&client_tls),
                                node_file: Arc::clone(&node_file),
                                retired: self.retired_tx.subscribe(),
                            };
                            let retired = self.retired_tx.subscribe();

                            tokio::spawn(async move {
                                // Everything before a peer is authenticated gets a
                                // deadline, so a peer that connects and stalls cannot
                                // hold the slot. The peer RPC session that follows a
                                // successful handshake is long-lived and is not bounded.
                                // One deadline for the whole unauthenticated phase. A fresh
                                // timeout per step would let a peer that dribbles a byte late in
                                // the peek hold a slot for twice the stated budget.
                                let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
                                // Peek first byte: 0x16 = TLS ClientHello, otherwise join (JSON).
                                let mut peek = [0u8; 1];
                                match tokio::time::timeout_at(deadline, stream.peek(&mut peek)).await {
                                    Ok(Ok(1)) if peek[0] == 0x16 => {
                                        match tokio::time::timeout_at(deadline, acceptor2.accept(stream)).await {
                                            Ok(Ok(tls)) => handle_peer(tls, raft2, peer_ctx).await,
                                            Ok(Err(e)) => warn!(peer = %peer_addr, error = %e, "cluster: TLS accept error"),
                                            Err(_) => warn!(peer = %peer_addr, "cluster: TLS handshake timed out"),
                                        }
                                    }
                                    Ok(Ok(_)) => match ca_pems.map(|(cert, key)| Ca::from_pems(&cert, &key)) {
                                        // Not deadlined as a whole: a join may wait for the
                                        // leader. handle_join applies `deadline` to its own
                                        // unauthenticated read.
                                        Some(Ok(ca)) => handle_join(stream, deadline, &secret2, &ca, raft2, peer_tls, retired).await,
                                        Some(Err(e)) => error!(error = %e, "cluster: replicated cluster CA unusable"),
                                        // Closing makes the joiner retry.
                                        None => warn!(peer = %peer_addr, "cluster: join before the cluster CA is committed"),
                                    },
                                    Ok(Err(e)) => warn!(peer = %peer_addr, error = %e, "cluster: peek error"),
                                    Err(_) => warn!(peer = %peer_addr, "cluster: handshake timed out"),
                                }
                            });
                        }
                        Err(e) => error!(error = %e, "cluster: accept error"),
                    }
                }
            }
        }

        info!("cluster: shutting down");
        raft.shutdown().await.ok();
        Ok(())
    }
}

// Public factory

pub fn new_cluster(opts: ClusterOpts) -> (ClusterHandle, ClusterService) {
    let raft_slot = Arc::new(Mutex::new(None));
    let tls_slot = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = watch::channel(None);
    let config_tx = Arc::new(config_tx);
    let (certs_tx, certs_rx) = watch::channel(crate::cluster::types::CertMap::new());
    let certs_tx = Arc::new(certs_tx);
    let (challenges_tx, challenges_rx) =
        watch::channel(crate::cluster::types::ChallengeMap::new());
    let challenges_tx = Arc::new(challenges_tx);
    let (control_ca_tx, control_ca_rx) = watch::channel(None);
    let control_ca_tx = Arc::new(control_ca_tx);
    let cluster_ca_tx = Arc::new(watch::channel(None).0);
    let (acme_accounts_tx, acme_accounts_rx) = watch::channel(crate::cluster::types::AcmeAccountMap::new());
    let acme_accounts_tx = Arc::new(acme_accounts_tx);
    let (drained_tx, drained_rx) = watch::channel(crate::cluster::types::DrainedSet::new());
    let drained_tx = Arc::new(drained_tx);
    // A sender without receivers still keeps the value (`send_replace`);
    // the peer listener subscribes once it runs.
    let retired_tx = Arc::new(watch::channel(crate::cluster::types::RetiredSet::new()).0);

    let handle = ClusterHandle {
        raft: Arc::clone(&raft_slot),
        acme_accounts_rx,
        config_rx,
        node_file: Arc::new(opts.node_file.clone()),
        config_dir: opts.config_dir.clone(),
        certs_rx,
        challenges_rx,
        control_ca_rx,
        drained_rx,
        client_tls: Arc::clone(&tls_slot),
    };
    let service = ClusterService {
        opts,
        raft_slot,
        tls_slot,
        config_tx,
        certs_tx,
        challenges_tx,
        control_ca_tx,
        cluster_ca_tx,
        acme_accounts_tx,
        drained_tx,
        retired_tx,
    };

    (handle, service)
}

// Cluster operations

/// How long a stopping leader waits for another voter to take over. Below the
/// 15 seconds the master gives a control worker to stop.
const HAND_OVER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// How long one voter gets to win the election it was asked for before the
/// next is asked: the leader lease (`election_timeout_max`) the other voters
/// hold, and a margin.
const HAND_OVER_ROUND: std::time::Duration = std::time::Duration::from_millis(2500);

/// The voters a leader hands over to, most up-to-date first: by the log index
/// each has replicated, then by node ID.
fn hand_over_order(
    me: NodeId,
    voters: &std::collections::BTreeSet<NodeId>,
    matched: &BTreeMap<NodeId, Option<u64>>,
) -> Vec<NodeId> {
    let mut order: Vec<NodeId> = voters.iter().copied().filter(|id| *id != me).collect();
    order.sort_by_key(|id| (std::cmp::Reverse(matched.get(id).copied().flatten()), *id));
    order
}

/// A leader that stops (upgrade, restart, shutdown) hands leadership to the
/// most up-to-date voter first, so the cluster does not wait out an election
/// timeout to notice it is gone, and it cannot be elected again on its way
/// down. A follower only stops standing for election. Never fails: a
/// hand-over that does not happen is logged and the others elect a leader as
/// after a crash.
async fn hand_over(raft: Arc<ClusterRaft>, tls: Arc<rustls::ClientConfig>) {
    // Stopping: this node is not a candidate from here on.
    raft.runtime_config().elect(false);
    if let Err(e) = give_leadership(&raft, tls).await {
        warn!(reason = %format!("{e:#}"), "cluster: leadership not handed over; the others elect a leader on their own");
    }
}

/// `keel cluster demote`: hand leadership to the most up-to-date voter and
/// stay a voter. Returns the new leader.
pub async fn demote(raft: &ClusterRaft, tls: Arc<rustls::ClientConfig>) -> Result<NodeId> {
    let m = raft.metrics().borrow().clone();
    if m.current_leader != Some(m.id) {
        anyhow::bail!("this node is not the leader");
    }
    // Not a candidate in the election it asks for.
    raft.runtime_config().elect(false);
    let given = give_leadership(raft, tls).await;
    raft.runtime_config().elect(true);
    given?.context("this node is the only voter; there is nobody to hand leadership to")
}

/// On a leader: ask the other voters, most up-to-date first, to start an
/// election until one of them leads. `None` on a follower and on the only
/// voter. Without a reachable majority there is nobody to hand over to.
async fn give_leadership(raft: &ClusterRaft, tls: Arc<rustls::ClientConfig>) -> Result<Option<NodeId>> {
    let m = raft.metrics().borrow().clone();
    if m.current_leader != Some(m.id) {
        return Ok(None);
    }
    let membership = m.membership_config.membership();
    let voters: std::collections::BTreeSet<NodeId> = membership.voter_ids().collect();
    let addrs: BTreeMap<NodeId, String> = membership.nodes().map(|(id, n)| (*id, n.addr.clone())).collect();
    let matched: BTreeMap<NodeId, Option<u64>> =
        m.replication.iter().flatten().map(|(id, log)| (*id, log.as_ref().map(|l| l.index))).collect();
    let targets: Vec<(NodeId, String)> =
        hand_over_order(m.id, &voters, &matched).into_iter().filter_map(|id| Some((id, addrs.get(&id)?.clone()))).collect();
    if targets.is_empty() {
        return Ok(None);
    }
    let reachable = probe_reachable(&targets).await + usize::from(voters.contains(&m.id));
    if reachable < voters.len() / 2 + 1 {
        anyhow::bail!("no majority reachable: {reachable} of {} voters", voters.len());
    }

    // The other voters refuse an election while they hear from this leader.
    raft.runtime_config().heartbeat(false);
    let started = std::time::Instant::now();
    let mut metrics = raft.metrics();
    for (id, addr) in targets.iter().cycle() {
        let left = HAND_OVER_TIMEOUT.saturating_sub(started.elapsed());
        if left.is_zero() {
            break;
        }
        if let Err(e) = crate::cluster::network::send_elect(addr, Arc::clone(&tls)).await {
            debug!(node_id = id, error = %format!("{e:#}"), "cluster: hand-over: voter did not start an election");
        }
        let other = |m: &openraft::RaftMetrics<NodeId, BasicNode>| m.current_leader.filter(|l| *l != m.id);
        let won = tokio::time::timeout(left.min(HAND_OVER_ROUND), metrics.wait_for(|m| other(m).is_some())).await;
        if let Ok(Ok(m)) = won {
            let leader = other(&m);
            info!(leader, ms = started.elapsed().as_millis() as u64, "cluster: leadership handed over");
            return Ok(leader);
        }
    }
    // Still the leader: lead on.
    raft.runtime_config().heartbeat(true);
    anyhow::bail!("no other voter took over in {}s", HAND_OVER_TIMEOUT.as_secs())
}

/// A leader asked this node to take over: start an election. Only the leader
/// this node follows may ask, and only a voter can stand.
async fn start_election(raft: &ClusterRaft, from: Option<NodeId>) -> Result<()> {
    let m = raft.metrics().borrow().clone();
    if from.is_none() || from != m.current_leader {
        anyhow::bail!("election refused: node {from:?} is not the leader node {} follows", m.id);
    }
    if !m.membership_config.membership().voter_ids().any(|id| id == m.id) {
        anyhow::bail!("election refused: node {} is not a voter", m.id);
    }
    info!(leader = from, "cluster: the leader hands over; starting an election");
    raft.trigger().elect().await.map_err(|e| anyhow::anyhow!("election not started: {e}"))
}

/// How long a config push may take to commit on the leader.
const PUSH_COMMIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Commit `files` as the cluster's next config version and return it. The set
/// is first built against this node's `node.hcl`, so a version that does not
/// load is never committed. Without a reachable majority the push fails at
/// once instead of waiting for a commit that cannot happen; traffic is not
/// affected either way. A follower forwards the push to the leader, which
/// checks it again against its own `node.hcl`.
pub async fn push_config(
    raft: &ClusterRaft,
    tls: Arc<rustls::ClientConfig>,
    node_file: &str,
    files: FileSet,
) -> Result<u64> {
    crate::config::assemble(node_file, &files).context("config not pushed")?;

    let m = raft.metrics().borrow().clone();
    let membership = m.membership_config.membership();
    let voters: std::collections::BTreeSet<NodeId> = membership.voter_ids().collect();
    let others: Vec<(NodeId, String)> = membership
        .nodes()
        .filter(|(id, _)| voters.contains(id) && **id != m.id)
        .map(|(id, n)| (*id, n.addr.clone()))
        .collect();
    let reachable = probe_reachable(&others).await + usize::from(voters.contains(&m.id));
    if reachable < voters.len() / 2 + 1 {
        anyhow::bail!("no quorum: {reachable} of {} members reachable; config not pushed", voters.len());
    }

    if m.current_leader == Some(m.id) {
        let write = raft.client_write(ClientRequest::SetConfigFiles { files });
        return match tokio::time::timeout(PUSH_COMMIT_TIMEOUT, write).await {
            Ok(Ok(resp)) => Ok(resp.log_id.index),
            Ok(Err(e)) => anyhow::bail!("config push failed: {e}"),
            Err(_) => anyhow::bail!("config push did not commit within {}s", PUSH_COMMIT_TIMEOUT.as_secs()),
        };
    }
    let leader = m
        .current_leader
        .and_then(|l| membership.nodes().find(|(id, _)| **id == l).map(|(_, n)| n.addr.clone()))
        .context("no leader known; try again")?;
    crate::cluster::network::send_config(&leader, tls, files).await
}

/// Whether this node's config files become a new version at startup. A node
/// whose files differ from the version it last applied pushes them — they
/// were edited while it was stopped, and the later push wins. A leader with
/// nothing committed yet seeds version 1 from them. Otherwise nothing is
/// pushed, and the committed version reaches the node through the log.
async fn reconcile_config(
    raft: Arc<ClusterRaft>,
    tls: Arc<rustls::ClientConfig>,
    node_file: Arc<String>,
    state_dir: std::path::PathBuf,
    files: FileSet,
    config: watch::Receiver<Option<ConfigVersion>>,
) {
    let applied = match applied::read(&state_dir) {
        Ok(a) => a,
        Err(e) => {
            warn!(error = %format!("{e:#}"), "cluster: cannot read the last applied config version");
            return;
        }
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let leader = loop {
        let m = raft.metrics().borrow().clone();
        if let Some(leader) = m.current_leader {
            break leader == m.id;
        }
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    };
    let push = match &applied {
        Some(a) if a.hash != applied::hash(&files) => {
            info!(last_applied = a.version, "cluster: config files changed while stopped; pushing them as a new version");
            true
        }
        Some(_) => false,
        None => leader && config.borrow().is_none(),
    };
    if !push {
        return;
    }
    loop {
        match push_config(&raft, Arc::clone(&tls), &node_file, files.clone()).await {
            Ok(version) => {
                info!(version, "cluster: config files committed as a new version");
                return;
            }
            Err(e) if tokio::time::Instant::now() >= deadline => {
                error!(error = %format!("{e:#}"), "cluster: config files not pushed");
                return;
            }
            Err(e) if e.to_string().starts_with("config not pushed") => {
                error!(error = %format!("{e:#}"), "cluster: config files not pushed");
                return;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
        }
    }
}

/// Replicate an ACME certificate to the cluster via Raft. Returns when
/// committed — every current node has it; late joiners get it via snapshot.
pub async fn push_cert(
    raft: &ClusterRaft,
    host: String,
    cert_pem: String,
    key_pem: String,
) -> Result<()> {
    raft.client_write(ClientRequest::SetCert { host, cert_pem, key_pem })
        .await
        .map_err(|e| anyhow::anyhow!("cert push failed: {e:?}"))?;
    Ok(())
}

/// Publish an HTTP-01 challenge token to the cluster via Raft. Returns the
/// log index of the entry once committed; use [`wait_replicated_to_all`] to
/// confirm every node holds it before telling the CA to validate.
pub async fn push_challenge(
    raft: &ClusterRaft,
    token: String,
    key_auth: String,
) -> Result<u64> {
    let resp = raft
        .client_write(ClientRequest::SetChallenge { token, key_auth })
        .await
        .map_err(|e| anyhow::anyhow!("challenge push failed: {e:?}"))?;
    Ok(resp.log_id.index)
}

/// Commit the cluster CA once, from the bootstrap node. Retried until this
/// node is leader and the entry commits: joiners retry until it has.
async fn commit_cluster_ca(raft: Arc<ClusterRaft>, cert_pem: String, key_pem: String) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let entry = ClientRequest::SetClusterCa { cert_pem: cert_pem.clone(), key_pem: key_pem.clone() };
        match raft.client_write(entry).await {
            Ok(_) => {
                info!("cluster: cluster CA committed; every member can admit joiners");
                return;
            }
            Err(e) if tokio::time::Instant::now() >= deadline => {
                error!(error = %e, "cluster: cannot commit the cluster CA; no node can admit joiners");
                return;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
        }
    }
}

/// Generate a new control CA and commit it. Run on the leader.
async fn replace_control_ca(raft: &ClusterRaft) -> Result<()> {
    let (cert_pem, key_pem) = crate::control::ca::ControlCa::generate()?;
    push_control_ca(raft, cert_pem, key_pem).await?;
    info!("cluster: control CA replaced; every earlier keelconfig is revoked");
    Ok(())
}

/// Commit an ACME issuer's account so every node, and every later leader,
/// uses the same one.
pub async fn push_acme_account(raft: &ClusterRaft, issuer: String, account: String) -> Result<()> {
    raft.client_write(ClientRequest::SetAcmeAccount { issuer, account })
        .await
        .map_err(|e| anyhow::anyhow!("ACME account replication failed: {e:?}"))?;
    Ok(())
}

fn drained_reply(result: Result<()>) -> Vec<u8> {
    match result {
        Ok(()) => serde_json::to_vec(&RpcResponse::<_> {
            ok: Some(crate::cluster::network::StepDownReply { message: "done".into() }),
            err: None,
        })
        .unwrap(),
        Err(e) => serde_json::to_vec(&RpcResponse::<()> { ok: None, err: Some(format!("{e:#}")) }).unwrap(),
    }
}

async fn commit_drained(raft: &ClusterRaft, address: String, drain: bool) -> Result<()> {
    let request = if drain { ClientRequest::DrainBackend { address } } else { ClientRequest::ActivateBackend { address } };
    raft.client_write(request).await.map_err(|e| anyhow::anyhow!("not committed: {e:?}"))?;
    Ok(())
}

/// Commit the control CA so every node serves and issues from the same one.
pub async fn push_control_ca(raft: &ClusterRaft, cert_pem: String, key_pem: String) -> Result<()> {
    raft.client_write(ClientRequest::SetControlCa { cert_pem, key_pem })
        .await
        .map_err(|e| anyhow::anyhow!("control CA push failed: {e:?}"))?;
    Ok(())
}

/// Retract a challenge token after its order completes (pass or fail).
pub async fn remove_challenge(raft: &ClusterRaft, token: String) -> Result<()> {
    raft.client_write(ClientRequest::RemoveChallenge { token })
        .await
        .map_err(|e| anyhow::anyhow!("challenge removal failed: {e:?}"))?;
    Ok(())
}

/// Wait until every cluster member's log has replicated up to `index`, or
/// `timeout` elapses. Runs on the leader (followers have no replication view).
///
/// Commit only proves a quorum holds the entry; this confirms ALL members do —
/// the CA may validate an HTTP-01 challenge from multiple vantage points that
/// can land on any node. On timeout the lagging node IDs are returned so the
/// caller can log them and decide to proceed on the quorum guarantee alone.
pub async fn wait_replicated_to_all(
    raft: &ClusterRaft,
    index: u64,
    timeout: std::time::Duration,
) -> std::result::Result<(), Vec<NodeId>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let m = raft.metrics().borrow().clone();
        let members: Vec<NodeId> =
            m.membership_config.membership().nodes().map(|(id, _)| *id).collect();
        let lagging: Vec<NodeId> = members
            .iter()
            .filter(|id| {
                if **id == m.id {
                    return m.last_applied.is_none_or(|l| l.index < index);
                }
                let matched = m
                    .replication
                    .as_ref()
                    .and_then(|r| r.get(*id).cloned().flatten());
                matched.is_none_or(|l| l.index < index)
            })
            .copied()
            .collect();
        if lagging.is_empty() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(lagging);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

// Stepdown
//
// A stepdown gracefully removes the local node from the cluster: the removal is
// committed to the Raft log (so every remaining node accepts it), and if the
// leaving node is the leader, openraft steps it down once the change commits and
// the remaining voters elect a new leader.

/// How long to wait for the membership change to commit before declaring that
/// the cluster (probably) has no quorum for it.
const STEPDOWN_COMMIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Per-peer TCP reachability probe timeout for the pre-stepdown quorum check.
const STEPDOWN_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Gracefully remove the local node from the cluster. Runs on the leaving node.
///
/// Before committing anything, the remaining voters are probed over TCP: if fewer
/// than a majority of the post-stepdown cluster are reachable, the cluster would
/// lose quorum and the stepdown is refused unless `force` is set.
pub async fn stepdown(
    raft: &ClusterRaft,
    client_tls: &Arc<rustls::ClientConfig>,
    force: bool,
) -> Result<String> {
    let m = raft.metrics().borrow().clone();
    let my_id = m.id;
    let membership = m.membership_config.membership().clone();
    let voters: std::collections::BTreeSet<NodeId> = membership.voter_ids().collect();
    let addrs: BTreeMap<NodeId, String> =
        membership.nodes().map(|(id, n)| (*id, n.addr.clone())).collect();

    let Some(leader_id) = m.current_leader else {
        anyhow::bail!(
            "cluster has no leader — a membership change cannot be committed right now; \
             retry once a leader is elected"
        );
    };

    if voters.contains(&my_id) {
        let remaining: Vec<(NodeId, String)> = voters
            .iter()
            .filter(|id| **id != my_id)
            .filter_map(|id| addrs.get(id).map(|a| (*id, a.clone())))
            .collect();

        if remaining.is_empty() {
            anyhow::bail!(
                "this node is the only voter in the cluster; stepping down would destroy it. \
                 Shut the node down instead (the membership change could never commit)"
            );
        }

        // Quorum-loss check: after stepdown the remaining voters must be able to
        // form a majority among themselves. Probe their cluster listeners.
        let reachable = probe_reachable(&remaining).await;
        let needed = remaining.len() / 2 + 1;
        if reachable < needed {
            let msg = format!(
                "Performing this action would cause the cluster to lose quorum: \
                 after stepdown {needed} of {} remaining voter(s) must be reachable \
                 to commit changes, but only {reachable} responded.",
                remaining.len(),
            );
            if !force {
                anyhow::bail!("{msg} Refusing to step down — re-run with --force to attempt anyway.");
            }
            warn!("cluster: {msg} Proceeding due to --force");
        }
    }

    if leader_id == my_id {
        let msg = apply_stepdown(raft, my_id).await?;
        Ok(format!("{msg}. Leadership handed over to the remaining voters; it is safe to stop this node"))
    } else {
        let leader_addr = addrs
            .get(&leader_id)
            .with_context(|| format!("address of leader {leader_id} unknown"))?;
        let msg = network::send_stepdown(leader_addr, Arc::clone(client_tls), my_id).await?;
        Ok(format!("{msg}. It is safe to stop this node"))
    }
}

/// Commit the membership change that removes `node_id`. Must run on the leader —
/// either locally (leader stepping itself down; openraft demotes it after commit)
/// or on behalf of a follower that forwarded a StepDown RPC.
///
/// `change_membership` returns only after the change is committed by quorum, so a
/// successful return means every remaining node has accepted the stepdown.
pub async fn apply_stepdown(raft: &ClusterRaft, node_id: NodeId) -> Result<String> {
    let m = raft.metrics().borrow().clone();
    if m.current_leader != Some(m.id) {
        anyhow::bail!(
            "this node is not the leader (current leader: {}); cannot apply stepdown",
            m.current_leader.map(|l| l.to_string()).unwrap_or_else(|| "none".to_owned())
        );
    }

    let membership = m.membership_config.membership().clone();
    let voters: std::collections::BTreeSet<NodeId> = membership.voter_ids().collect();
    if !membership.nodes().any(|(id, _)| *id == node_id) {
        anyhow::bail!("node {node_id} is not a cluster member");
    }

    let mut remove = std::collections::BTreeSet::new();
    remove.insert(node_id);
    let change = if voters.contains(&node_id) {
        if voters.len() == 1 {
            anyhow::bail!("node {node_id} is the only voter; the cluster cannot remove it");
        }
        openraft::ChangeMembers::RemoveVoters(remove)
    } else {
        // Learners hold no quorum weight; just drop the node entry.
        openraft::ChangeMembers::RemoveNodes(remove)
    };

    // retain=false removes the node from the membership entirely (not learner).
    let deadline = tokio::time::Instant::now() + STEPDOWN_COMMIT_TIMEOUT;
    let removed = when_membership_free(deadline, || raft.change_membership(change.clone(), false));
    match tokio::time::timeout_at(deadline, removed).await
    {
        Err(_) => anyhow::bail!(
            "membership change did not commit within {}s — the cluster has likely lost quorum",
            STEPDOWN_COMMIT_TIMEOUT.as_secs()
        ),
        Ok(Err(e)) => anyhow::bail!("membership change failed: {e}"),
        Ok(Ok(_)) => {
            info!(node_id, "cluster: node stepped down (membership change committed)");
            Ok(format!("node {node_id} removed from cluster membership (committed by quorum)"))
        }
    }
}

/// Remove member `node_id` for good. Runs on the leader. The node ID is
/// retired first — every peer refuses its certificate, and a join under it,
/// from that commit on — then the membership change is committed; a leader
/// removing itself steps down after that. No quorum probe: without a
/// majority, the commit fails like any write.
pub async fn apply_remove(raft: &ClusterRaft, node_id: NodeId) -> Result<String> {
    let m = raft.metrics().borrow().clone();
    let membership = m.membership_config.membership().clone();
    let Some(addr) = membership.nodes().find(|(id, _)| **id == node_id).map(|(_, n)| n.addr.clone()) else {
        anyhow::bail!("node {node_id} is not a cluster member");
    };
    let remaining = membership.voter_ids().filter(|id| *id != node_id).count();
    if remaining == 0 {
        anyhow::bail!("node {node_id} is the only voter; the cluster cannot remove it");
    }

    // A leader cannot commit anything once it has removed itself.
    let retire = raft.client_write(ClientRequest::RetireNode { node_id });
    match tokio::time::timeout(STEPDOWN_COMMIT_TIMEOUT, retire).await {
        Err(_) => anyhow::bail!("removal did not commit within {}s; is a majority reachable?", STEPDOWN_COMMIT_TIMEOUT.as_secs()),
        Ok(Err(e)) => anyhow::bail!("removal failed: {e}"),
        Ok(Ok(_)) => {}
    }
    apply_stepdown(raft, node_id).await?;
    info!(node_id, addr, "cluster: node removed; its node ID is refused from now on");
    Ok(format!(
        "removed {node_id} ({addr}); {remaining} voters remain, quorum {}\ncertificate keel-node-{node_id} refused from now on",
        remaining / 2 + 1
    ))
}

/// Count how many peers accept a TCP connection on their cluster address within
/// the probe timeout. A coarse liveness signal, measured from the leaving node.
async fn probe_reachable(peers: &[(NodeId, String)]) -> usize {
    let mut set = tokio::task::JoinSet::new();
    for (_, addr) in peers {
        let addr = addr.clone();
        set.spawn(async move {
            matches!(
                tokio::time::timeout(STEPDOWN_PROBE_TIMEOUT, TcpStream::connect(&addr)).await,
                Ok(Ok(_))
            )
        });
    }
    let mut up = 0;
    while let Some(res) = set.join_next().await {
        if matches!(res, Ok(true)) {
            up += 1;
        }
    }
    up
}

#[cfg(test)]
mod hand_over_tests {
    use super::hand_over_order;

    #[test]
    fn the_most_up_to_date_voter_is_asked_first() {
        let voters = [1, 2, 3, 4].into();
        // Node 5 is a learner: it replicates, and is never asked.
        let matched = [(2, Some(7)), (3, Some(9)), (4, None), (5, Some(9))].into();
        assert_eq!(hand_over_order(1, &voters, &matched), vec![3, 2, 4]);
        // Equal logs: by node ID. No replication view at all: every other voter.
        let matched = [(2, Some(9)), (3, Some(9))].into();
        assert_eq!(hand_over_order(1, &voters, &matched), vec![2, 3, 4]);
        assert_eq!(hand_over_order(3, &voters, &Default::default()), vec![1, 2, 4]);
        assert!(hand_over_order(1, &[1].into(), &Default::default()).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::{claimed_sender, decide_start, identity, join_key, join_open, join_seal, node_id_from_cn, persist, Ca, ClusterOpts, Start};

    fn opts(name: &str, join: &[&str]) -> ClusterOpts {
        let state_dir = std::env::temp_dir().join(format!("keel-start-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state_dir);
        std::fs::create_dir_all(&state_dir).unwrap();
        ClusterOpts {
            node_id: 1,
            cluster_addr: Some("0.0.0.0:7654".into()),
            advertise: "10.0.0.1:7654".into(),
            state_dir,
            force_new_cluster: false,
            node_file: String::new(),
            config_dir: std::path::PathBuf::new(),
            startup_files: Default::default(),
            secret: Some("s".into()),
            join: join.iter().map(|a| a.to_string()).collect(),
        }
    }

    fn remember(opts: &ClusterOpts, ids: &[u64]) {
        let members = ids
            .iter()
            .map(|id| identity::Member { node_id: *id, addr: format!("10.0.0.{id}:7654"), role: "voter".into() })
            .collect();
        identity::write_members(&opts.state_dir, &identity::MemberList { members }).unwrap();
    }

    /// A store whose membership is `ids`.
    fn stored(ids: &[u64]) -> persist::Loaded {
        let nodes: std::collections::BTreeMap<u64, openraft::BasicNode> =
            ids.iter().map(|id| (*id, openraft::BasicNode { addr: format!("10.0.0.{id}:7654") })).collect();
        let voters: std::collections::BTreeSet<u64> = ids.iter().copied().collect();
        let membership = openraft::Membership::new(vec![voters], nodes);
        let entry = openraft::Entry::<crate::cluster::types::TypeConfig> {
            log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: openraft::EntryPayload::Membership(membership),
        };
        persist::Loaded { vote: Some(openraft::Vote::new(1, 1)), log: [(1, entry)].into(), ..Default::default() }
    }

    #[test]
    fn stored_state_restores() {
        assert!(matches!(decide_start(&opts("restore", &[]), &stored(&[1])).unwrap(), Start::Restore));
        // A member of a larger cluster ignores a join list it no longer needs.
        let o = opts("restore-member", &["10.0.0.9:7654"]);
        assert!(matches!(decide_start(&o, &stored(&[1, 2, 3])).unwrap(), Start::Restore));
    }

    #[test]
    fn a_node_alone_in_its_store_refuses_to_join_elsewhere() {
        let o = opts("alone-join", &["10.0.0.2:7654"]);
        let err = decide_start(&o, &stored(&[1])).err().expect("refused").to_string();
        assert!(err.contains("started a cluster of its own") && err.contains("raft"), "{err}");
    }

    #[test]
    fn a_node_that_lost_its_state_rejoins_through_the_members_it_knew_never_bootstraps() {
        let o = opts("rejoin", &[]);
        remember(&o, &[1, 2, 3]);
        match decide_start(&o, &persist::Loaded::default()).unwrap() {
            Start::Join(targets) => assert_eq!(targets, vec!["10.0.0.2:7654", "10.0.0.3:7654"]),
            _ => panic!("must rejoin"),
        }
    }

    #[test]
    fn a_lone_node_that_lost_its_state_starts_over() {
        let o = opts("alone", &[]);
        remember(&o, &[1]);
        assert!(matches!(decide_start(&o, &persist::Loaded::default()).unwrap(), Start::Bootstrap));
    }

    #[test]
    fn a_new_node_joins_when_told_to_and_starts_a_cluster_otherwise() {
        let empty = persist::Loaded::default();
        assert!(matches!(decide_start(&opts("new", &[]), &empty).unwrap(), Start::Bootstrap));
        match decide_start(&opts("new-j", &["10.0.0.9:7654"]), &empty).unwrap() {
            Start::Join(targets) => assert_eq!(targets, vec!["10.0.0.9:7654"]),
            _ => panic!("must join"),
        }
        // One node file for every node: its own address in the list is skipped.
        let only_self = opts("new-self", &["10.0.0.1:7654"]);
        assert!(matches!(decide_start(&only_self, &empty).unwrap(), Start::Bootstrap));
    }
    use crate::cluster::network::RpcRequest;
    use openraft::raft::{AppendEntriesRequest, VoteRequest};
    use openraft::Vote;

    #[test]
    fn node_id_comes_from_the_certificate_name() {
        assert_eq!(node_id_from_cn("keel-node-16015459039218506576"), Some(16015459039218506576));
        assert_eq!(node_id_from_cn("keel-node-x"), None);
        assert_eq!(node_id_from_cn("keel-control"), None);
    }

    #[test]
    fn requests_name_their_sender_except_a_forwarded_join() {
        let vote = RpcRequest::Vote(VoteRequest::new(Vote::new(3, 7), None));
        assert_eq!(claimed_sender(&vote), Some(7));
        let append = RpcRequest::AppendEntries(AppendEntriesRequest {
            vote: Vote::new_committed(3, 9),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        });
        assert_eq!(claimed_sender(&append), Some(9));
        assert_eq!(claimed_sender(&RpcRequest::StepDown { node_id: 4 }), Some(4));
        assert_eq!(claimed_sender(&RpcRequest::Join { node_id: 5, addr: "10.0.0.5:7654".into() }), None);
    }

    #[test]
    fn a_replicated_ca_issues_node_certificates() {
        let ca = Ca::generate().unwrap();
        let copy = Ca::from_pems(&ca.cert_pem, &ca.key_pem).unwrap();
        let (cert_pem, _) = copy.issue_node_cert(42).unwrap();
        use rustls::pki_types::pem::PemObject;
        let der = super::CertificateDer::pem_slice_iter(cert_pem.as_bytes()).next().unwrap().unwrap();
        let cert = openssl::x509::X509::from_der(der.as_ref()).unwrap();
        let ca_cert = openssl::x509::X509::from_pem(ca.cert_pem.as_bytes()).unwrap();
        assert!(cert.verify(&ca_cert.public_key().unwrap()).unwrap(), "signed by the original CA");
        let cn = cert.subject_name().entries_by_nid(openssl::nid::Nid::COMMONNAME).next().unwrap();
        assert_eq!(cn.data().to_string().unwrap(), "keel-node-42");
    }

    #[test]
    fn join_roundtrip_same_secret() {
        let key = join_key("a-high-entropy-cluster-token");
        let sealed = join_seal(&key, b"hello cluster").unwrap();
        // Ciphertext must not contain the plaintext.
        assert!(!sealed.windows(5).any(|w| w == b"hello"));
        assert_eq!(join_open(&key, &sealed).unwrap(), b"hello cluster");
    }

    #[test]
    fn join_wrong_secret_rejected() {
        let sealed = join_seal(&join_key("correct-secret"), b"payload").unwrap();
        assert!(join_open(&join_key("wrong-secret"), &sealed).is_none());
    }

    #[test]
    fn join_tamper_rejected() {
        let key = join_key("secret");
        let mut sealed = join_seal(&key, b"payload").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff; // flip a tag bit
        assert!(join_open(&key, &sealed).is_none());
    }

    #[test]
    fn join_nonces_differ_per_message() {
        let key = join_key("secret");
        let a = join_seal(&key, b"x").unwrap();
        let b = join_seal(&key, b"x").unwrap();
        // Random nonce ⇒ identical plaintext produces different frames.
        assert_ne!(a, b);
    }
}
