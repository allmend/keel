//! Certificate store shared by every TLS listener.
//!
//! Each vhost certificate is parsed at load time into a rustls `CertifiedKey`,
//! which every listener kind resolves from: the Pingora proxy listeners, the
//! TCP `terminate` mode, and HTTP/3. The map is swapped atomically, so a
//! SIGHUP reload or an ACME issuance replaces the certificate for all of them
//! at once. Before pingora 0.9 the proxy listeners needed an OpenSSL pair of
//! their own, because rustls had no per-handshake certificate callback there.

use anyhow::Context;
use arc_swap::ArcSwap;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{info, warn};

// Crypto provider

/// The crypto provider every rustls config in keel is built with: ring.
///
/// rustls 0.23.48 deprecated ring's provider because it has no post-quantum
/// key exchange; this is the one place that still names it, so moving to
/// another provider is a change here and nowhere else.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> = std::sync::OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

/// Make [`crypto_provider`] the process default, for the rustls users that
/// build their own configs (Pingora's listeners, instant-acme). Idempotent.
pub fn install_default_provider() {
    let _ = rustls::crypto::CryptoProvider::install_default((*crypto_provider()).clone());
}

// Cert store

#[derive(Clone)]
struct CertPair {
    rustls: Arc<CertifiedKey>,
}

impl CertPair {
    fn from_pem(cert_pem: &[u8], key_pem: &[u8], label: &str) -> anyhow::Result<Self> {
        let key = certified_key(cert_pem, key_pem)
            .map_err(|e| anyhow::anyhow!("certificate '{label}' unusable: {e}"))?;
        Ok(CertPair { rustls: Arc::new(key) })
    }
}

/// Parse a PEM chain and key into what rustls serves. The full chain is kept
/// so clients receive intermediates; the leaf is first, as in the file.
fn certified_key(cert_pem: &[u8], key_pem: &[u8]) -> anyhow::Result<CertifiedKey> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem).collect::<Result<_, _>>()?;
    if chain.is_empty() {
        anyhow::bail!("no certificate in PEM");
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => anyhow::anyhow!("no private key in PEM"),
        e => anyhow::anyhow!("private key: {e}"),
    })?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| anyhow::anyhow!("unsupported key type: {e}"))?;
    Ok(CertifiedKey::new(chain, signing))
}

type CertMap = HashMap<String, CertPair>;

/// Holds parsed TLS certificates for all vhosts, swappable atomically on hot reload.
pub struct CertStore {
    inner: Arc<ArcSwap<CertMap>>,
}

impl CertStore {
    /// Load the certificates `cfg` names, with `issued` holding the ACME
    /// certificates (host → cert PEM, key PEM). Returns an error if any cert
    /// or key cannot be read or parsed.
    pub fn build(cfg: &crate::config::Config, issued: &Issued) -> anyhow::Result<Self> {
        Ok(CertStore::from_map(load_cert_map(cfg, issued)?.0))
    }

    fn from_map(map: CertMap) -> Self {
        CertStore { inner: Arc::new(ArcSwap::from_pointee(map)) }
    }

    /// A store holding one in-memory certificate, for tests of TLS listeners.
    #[cfg(test)]
    pub fn with_test_cert(host: &str, cert_pem: &str, key_pem: &str) -> Self {
        let mut map = HashMap::new();
        map.insert(host.to_owned(), CertPair::from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), host).unwrap());
        CertStore::from_map(map)
    }

    /// The rustls view: a `ResolvesServerCert` that reads this store on every
    /// handshake, so certificates swapped in later are served without
    /// rebuilding the `ServerConfig`.
    pub fn rustls_resolver(&self) -> Arc<RustlsCertResolver> {
        Arc::new(RustlsCertResolver { certs: Arc::clone(&self.inner) })
    }

    /// A rustls `ServerConfig` backed by this store. `alpn` lists the
    /// protocols to offer (for example `["h3"]` or `["http/1.1"]`); empty
    /// offers none. TLS 1.2 is the floor, as on the Pingora listeners.
    #[allow(dead_code)] // the HTTP/3 listener will use SNI-only resolution
    pub fn rustls_server_config(&self, alpn: &[&str]) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        self.build_server_config(alpn, self.rustls_resolver())
    }

    /// Like `rustls_server_config`, but a client that sends no SNI, or one
    /// with no certificate of its own, is served `default_host`'s. TCP
    /// clients (redis-cli, older libpq) often send no SNI at all.
    pub fn rustls_server_config_with_default(
        &self,
        alpn: &[&str],
        default_host: &str,
    ) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        let resolver = Arc::new(DefaultingResolver {
            inner: self.rustls_resolver(),
            default_host: default_host.to_owned(),
        });
        self.build_server_config(alpn, resolver)
    }

    fn build_server_config(
        &self,
        alpn: &[&str],
        resolver: Arc<dyn ResolvesServerCert>,
    ) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        install_default_provider();
        let mut cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        Ok(Arc::new(cfg))
    }

    /// Re-read all cert/key files from the new config and atomically swap them in.
    /// On failure, keeps the previous certificates and returns the error.
    /// A host whose ACME certificate is not issued yet keeps the certificate
    /// it had, so switching a vhost to ACME serves the old one until then.
    pub fn reload(&self, cfg: &crate::config::Config, issued: &Issued) -> anyhow::Result<()> {
        let (mut map, pending) = load_cert_map(cfg, issued)?;
        let current = self.inner.load();
        for host in pending {
            if let Some(pair) = current.get(&host) {
                info!(host, "TLS: serving the previous certificate until the ACME certificate is issued");
                map.insert(host, pair.clone());
            }
        }
        self.inner.store(Arc::new(map));
        Ok(())
    }
}

/// ACME certificates by host: (cert PEM, key PEM). The control worker reads
/// them from `acme.storage` and hands them to the workers, which cannot.
pub type Issued = crate::cluster::types::CertMap;

/// Cert/key file paths for an ACME-managed host inside the storage directory.
pub fn acme_cert_paths(storage: &str, host: &str) -> (String, String) {
    (format!("{storage}/{host}.crt"), format!("{storage}/{host}.key"))
}

/// Every certificate file `cfg` names (vhost `tls` and `certificate` blocks
/// with `cert`/`key`) reads and parses into a key rustls can use. Part of
/// loading a config, so a push or `keel config validate` refuses what the
/// workers could not serve.
pub fn check_files(cfg: &crate::config::Config) -> anyhow::Result<()> {
    let vhosts = cfg.vhosts.iter().filter_map(|v| {
        let tls = v.tls.as_ref().filter(|t| !t.acme.enabled())?;
        Some((format!("vhost '{}': tls", v.host), tls.cert.as_deref()?, tls.key.as_deref()?))
    });
    let blocks = cfg.certificates.iter().filter_map(|c| Some((format!("certificate '{}'", c.host), c.cert.as_deref()?, c.key.as_deref()?)));
    for (owner, cert, key) in vhosts.chain(blocks) {
        let cert_bytes = cfg.read_file(cert).with_context(|| format!("{owner}.cert"))?;
        let key_bytes = cfg.read_file(key).with_context(|| format!("{owner}.key"))?;
        CertPair::from_pem(&cert_bytes, &key_bytes, cert).with_context(|| owner.clone())?;
    }
    Ok(())
}

/// The certificates `cfg` names, and the hosts whose ACME certificate is not
/// issued yet.
fn load_cert_map(cfg: &crate::config::Config, issued: &Issued) -> anyhow::Result<(CertMap, Vec<String>)> {
    let mut map = HashMap::new();
    let mut pending = Vec::new();

    for vhost in &cfg.vhosts {
        let Some(tls_cfg) = &vhost.tls else { continue };
        let pair = if tls_cfg.acme.enabled() {
            // Before first issuance there is none: start without a cert for
            // this host; the control worker sends it once issued.
            let Some((cert, key)) = issued.get(&vhost.host) else {
                info!(vhost = vhost.host, "TLS: ACME certificate not yet issued");
                pending.push(vhost.host.clone());
                continue;
            };
            CertPair::from_pem(cert.as_bytes(), key.as_bytes(), &format!("ACME {}", vhost.host))?
        } else {
            let cert_path = tls_cfg.cert.clone().expect("validated: cert required without acme");
            let key_path = tls_cfg.key.clone().expect("validated: key required without acme");
            let cert_bytes = cfg.read_file(&cert_path).with_context(|| format!("vhost '{}': tls.cert", vhost.host))?;
            let key_bytes = cfg.read_file(&key_path).with_context(|| format!("vhost '{}': tls.key", vhost.host))?;
            CertPair::from_pem(&cert_bytes, &key_bytes, &cert_path)?
        };
        info!(vhost = vhost.host, "TLS: certificate loaded");
        map.insert(vhost.host.clone(), pair);
    }

    // `certificates:` entries — ACME-issued or bring-your-own — so
    // terminating TCP listeners can serve them by host name.
    for c in &cfg.certificates {
        if map.contains_key(&c.host) {
            continue; // the vhost entry already covers this host
        }
        let pair = match (&c.cert, &c.key) {
            (Some(cert_path), Some(key_path)) => {
                let cert_bytes = cfg.read_file(cert_path).with_context(|| format!("certificate '{}': cert", c.host))?;
                let key_bytes = cfg.read_file(key_path).with_context(|| format!("certificate '{}': key", c.host))?;
                CertPair::from_pem(&cert_bytes, &key_bytes, cert_path)?
            }
            _ => {
                if cfg.acme_effective().is_none() {
                    continue;
                }
                let Some((cert, key)) = issued.get(&c.host) else {
                    info!(host = c.host, "TLS: ACME certificate not yet issued");
                    pending.push(c.host.clone());
                    continue;
                };
                CertPair::from_pem(cert.as_bytes(), key.as_bytes(), &format!("ACME {}", c.host))?
            }
        };
        info!(host = c.host, "TLS: certificate loaded");
        map.insert(c.host.clone(), pair);
    }

    Ok((map, pending))
}

/// Common Name of the client certificate a TLS peer presented, if any.
pub fn peer_common_name(conn: &rustls::ServerConnection) -> Option<String> {
    let der = conn.peer_certificates()?.first()?;
    let cert = openssl::x509::X509::from_der(der.as_ref()).ok()?;
    let cn = cert
        .subject_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()?
        .data()
        .to_string()
        .ok()?;
    Some(cn)
}

/// Client configuration that accepts any backend certificate: wire
/// encryption without backend authentication, the default for
/// re-encrypting TCP listeners and for TLS health probes.
pub fn insecure_client_config() -> Arc<rustls::ClientConfig> {
    install_default_provider();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth(),
    )
}

/// Client configuration that verifies backend certificates against the
/// system trust store plus an optional PEM bundle of extra CAs.
pub fn verifying_client_config(extra_ca_pem: Option<&[u8]>) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    install_default_provider();
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for e in &native.errors {
        warn!(error = %e, "TLS: system trust store entry skipped");
    }
    roots.add_parsable_certificates(native.certs);
    if let Some(pem) = extra_ca_pem {
        let extra: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>()?;
        if extra.is_empty() {
            anyhow::bail!("tls_ca contains no certificates");
        }
        roots.add_parsable_certificates(extra);
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// Accepts any certificate. Used where the point is encryption and liveness,
/// not identity: re-encryption without `tls_verify`, and health probes.
#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Exact SNI match, then its one-label wildcard (`*.example.com`), then the
/// `"*"` entry. Shared by both resolvers so the listener kinds never
/// disagree about which certificate a name gets; the same order routing uses.
fn lookup<'a>(map: &'a CertMap, sni: Option<&str>) -> Option<&'a CertPair> {
    let sni = sni.unwrap_or("*");
    map.get(sni)
        .or_else(|| crate::vhost::wildcard_of(sni).and_then(|w| map.get(&w)))
        .or_else(|| map.get("*"))
}

// SNI cert resolver (rustls)

/// The same selection for rustls: exact SNI, then `"*"`. Reads the live map
/// on every handshake, so it sees hot-swapped certificates immediately.
pub struct RustlsCertResolver {
    certs: Arc<ArcSwap<CertMap>>,
}

// rustls requires Debug on resolvers; never print key material, only names.
impl std::fmt::Debug for RustlsCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let store = self.certs.load();
        let mut hosts: Vec<&String> = store.keys().collect();
        hosts.sort();
        f.debug_struct("RustlsCertResolver").field("hosts", &hosts).finish()
    }
}

impl RustlsCertResolver {
    /// Resolve by name; `None` when no certificate matches, which makes rustls
    /// abort the handshake.
    pub fn resolve_name(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        let store = self.certs.load();
        Some(lookup(&store, sni)?.rustls.clone())
    }
}

impl ResolvesServerCert for RustlsCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_name(client_hello.server_name())
    }
}

/// SNI first, then a listener-specific default host (see
/// `rustls_server_config_with_default`).
#[derive(Debug)]
struct DefaultingResolver {
    inner: Arc<RustlsCertResolver>,
    default_host: String,
}

impl ResolvesServerCert for DefaultingResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.inner
            .resolve_name(client_hello.server_name())
            .or_else(|| self.inner.resolve_name(Some(&self.default_host)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem_pair(name: &str) -> (Vec<u8>, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }

    fn store_with(hosts: &[&str]) -> (CertStore, HashMap<String, Vec<u8>>) {
        let mut map = HashMap::new();
        let mut leaves = HashMap::new();
        for h in hosts {
            let (c, k) = pem_pair(if *h == "*" { "fallback.example" } else { h });
            let pair = CertPair::from_pem(&c, &k, h).unwrap();
            leaves.insert(h.to_string(), pair.rustls.cert[0].to_vec());
            map.insert(h.to_string(), pair);
        }
        (CertStore::from_map(map), leaves)
    }

    fn config(keel_hcl: &str, extra: &[(&str, &[u8])]) -> crate::config::Config {
        let mut set: keel_control::FileSet = extra
            .iter()
            .map(|(p, b)| (p.to_string(), String::from_utf8(b.to_vec()).unwrap()))
            .collect();
        set.insert("keel.hcl".into(), keel_hcl.into());
        crate::config::assemble("", &set).unwrap()
    }

    #[test]
    fn a_vhost_switched_to_acme_keeps_its_certificate_until_one_is_issued() {
        let (c, k) = pem_pair("a.test");
        let pool = "pool \"web\" {\n  backend \"10.0.0.1:80\" {}\n}\n";
        let vhost = |tls: &str| format!("{pool}vhost \"a.test\" {{\n  pool = \"web\"\n{tls}}}\n");
        let head = vhost("");
        let byo = vhost("  tls {\n    cert = \"a.crt\"\n    key  = \"a.key\"\n  }\n");
        let acme = vhost("  tls {\n    acme = true\n  }\n");
        let none = Issued::new();

        let store = CertStore::build(&config(&byo, &[("a.crt", &c), ("a.key", &k)]), &none).unwrap();
        let leaf = || store.rustls_resolver().resolve_name(Some("a.test")).map(|key| key.cert[0].to_vec());
        let byo_leaf = leaf().expect("BYO certificate served");

        store.reload(&config(&acme, &[]), &none).unwrap();
        assert_eq!(leaf(), Some(byo_leaf), "the BYO certificate serves until issuance");

        let (c2, k2) = pem_pair("a.test");
        let issued = Issued::from([("a.test".to_owned(), (String::from_utf8(c2.clone()).unwrap(), String::from_utf8(k2).unwrap()))]);
        store.reload(&config(&acme, &[]), &issued).unwrap();
        let from_pem = CertificateDer::pem_slice_iter(&c2[..]).next().unwrap().unwrap();
        assert_eq!(leaf(), Some(from_pem.to_vec()), "the issued certificate replaces it");

        store.reload(&config(&head, &[]), &issued).unwrap();
        assert_eq!(leaf(), None, "a vhost without TLS has no certificate");
    }

    #[test]
    fn the_served_leaf_is_the_certificate_from_the_pem() {
        let (c, k) = pem_pair("api.example.com");
        let pair = CertPair::from_pem(&c, &k, "test").unwrap();
        assert_eq!(pair.rustls.cert.len(), 1);
        let from_pem = CertificateDer::pem_slice_iter(&c[..]).next().unwrap().unwrap();
        assert_eq!(pair.rustls.cert[0].as_ref(), from_pem.as_ref());
    }

    #[test]
    fn resolves_one_label_wildcard_certificates() {
        let (store, leaves) = store_with(&["*.example.com"]);
        let r = store.rustls_resolver();
        let leaf = |sni: Option<&str>| r.resolve_name(sni).map(|k| k.cert[0].to_vec());
        assert_eq!(leaf(Some("www.example.com")), Some(leaves["*.example.com"].clone()));
        assert_eq!(leaf(Some("*.example.com")), Some(leaves["*.example.com"].clone()));
        assert_eq!(leaf(Some("deep.www.example.com")), None);
        assert_eq!(leaf(Some("example.com")), None);
    }

    #[test]
    fn resolves_exact_then_wildcard_then_none() {
        let (store, leaves) = store_with(&["api.example.com", "*"]);
        let r = store.rustls_resolver();
        let leaf = |sni: Option<&str>| r.resolve_name(sni).map(|k| k.cert[0].to_vec());
        assert_eq!(leaf(Some("api.example.com")), Some(leaves["api.example.com"].clone()));
        assert_eq!(leaf(Some("other.example.com")), Some(leaves["*"].clone()));
        assert_eq!(leaf(None), Some(leaves["*"].clone()));

        let (strict, _) = store_with(&["api.example.com"]);
        assert!(strict.rustls_resolver().resolve_name(Some("other.example.com")).is_none());
        assert!(strict.rustls_resolver().resolve_name(None).is_none());
    }

    #[test]
    fn hot_swap_is_visible_without_rebuilding_the_resolver() {
        let (store, before) = store_with(&["api.example.com"]);
        let resolver = store.rustls_resolver();
        assert_eq!(resolver.resolve_name(Some("api.example.com")).unwrap().cert[0].to_vec(), before["api.example.com"]);

        let (c, k) = pem_pair("api.example.com");
        let renewed = CertPair::from_pem(&c, &k, "renewed").unwrap();
        let renewed_leaf = renewed.rustls.cert[0].to_vec();
        let mut map = HashMap::new();
        map.insert("api.example.com".to_owned(), renewed);
        store.inner.store(Arc::new(map));

        let after = resolver.resolve_name(Some("api.example.com")).unwrap().cert[0].to_vec();
        assert_eq!(after, renewed_leaf);
        assert_ne!(after, before["api.example.com"]);
    }

    #[test]
    fn bad_pem_is_rejected_but_a_mismatched_key_is_not_caught_until_handshake() {
        assert!(CertPair::from_pem(b"nope", b"nope", "x").is_err());
        let (c, _) = pem_pair("a.example");
        let (_, other_key) = pem_pair("b.example");
        // Building the key does not check that it matches the certificate;
        // rustls catches that at handshake time, not at load.
        let pair = CertPair::from_pem(&c, &other_key, "x").unwrap();
        assert_eq!(pair.rustls.cert.len(), 1);
    }

    /// End to end: a rustls server on the store's config serves the SNI
    /// certificate, and a swapped certificate is served on the next handshake.
    #[tokio::test]
    async fn serves_sni_certificates_over_a_real_handshake() {
        use rustls::pki_types::ServerName;
        use tokio::net::TcpListener;

        let (store, leaves) = store_with(&["api.example.com", "*"]);
        let server_cfg = store.rustls_server_config(&["http/1.1"]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(s).await;
                });
            }
        });

        let client_cfg = insecure_client_config();
        let leaf_for = |sni: &'static str| {
            let cfg = Arc::clone(&client_cfg);
            async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                let name = ServerName::try_from(sni).unwrap();
                let stream = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp).await.unwrap();
                stream.get_ref().1.peer_certificates().unwrap()[0].to_vec()
            }
        };
        assert_eq!(leaf_for("api.example.com").await, leaves["api.example.com"]);
        assert_eq!(leaf_for("unknown.example.com").await, leaves["*"]);

        // Swap the exact entry; the running acceptor serves the new one.
        let (c, k) = pem_pair("api.example.com");
        let renewed = CertPair::from_pem(&c, &k, "renewed").unwrap();
        let renewed_leaf = renewed.rustls.cert[0].to_vec();
        let mut map = HashMap::new();
        map.insert("api.example.com".to_owned(), renewed);
        store.inner.store(Arc::new(map));
        assert_eq!(leaf_for("api.example.com").await, renewed_leaf);
    }
}
