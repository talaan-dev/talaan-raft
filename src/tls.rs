//! Per-member certificates on the Raft listener (design 2.4): a server config that never resumes
//! a session, and the identity a verified member certificate carries.
//!
//! The listener itself belongs to the server binary. It accepts TLS with [`server_config`], and for
//! each connection it reads the client leaf with [`peer_identity`] and adds the result as a request
//! extension. The HTTP routers refuse a revoked or expired identity before any handler runs (see
//! `access::refuse_revoked`). A plain-HTTP listener has no identity and only the bearer check.

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::ClientCertVerifier;
use std::sync::Arc;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// The member a verified client certificate belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    /// The member id from the certificate's URI SAN.
    pub id: u64,
    /// The certificate's `notAfter`, in Unix seconds.
    pub not_after: i64,
    /// SHA-256 of the certificate's SubjectPublicKeyInfo: the key the member's record is bound to (see
    /// `Member::spki`).
    pub spki: [u8; 32],
}

/// A server config for the Raft listener. Session resumption is off: a resumed connection would skip
/// the client certificate check, so every connection performs a full handshake and its identity is
/// read again. `client_verifier` must require a client certificate (the binary's chain policy).
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_verifier: Arc<dyn ClientCertVerifier>,
) -> Result<ServerConfig, rustls::Error> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(chain, key)?;
    // Server-side session ids are not stored, and no TLS 1.3 ticket is sent. The ticketer stays
    // at rustls' default, which never produces tickets.
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_tls13_tickets = 0;
    Ok(cfg)
}

/// Read a member identity from a verified leaf certificate. The SANs must be exactly one URI SAN of the
/// form `urn:talaan:<cluster_id>:member:<id>`, where `<id>` is a decimal u64 with no sign and no
/// leading zeros, plus any number of DNS SANs (the `raft_url` host). Any other SAN type (IP, email,
/// otherName, directoryName, registeredID, ...) is refused, and so is a certificate with no URI SAN.
/// The error names the problem.
pub fn peer_identity(cluster_id: &str, leaf: &CertificateDer<'_>) -> Result<PeerIdentity, String> {
    let (_, cert) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| format!("client certificate is not X.509: {e}"))?;
    let san = cert
        .subject_alternative_name()
        .map_err(|e| format!("client certificate SAN: {e}"))?
        .ok_or("client certificate has no subject alternative name")?;
    let mut uri = None;
    for name in &san.value.general_names {
        match name {
            GeneralName::URI(u) => {
                if uri.replace(*u).is_some() {
                    return Err("client certificate needs exactly one URI SAN".into());
                }
            }
            GeneralName::DNSName(_) => {}
            other => {
                return Err(format!(
                    "client certificate SAN of type {} is not allowed; a member certificate carries one URI SAN and DNS names",
                    san_kind(other)
                ));
            }
        }
    }
    let uri = uri.ok_or("client certificate needs exactly one URI SAN")?;
    let id = parse_member_uri(cluster_id, uri)?;
    use sha2::Digest;
    Ok(PeerIdentity {
        id,
        not_after: cert.validity().not_after.timestamp(),
        spki: sha2::Sha256::digest(cert.public_key().raw).into(),
    })
}

/// `sha256/<base64>` of a certificate's SubjectPublicKeyInfo: the pin form the config uses for an
/// intermediate. `None` when the bytes are not X.509.
pub fn spki_pin(der: &[u8]) -> Option<String> {
    use sha2::Digest;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    Some(spki_pin_of(
        &sha2::Sha256::digest(cert.public_key().raw).into(),
    ))
}

/// The pin form of a SHA-256 SPKI digest (see [`spki_pin`]).
pub fn spki_pin_of(digest: &[u8; 32]) -> String {
    use base64::Engine;
    format!(
        "sha256/{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// The member id in a leaf's only URI SAN (`urn:talaan:<cluster>:member:<id>`), for the outbound check
/// that a server answers as the member it was dialled for. The cluster id is checked on the inbound side
/// (`peer_identity`). `None` when there is not exactly one such URI SAN.
pub(crate) fn member_uri_id(der: &[u8]) -> Option<u64> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    let mut uris = san.value.general_names.iter().filter_map(|n| match n {
        GeneralName::URI(u) => Some(*u),
        _ => None,
    });
    let uri = uris.next()?;
    if uris.next().is_some() {
        return None;
    }
    let (head, id) = uri.rsplit_once(":member:")?;
    if !head.starts_with("urn:talaan:") {
        return None;
    }
    let n: u64 = id.parse().ok()?;
    (n.to_string() == id).then_some(n)
}

/// Whether `issuer`'s key verifies the signature on `leaf`. Both must be X.509 (DER).
pub(crate) fn signed_by(leaf: &[u8], issuer: &[u8]) -> bool {
    match (
        X509Certificate::from_der(leaf),
        X509Certificate::from_der(issuer),
    ) {
        (Ok((_, leaf)), Ok((_, issuer))) => {
            leaf.verify_signature(Some(issuer.public_key())).is_ok()
        }
        _ => false,
    }
}

/// The SAN type's name, for the refusal message.
fn san_kind(name: &GeneralName<'_>) -> &'static str {
    match name {
        GeneralName::OtherName(..) => "otherName",
        GeneralName::RFC822Name(_) => "email",
        GeneralName::DNSName(_) => "DNS",
        GeneralName::X400Address(_) => "x400Address",
        GeneralName::DirectoryName(_) => "directoryName",
        GeneralName::EDIPartyName(_) => "ediPartyName",
        GeneralName::URI(_) => "URI",
        GeneralName::IPAddress(_) => "IP",
        GeneralName::RegisteredID(_) => "registeredID",
        GeneralName::Invalid(..) => "invalid",
    }
}

/// `urn:talaan:<cluster_id>:member:<id>` to `<id>`.
fn parse_member_uri(cluster_id: &str, uri: &str) -> Result<u64, String> {
    let rest = uri
        .strip_prefix("urn:talaan:")
        .ok_or_else(|| format!("SAN {uri:?} is not a talaan URN"))?;
    let rest = rest
        .strip_prefix(cluster_id)
        .and_then(|r| r.strip_prefix(":member:"))
        .ok_or_else(|| format!("SAN {uri:?} is not a member of cluster {cluster_id}"))?;
    let digits_ok = !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
        && (rest == "0" || !rest.starts_with('0'));
    if !digits_ok {
        return Err(format!("SAN {uri:?} has no decimal member id"));
    }
    rest.parse()
        .map_err(|_| format!("SAN {uri:?} has a member id out of range"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use rustls::pki_types::pem::PemObject;
    use rustls::server::WebPkiClientVerifier;

    const C: &str = "6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10";

    #[test]
    fn member_uri_parses_only_the_exact_form() {
        assert_eq!(
            parse_member_uri(C, &format!("urn:talaan:{C}:member:7")),
            Ok(7)
        );
        assert_eq!(
            parse_member_uri(C, &format!("urn:talaan:{C}:member:0")),
            Ok(0)
        );
        for bad in [
            format!("urn:talaan:{C}:member:07"),
            format!("urn:talaan:{C}:member:+7"),
            format!("urn:talaan:{C}:member:-7"),
            format!("urn:talaan:{C}:member:"),
            format!("urn:talaan:{C}:member:x"),
            format!("urn:talaan:{C}:operator:7"),
            format!("urn:talaan:{C}:member:18446744073709551616"),
            "urn:talaan:other:member:7".to_string(),
            format!("https://talaan/{C}/member/7"),
        ] {
            assert!(parse_member_uri(C, &bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn leaf_identity_comes_from_the_uri_san() {
        let leaf =
            CertificateDer::from_pem_slice(include_bytes!("../tests/fixtures/certs/member7.pem"))
                .unwrap();
        let id = peer_identity(C, &leaf).unwrap();
        assert_eq!(id.id, 7);
        assert!(
            id.not_after > 1_900_000_000,
            "fixture is valid for a long time"
        );
        assert!(peer_identity("other-cluster", &leaf).is_err());
    }

    #[test]
    fn server_config_turns_resumption_and_tickets_off() {
        let root =
            CertificateDer::from_pem_slice(include_bytes!("../tests/fixtures/certs/root.pem"))
                .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(root).unwrap();
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        let chain = vec![
            CertificateDer::from_pem_slice(include_bytes!("../tests/fixtures/certs/server.pem"))
                .unwrap(),
        ];
        let key =
            PrivateKeyDer::from_pem_slice(include_bytes!("../tests/fixtures/certs/server.key"))
                .unwrap();
        let cfg = server_config(chain, key, verifier).unwrap();
        assert_eq!(cfg.send_tls13_tickets, 0);
        assert_eq!(cfg.max_tls13_tickets, 0);
        assert!(
            !cfg.session_storage.can_cache(),
            "session ids are not stored"
        );
    }

    fn san_fixture(name: &str) -> CertificateDer<'static> {
        let path = format!(
            "{}/tests/fixtures/certs/san/{name}.pem",
            env!("CARGO_MANIFEST_DIR")
        );
        CertificateDer::from_pem_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn a_member_leaf_takes_its_uri_and_any_dns_names() {
        let id = peer_identity(C, &san_fixture("uri_and_dns")).unwrap();
        assert_eq!(id.id, 7);
    }

    #[test]
    fn a_dns_name_shaped_like_another_member_does_not_change_the_id() {
        // The DNS SAN reads `urn:talaan:<C>:member:8`; only the URI SAN may name the member.
        let id = peer_identity(C, &san_fixture("member7_dns_member8")).unwrap();
        assert_eq!(id.id, 7);
    }

    #[test]
    fn an_other_name_carrying_a_member_urn_is_refused() {
        // The otherName holds a member URN; it must not be read as identity or as a second URI.
        let err = peer_identity(C, &san_fixture("uri_and_othername")).unwrap_err();
        assert!(err.contains("otherName"), "{err}");
    }

    #[test]
    fn a_certificate_with_any_other_san_shape_is_refused() {
        // Two URIs, the same URI twice, no SAN at all, DNS only (no URI), a URI with an IP or an
        // email, each is refused.
        for name in [
            "two_uri",
            "dup_uri",
            "no_san",
            "dns_only",
            "uri_and_ip",
            "uri_and_email",
        ] {
            assert!(
                peer_identity(C, &san_fixture(name)).is_err(),
                "{name} must be refused"
            );
        }
    }

    #[test]
    fn a_refused_san_names_its_type() {
        let err = peer_identity(C, &san_fixture("uri_and_ip")).unwrap_err();
        assert!(err.contains("IP"), "{err}");
        let err = peer_identity(C, &san_fixture("uri_and_email")).unwrap_err();
        assert!(err.contains("email"), "{err}");
    }

    #[test]
    fn bytes_that_are_not_a_certificate_fail_closed() {
        let junk = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        let err = peer_identity(C, &junk).unwrap_err();
        assert!(err.contains("not X.509"), "{err}");
    }

    #[test]
    fn not_after_is_the_certificate_expiry() {
        // The fixture is valid for about a century from its creation; the value must be that, not a
        // placeholder that would make every identity look expired or valid.
        let leaf =
            CertificateDer::from_pem_slice(include_bytes!("../tests/fixtures/certs/member7.pem"))
                .unwrap();
        let id = peer_identity(C, &leaf).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(
            id.not_after > now + 99 * 365 * 86_400,
            "not_after {} is not the expiry",
            id.not_after
        );
    }
}
