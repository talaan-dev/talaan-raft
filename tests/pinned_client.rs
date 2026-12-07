//! The outbound client with pinned member intermediates (`http::client_builder_pinned`): a server
//! chain through a pinned intermediate is accepted, a leaf issued straight from the root is refused
//! when pins are set, and with no pins the client is unchanged.

mod common;

use common::pki;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// A TLS server presenting `leaf` (its chain and key, PEM) that answers every request with `ok`.
/// Returns its port. Each connection is closed after one answer.
async fn serve(leaf: &common::Leaf) -> u16 {
    let chain = CertificateDer::pem_slice_iter(leaf.cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes()).unwrap();
    let cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    port
}

/// Whether a GET to `https://localhost:port/` succeeds with `builder`.
async fn fetches(builder: reqwest::ClientBuilder, port: u16) -> bool {
    let client = builder.timeout(Duration::from_secs(10)).build().unwrap();
    match client
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
    {
        Ok(r) => r.status().is_success(),
        Err(_) => false,
    }
}

#[tokio::test]
async fn a_chain_through_a_pinned_intermediate_is_accepted() {
    let pki = pki();
    let port = serve(&pki.pinned_server).await;
    let pins = [pki.intermediate_pin.clone()];
    let builder =
        talaan_raft::http::client_builder_pinned(pki.root_pem.as_bytes(), &pins, None).unwrap();
    assert!(
        fetches(builder, port).await,
        "the pinned chain must be accepted"
    );
}

#[tokio::test]
async fn a_leaf_issued_by_the_root_is_refused_when_pins_are_set() {
    let pki = pki();
    let port = serve(&pki.direct_server).await;
    let pins = [pki.intermediate_pin.clone()];
    let builder =
        talaan_raft::http::client_builder_pinned(pki.root_pem.as_bytes(), &pins, None).unwrap();
    assert!(
        !fetches(builder, port).await,
        "a root-issued leaf has no pinned intermediate and must be refused"
    );
}

#[tokio::test]
async fn without_pins_the_root_issued_leaf_is_accepted_as_before() {
    let pki = pki();
    let port = serve(&pki.direct_server).await;
    let builder =
        talaan_raft::http::client_builder_pinned(pki.root_pem.as_bytes(), &[], None).unwrap();
    assert!(
        fetches(builder, port).await,
        "no pins: the root is the only check"
    );
}

#[tokio::test]
async fn a_root_issued_leaf_beside_a_copy_of_the_pinned_intermediate_is_refused() {
    // The leaf is signed by the root, not by the intermediate. The intermediate's pin matches and it is
    // presented in the chain, but it did not sign the leaf, so it cannot vouch for it.
    let pki = pki();
    let port = serve(&common::Leaf {
        cert_pem: format!("{}{}", pki.direct_server.cert_pem, pki.intermediate_pem),
        key_pem: pki.direct_server.key_pem.clone(),
    })
    .await;
    let pins = [pki.intermediate_pin.clone()];
    let builder =
        talaan_raft::http::client_builder_pinned(pki.root_pem.as_bytes(), &pins, None).unwrap();
    assert!(
        !fetches(builder, port).await,
        "a pinned intermediate that did not sign the leaf must not vouch for it"
    );
}

#[tokio::test]
async fn a_wrong_pin_refuses_the_pinned_chain() {
    let pki = pki();
    let port = serve(&pki.pinned_server).await;
    let pins = ["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string()];
    let builder =
        talaan_raft::http::client_builder_pinned(pki.root_pem.as_bytes(), &pins, None).unwrap();
    assert!(!fetches(builder, port).await);
}
