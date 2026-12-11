//! The outbound client with pinned member intermediates (`http::client_builder_pinned`): a server
//! chain through a pinned intermediate is accepted, a leaf issued straight from the root is refused
//! when pins are set, and with no pins the client is unchanged.

mod common;

use common::pki;
use openraft::Vote;
use openraft::errors::RPCError;
use openraft::network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2};
use openraft::raft::VoteRequest;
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

#[tokio::test]
async fn a_pinned_chain_is_refused_for_a_host_name_it_does_not_name() {
    // The leaf names localhost only; the URL names the address, which the leaf does not cover.
    let pki = pki();
    let port = serve(&pki.pinned_server).await;
    let pins = [pki.intermediate_pin.clone()];
    let client = talaan_raft::http::client_builder_pinned(pki.root_pem.as_bytes(), &pins, None)
        .unwrap()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    // Control: the same client and chain are accepted under the leaf's own name, so the refusal below
    // comes from the name check and not from the chain or the pin.
    assert!(
        client
            .get(format!("https://localhost:{port}/"))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false),
        "the pinned chain must be accepted for localhost"
    );
    assert!(
        client
            .get(format!("https://127.0.0.1:{port}/"))
            .send()
            .await
            .is_err(),
        "a leaf for localhost must not be accepted for 127.0.0.1"
    );
}

#[tokio::test]
async fn a_pinned_raft_network_refuses_a_root_issued_leaf() {
    let pki = pki();
    let port = serve(&pki.direct_server).await;
    let member = talaan_raft::Member {
        raft_url: format!("https://localhost:{port}"),
        ldap_url: String::new(),
        api_url: String::new(),

        spki: None,
    };
    let rpc = VoteRequest::<talaan_raft::TypeConfig> {
        vote: Vote::new(1, 1),
        last_log_id: None,
        leadership_transfer_from: None,
    };
    let option = || RPCOption::new(Duration::from_secs(5));

    let pins = [pki.intermediate_pin.clone()];
    let mut pinned = talaan_raft::http::HttpNetwork::with_identity_pinned(
        String::new(),
        pki.root_pem.as_bytes(),
        &pins,
        None,
    )
    .unwrap();
    let mut client = pinned.new_client(2, &member).await;
    let err = client.vote(rpc.clone(), option()).await.unwrap_err();
    assert!(
        matches!(err, RPCError::Unreachable(_)),
        "the pinned network must refuse the handshake: {err:?}"
    );

    // Control: with no pins the same leaf is accepted at the TLS layer. The server's body is not a
    // vote, so the error is a decode (network) error, not a refused connection.
    let mut open = talaan_raft::http::HttpNetwork::with_identity_pinned(
        String::new(),
        pki.root_pem.as_bytes(),
        &[],
        None,
    )
    .unwrap();
    let mut client = open.new_client(2, &member).await;
    let err = client.vote(rpc, option()).await.unwrap_err();
    assert!(
        matches!(err, RPCError::Network(_)),
        "with no pins the handshake succeeds: {err:?}"
    );
}

/// F6 part 1 (T5): a client that dials member `expected` accepts only a server leaf whose URI SAN names
/// that member. A certificate for member 9 served at member 2's address is refused, and the same
/// certificate is accepted for member 9. With no expected id the check is off, as before.
#[tokio::test]
async fn a_pinned_client_refuses_a_certificate_for_another_member() {
    let pki = pki();
    let port = serve(&pki.pinned_member(9)).await;
    let pins = [pki.intermediate_pin.clone()];
    let root = pki.root_pem.as_bytes();
    let fetch = |expected| {
        let b = talaan_raft::http::client_builder_pinned_for(root, &pins, None, expected).unwrap();
        fetches(b, port)
    };
    assert!(
        !fetch(Some(2)).await,
        "member 9's certificate served as member 2 must be refused"
    );
    assert!(
        fetch(Some(9)).await,
        "member 9's certificate must be accepted for member 9"
    );
    assert!(fetch(None).await, "with no expected id the check is off");
}

/// T5 through the Raft client: a member dialled at another member's address is refused before any
/// request is sent. The client built for id 2 is refused; the client for id 9 is not.
#[tokio::test]
async fn a_pinned_raft_client_names_the_member_it_dials() {
    let pki = pki();
    let port = serve(&pki.pinned_member(9)).await;
    let member = talaan_raft::Member {
        raft_url: format!("https://localhost:{port}"),
        ldap_url: String::new(),
        api_url: String::new(),
        spki: None,
    };
    let rpc = VoteRequest::<talaan_raft::TypeConfig> {
        vote: Vote::new(1, 1),
        last_log_id: None,
        leadership_transfer_from: None,
    };
    let pins = [pki.intermediate_pin.clone()];
    let mut net = talaan_raft::http::HttpNetwork::with_identity_pinned(
        String::new(),
        pki.root_pem.as_bytes(),
        &pins,
        None,
    )
    .unwrap();
    let mut as_two = net.new_client(2, &member).await;
    let err = as_two
        .vote(rpc.clone(), RPCOption::new(Duration::from_secs(5)))
        .await
        .unwrap_err();
    assert!(
        matches!(err, RPCError::Unreachable(_)) && format!("{err:?}").contains("not member 2's"),
        "got {err:?}"
    );
    let mut as_nine = net.new_client(9, &member).await;
    let got = as_nine
        .vote(rpc, RPCOption::new(Duration::from_secs(5)))
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        !got.contains("not member"),
        "the leaf names member 9: {got}"
    );
}
