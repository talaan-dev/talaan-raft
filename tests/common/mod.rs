//! A test PKI generated at run time (rcgen), shared by one test binary. No key is committed: each
//! test process makes its own root, intermediate and leaves, and the keys live only in memory.
//!
//! Member leaves hang directly under the root, because a member presents a single certificate
//! (no intermediate). `pinned_server` is a localhost leaf under the intermediate, with the chain
//! `[leaf, intermediate]`; `direct_server` is a localhost leaf issued by the root itself.

#![allow(dead_code)]

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    SanType,
};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const CLUSTER: &str = "6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10";

/// PEM strings for one leaf: its certificate (or chain) and its private key.
#[derive(Clone)]
pub struct Leaf {
    pub cert_pem: String,
    pub key_pem: String,
}

pub struct Pki {
    pub root_pem: String,
    /// The intermediate's certificate, PEM (for a chain that presents it beside a leaf it did not sign).
    pub intermediate_pem: String,
    /// The `sha256/<base64>` SPKI pin of the intermediate, in the config form.
    pub intermediate_pin: String,
    members: BTreeMap<u64, Leaf>,
    pub pinned_server: Leaf,
    pub direct_server: Leaf,
    /// Member leaves issued under the intermediate (chain `[leaf, intermediate]`), with a localhost DNS
    /// SAN, for the outbound check that a server answers as the member it was dialled for. Ids 2 and 9.
    pinned_members: BTreeMap<u64, Leaf>,
    /// A second certificate for member 2 with a new key, issued by the root like `member(2)`: a renewal
    /// without rebinding, or a duplicate, of the same id.
    pub duplicate_of_2: Leaf,
}

impl Pki {
    /// The member leaf for `id` (issued by the root). Ids 1, 2, 3 and 9 exist.
    /// The chain `[leaf, intermediate]` of the member's pinned-intermediate leaf (see `pinned_members`).
    pub fn pinned_member(&self, id: u64) -> Leaf {
        self.pinned_members
            .get(&id)
            .unwrap_or_else(|| panic!("no pinned test leaf for member {id}"))
            .clone()
    }

    pub fn member(&self, id: u64) -> Leaf {
        self.members
            .get(&id)
            .unwrap_or_else(|| panic!("no test leaf for member {id}"))
            .clone()
    }
}

static PKI: OnceLock<Pki> = OnceLock::new();

pub fn pki() -> &'static Pki {
    PKI.get_or_init(build)
}

fn build() -> Pki {
    let (root, root_issuer) = ca("talaan raft test root (test only)", None, 1);
    let (int, int_issuer) = ca(
        "talaan raft test member intermediate (test only)",
        Some(&root_issuer),
        0,
    );
    let uri = |n: u64| {
        SanType::URI(
            format!("urn:talaan:{CLUSTER}:member:{n}")
                .try_into()
                .unwrap(),
        )
    };
    let dns = |h: &str| SanType::DnsName(h.try_into().unwrap());
    let issue =
        |sans: Vec<SanType>, ekus: Vec<ExtendedKeyUsagePurpose>, issuer: &Issuer<'_, KeyPair>| {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.subject_alt_names = sans;
            p.extended_key_usages = ekus;
            let cert = p.signed_by(&key, issuer).unwrap();
            Leaf {
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
            }
        };
    let client = || vec![ExtendedKeyUsagePurpose::ClientAuth];
    let server = || vec![ExtendedKeyUsagePurpose::ServerAuth];
    let members = [1u64, 2, 3, 9]
        .into_iter()
        .map(|id| (id, issue(vec![uri(id)], client(), &root_issuer)))
        .collect();
    let pinned_leaf = issue(vec![dns("localhost")], server(), &int_issuer);
    let pinned_server = Leaf {
        cert_pem: format!("{}{}", pinned_leaf.cert_pem, int.pem()),
        key_pem: pinned_leaf.key_pem,
    };
    let direct_server = issue(vec![dns("localhost")], server(), &root_issuer);
    let pinned_members = [2u64, 9]
        .into_iter()
        .map(|id| {
            let leaf = issue(vec![uri(id), dns("localhost")], server(), &int_issuer);
            let chain = Leaf {
                cert_pem: format!("{}{}", leaf.cert_pem, int.pem()),
                key_pem: leaf.key_pem,
            };
            (id, chain)
        })
        .collect();
    let duplicate_of_2 = issue(vec![uri(2)], client(), &root_issuer);
    Pki {
        pinned_members,
        duplicate_of_2,
        root_pem: root.pem(),
        intermediate_pem: int.pem(),
        intermediate_pin: talaan_raft::tls::spki_pin(int.der()).unwrap(),
        members,
        pinned_server,
        direct_server,
    }
}

/// A CA called `name`, signed by `parent` or self-signed, with `pathlen` below it.
fn ca(
    name: &str,
    parent: Option<&Issuer<'_, KeyPair>>,
    pathlen: u8,
) -> (rcgen::Certificate, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(pathlen));
    p.distinguished_name.push(DnType::CommonName, name);
    let cert = match parent {
        Some(issuer) => p.signed_by(&key, issuer).unwrap(),
        None => p.self_signed(&key).unwrap(),
    };
    (cert, Issuer::new(p, key))
}
