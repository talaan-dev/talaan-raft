//! Members in one process, connected directly (tests, demos). Removing a member from the
//! network makes it unreachable, like a crashed server.

use crate::{Member, TalaanRaft, TypeConfig};
use openraft::alias::{SnapshotOf, VoteOf};
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, VoteRequest, VoteResponse,
};
use std::collections::HashMap;
use std::future::Future;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct LocalNetwork {
    nodes: Arc<Mutex<HashMap<u64, TalaanRaft>>>,
}

impl LocalNetwork {
    pub fn add(&self, id: u64, raft: TalaanRaft) {
        self.nodes.lock().unwrap().insert(id, raft);
    }

    /// Cut a member off (it neither receives nor, once shut down, sends).
    pub fn remove(&self, id: u64) -> Option<TalaanRaft> {
        self.nodes.lock().unwrap().remove(&id)
    }
}

pub struct LocalClient {
    target: u64,
    net: LocalNetwork,
}

#[derive(Debug)]
struct Down(u64);

impl std::fmt::Display for Down {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "member {} is unreachable", self.0)
    }
}

impl std::error::Error for Down {}

impl LocalClient {
    fn peer(&self) -> Result<TalaanRaft, Unreachable<TypeConfig>> {
        self.net
            .nodes
            .lock()
            .unwrap()
            .get(&self.target)
            .cloned()
            .ok_or_else(|| Unreachable::new(&Down(self.target)))
    }
}

impl RaftNetworkFactory<TypeConfig> for LocalNetwork {
    type Network = LocalClient;

    async fn new_client(&mut self, target: u64, _node: &Member) -> LocalClient {
        LocalClient {
            target,
            net: self.clone(),
        }
    }
}

fn unreachable(e: impl std::error::Error + 'static) -> Unreachable<TypeConfig> {
    Unreachable::new(&e)
}

impl RaftNetworkV2<TypeConfig> for LocalClient {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let peer = self.peer()?;
        peer.append_entries(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(unreachable(e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let peer = self.peer()?;
        peer.vote(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(unreachable(e)))
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let peer = self.peer()?;
        peer.pre_vote(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(unreachable(e)))
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Cursor<Vec<u8>>>,
        _cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        _: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let peer = self.peer()?;
        peer.install_full_snapshot(vote, snapshot)
            .await
            .map_err(|e| StreamingError::Unreachable(unreachable(e)))
    }
}
