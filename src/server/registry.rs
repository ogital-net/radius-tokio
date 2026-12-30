//! Active session / connection tracking for live client revocation.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

use super::client::ClientId;

/// Tracks active TLS / DTLS sessions so [`Server::close_connections_for`]
/// can tear down live sessions bound to a revoked [`ClientId`].
///
/// [`Server::close_connections_for`]: super::Server::close_connections_for
pub(crate) struct ConnectionRegistry {
    inner: Mutex<HashMap<u64, ConnEntry>>,
    next: AtomicU64,
    #[cfg(feature = "metrics")]
    gauge_metric: &'static str,
}

impl std::fmt::Debug for ConnectionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self
            .inner
            .lock()
            .expect("ConnectionRegistry mutex poisoned")
            .len();
        f.debug_struct("ConnectionRegistry")
            .field("active", &active)
            .finish_non_exhaustive()
    }
}

struct ConnEntry {
    client_id: ClientId,
    closer: oneshot::Sender<()>,
}

/// RAII guard returned by [`ConnectionRegistry::register`] that removes
/// the session entry on drop.
pub(crate) struct ConnGuard {
    registry: Arc<ConnectionRegistry>,
    conn_id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut map = self
            .registry
            .inner
            .lock()
            .expect("ConnectionRegistry mutex poisoned");
        map.remove(&self.conn_id);
        #[cfg(feature = "metrics")]
        {
            #[allow(clippy::cast_precision_loss)]
            let len = map.len() as f64;
            gauge!(self.registry.gauge_metric, len);
        }
    }
}

impl ConnectionRegistry {
    #[cfg_attr(not(feature = "metrics"), allow(unused_variables))]
    pub(crate) fn new(gauge_metric: &'static str) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            next: AtomicU64::new(0),
            #[cfg(feature = "metrics")]
            gauge_metric,
        }
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        client_id: ClientId,
    ) -> (ConnGuard, oneshot::Receiver<()>) {
        let conn_id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .inner
                .lock()
                .expect("ConnectionRegistry mutex poisoned");
            map.insert(
                conn_id,
                ConnEntry {
                    client_id,
                    closer: tx,
                },
            );
            #[cfg(feature = "metrics")]
            {
                #[allow(clippy::cast_precision_loss)]
                let len = map.len() as f64;
                gauge!(self.gauge_metric, len);
            }
        }
        (
            ConnGuard {
                registry: Arc::clone(self),
                conn_id,
            },
            rx,
        )
    }

    /// Signals every active session bound to `client_id` to drain and
    /// exit, returning the number of sessions matched.
    pub(crate) fn close_for(&self, client_id: ClientId) -> usize {
        let taken: Vec<ConnEntry> = {
            let mut guard = self
                .inner
                .lock()
                .expect("ConnectionRegistry mutex poisoned");
            let mut keep = HashMap::new();
            let mut taken = Vec::new();
            for (cid, entry) in guard.drain() {
                if entry.client_id == client_id {
                    taken.push(entry);
                } else {
                    keep.insert(cid, entry);
                }
            }
            *guard = keep;
            #[cfg(feature = "metrics")]
            {
                #[allow(clippy::cast_precision_loss)]
                let len = guard.len() as f64;
                gauge!(self.gauge_metric, len);
            }
            taken
        };
        let n = taken.len();
        for entry in taken {
            let _ = entry.closer.send(());
        }
        n
    }
}
