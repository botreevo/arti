//! Arti's storage, kept in the host's key-value store.
//!
//! Arti reads and writes its state through [`KeyValueStore`], whose methods
//! are synchronous. The host's storage (anon-rpc SPEC §11) is asynchronous, as
//! everything reached from a worker is. [`HostStorage`] sits between the two:
//!
//! 1. when the client is created, every stored entry is read into memory;
//! 2. reads are answered from memory;
//! 3. writes change memory at once and are sent to the host in the background.
//!
//! The host gives each worker a store of its own, so there is no second writer
//! to lock against, and the lock Arti takes is only kept in memory.
//!
//! [`KeyValueStore`]: tor_persist::KeyValueStore

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use futures::FutureExt;
use tor_persist::{KeyValueStore, StorageError};
use wasm_bindgen::prelude::*;

use crate::host::{self, describe};

/// The key prefixes Arti stores under: its persistent state, and its
/// directory cache.
const PREFIXES: [&str; 2] = ["state:", "dir:"];

/// How many entries are read from the host at once while loading. A directory
/// cache is thousands of entries, and each read is a message to the host and
/// back.
const LOAD_BATCH: usize = 64;

/// A handle on the host's store. JS objects aren't `Send`, and Arti requires
/// its stores to be; a worker has one thread, so the wrapper never trips.
#[derive(Clone)]
struct Remote(send_wrapper::SendWrapper<host::Storage>);

/// A [`KeyValueStore`] kept in the host's storage, with a copy in memory.
pub struct HostStorage {
    /// Where writes are sent.
    remote: Remote,
    /// Everything stored, for synchronous reads.
    cache: Arc<RwLock<HashMap<String, String>>>,
    /// Whether Arti currently holds the write lock.
    locked: Arc<RwLock<bool>>,
    /// Dropped with this store, which is what resolves `drop_rx`.
    _drop_tx: tor_async_utils::oneshot::Sender<()>,
    /// Resolves when this store is dropped.
    drop_rx: futures::future::Shared<tor_async_utils::oneshot::Receiver<()>>,
}

impl HostStorage {
    /// Read everything Arti has stored with the host into memory.
    pub async fn load(remote: host::Storage) -> Result<Self, JsValue> {
        let mut cache = HashMap::new();
        for prefix in PREFIXES {
            let keys = remote.list(prefix).await?;
            for batch in keys.chunks(LOAD_BATCH) {
                let values = futures::future::join_all(batch.iter().map(|k| remote.get(k))).await;
                for (key, value) in batch.iter().zip(values) {
                    // A key can vanish between the listing and the read.
                    let Some(bytes) = value? else { continue };
                    match String::from_utf8(bytes) {
                        Ok(text) => {
                            cache.insert(key.clone(), text);
                        }
                        Err(_) => tracing::warn!("storage: ignoring {key}, which isn't UTF-8"),
                    }
                }
            }
        }
        tracing::debug!("storage: loaded {} entries", cache.len());

        let (drop_tx, drop_rx) = tor_async_utils::oneshot::channel();
        Ok(Self {
            remote: Remote(send_wrapper::SendWrapper::new(remote)),
            cache: Arc::new(RwLock::new(cache)),
            // Arti starts out as the writer, as it would after taking a lock
            // file: there is nobody else to ask.
            locked: Arc::new(RwLock::new(true)),
            _drop_tx: drop_tx,
            drop_rx: drop_rx.shared(),
        })
    }

    /// Send a write to the host.
    fn schedule_persist(&self, key: String, value: String) {
        let remote = self.remote.clone();
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(e) = remote.0.set(&key, value.as_bytes()).await {
                tracing::warn!("storage: failed to store {key}: {}", describe(&e));
            }
        });
    }

    /// Store many entries, sending them to the host one after another from a
    /// single background task.
    pub fn set_many(&self, entries: Vec<(String, String)>) -> Result<(), StorageError> {
        {
            let mut cache = self
                .cache
                .write()
                .map_err(|_| -> StorageError { "cache lock poisoned".into() })?;
            for (k, v) in &entries {
                cache.insert(k.clone(), v.clone());
            }
        }

        let remote = self.remote.clone();
        wasm_bindgen_futures::spawn_local(async move {
            for (key, value) in entries {
                if let Err(e) = remote.0.set(&key, value.as_bytes()).await {
                    tracing::warn!("storage: failed to store {key}: {}", describe(&e));
                }
            }
        });
        Ok(())
    }

    /// Send a delete to the host.
    fn schedule_delete(&self, key: String) {
        let remote = self.remote.clone();
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(e) = remote.0.delete(&key).await {
                tracing::warn!("storage: failed to delete {key}: {}", describe(&e));
            }
        });
    }
}

impl KeyValueStore for HostStorage {
    fn get(&self, key: &str) -> Result<Option<String>, StorageError> {
        let cache = self
            .cache
            .read()
            .map_err(|_| -> StorageError { "cache lock poisoned".into() })?;
        Ok(cache.get(key).cloned())
    }

    fn set(&self, key: &str, value: &str) -> Result<(), StorageError> {
        {
            let mut cache = self
                .cache
                .write()
                .map_err(|_| -> StorageError { "cache lock poisoned".into() })?;
            cache.insert(key.to_string(), value.to_string());
        }

        self.schedule_persist(key.to_string(), value.to_string());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        {
            let mut cache = self
                .cache
                .write()
                .map_err(|_| -> StorageError { "cache lock poisoned".into() })?;
            cache.remove(key);
        }

        self.schedule_delete(key.to_string());
        Ok(())
    }

    fn keys(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        let cache = self
            .cache
            .read()
            .map_err(|_| -> StorageError { "cache lock poisoned".into() })?;
        Ok(cache
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn try_lock(&self) -> Result<bool, StorageError> {
        // Kept in memory only: the host's store has no other writer.
        let mut locked = self
            .locked
            .write()
            .map_err(|_| -> StorageError { "lock state poisoned".into() })?;
        if *locked {
            return Ok(false);
        }
        *locked = true;
        Ok(true)
    }

    fn can_store(&self) -> Result<bool, StorageError> {
        Ok(*self.locked.read().map_err(|e| e.to_string())?)
    }

    fn unlock(&self) -> Result<(), StorageError> {
        let mut locked = self
            .locked
            .write()
            .map_err(|_| -> StorageError { "lock state poisoned".into() })?;
        *locked = false;
        Ok(())
    }

    fn wait_for_unlock(
        &self,
    ) -> Pin<Box<dyn futures::Future<Output = ()> + Send + Sync + 'static>> {
        Box::pin(self.drop_rx.clone().map(|_| ()))
    }
}
