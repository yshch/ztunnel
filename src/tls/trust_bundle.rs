// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use notify::{Config, RecommendedWatcher, RecursiveMode};
use notify_debouncer_full::{DebounceEventResult, Debouncer, FileIdMap, new_debouncer_opt};
use tracing::{info, warn};

use super::{Certificate, Error, certificate::parse_cert_multi};

#[derive(Debug, Default)]
pub(crate) struct Bundle {
    pub roots: Vec<Certificate>,
}

pub struct TrustBundleManager {
    path: PathBuf,
    bundle: RwLock<Arc<Bundle>>,
    reload_lock: Mutex<()>,
    watcher: Mutex<Option<Debouncer<RecommendedWatcher, FileIdMap>>>,
}

impl TrustBundleManager {
    pub fn new(path: PathBuf) -> Result<Arc<Self>, Error> {
        let manager = Arc::new(Self {
            path,
            bundle: RwLock::new(Arc::new(Bundle::default())),
            reload_lock: Mutex::new(()),
            watcher: Mutex::new(None),
        });
        manager.start_watcher()?;
        match manager.reload_file() {
            Ok(()) => (),
            Err(ReloadError::NotFound) => {
                info!(path = ?manager.path, "additional workload trust bundle file not present yet");
            }
            Err(ReloadError::Other(error)) => {
                warn!(path = ?manager.path, %error, "failed to load initial additional workload trust bundle; starting empty");
            }
        }
        Ok(manager)
    }

    pub(crate) fn bundle(&self) -> Arc<Bundle> {
        self.bundle.read().unwrap().clone()
    }

    fn reload_or_warn(&self) {
        if let Err(error) = self.reload() {
            warn!(path = ?self.path, %error, "keeping last valid additional workload trust bundle");
        }
    }

    fn reload(&self) -> Result<(), Error> {
        self.reload_file().map_err(|e| match e {
            ReloadError::NotFound => {
                Error::InvalidRootCert("cannot read workload trust bundle: not found".into())
            }
            ReloadError::Other(err) => err,
        })
    }

    fn reload_file(&self) -> Result<(), ReloadError> {
        let _guard = self.reload_lock.lock().unwrap();
        let data = std::fs::read(&self.path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ReloadError::NotFound
            } else {
                ReloadError::Other(Error::InvalidRootCert(format!(
                    "cannot read workload trust bundle: {e}"
                )))
            }
        })?;
        let roots = parse_bundle(&data).map_err(ReloadError::Other)?;
        let mut current = self.bundle.write().unwrap();
        if current
            .roots
            .iter()
            .map(|r| &r.der)
            .eq(roots.iter().map(|r| &r.der))
        {
            return Ok(());
        }
        info!(path = ?self.path, roots = roots.len(), "loaded additional workload trust anchors");
        *current = Arc::new(Bundle { roots });
        Ok(())
    }

    fn start_watcher(self: &Arc<Self>) -> Result<(), Error> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let manager = Arc::downgrade(self);
        let mut watcher = new_debouncer_opt(
            Duration::from_secs(2),
            None,
            move |events: DebounceEventResult| {
                let Some(manager) = manager.upgrade() else {
                    return;
                };
                match events {
                    Ok(events) if !events.is_empty() => manager.reload_or_warn(),
                    Err(errors) => warn!(?errors, "workload trust bundle watcher error"),
                    _ => (),
                }
            },
            FileIdMap::new(),
            Config::default(),
        )
        .map_err(|e| {
            Error::InvalidRootCert(format!("cannot create workload trust bundle watcher: {e}"))
        })?;
        watcher
            .watch(parent, RecursiveMode::NonRecursive)
            .map_err(|e| {
                Error::InvalidRootCert(format!(
                    "cannot watch workload trust bundle directory {parent:?}: {e}"
                ))
            })?;
        *self.watcher.lock().unwrap() = Some(watcher);
        Ok(())
    }
}

enum ReloadError {
    NotFound,
    Other(Error),
}

fn trim_comments(mut input: &str) -> &str {
    loop {
        input = input.trim_start();
        if let Some(rest) = input.strip_prefix('#') {
            match rest.find('\n') {
                Some(idx) => input = &rest[idx + 1..],
                None => return "",
            }
        } else {
            return input;
        }
    }
}

fn parse_bundle(data: &[u8]) -> Result<Vec<Certificate>, Error> {
    let invalid =
        || Error::InvalidRootCert("expected PEM CA certificates in workload trust bundle".into());
    let text = std::str::from_utf8(data).map_err(|_| invalid())?;
    if trim_comments(text).is_empty() {
        return Ok(Vec::new());
    }
    let mut roots = Vec::new();
    let mut current: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim_end();
        if let Some(block) = current.as_mut() {
            if line.starts_with("-----BEGIN") {
                return Err(invalid());
            }
            block.push_str(line);
            block.push('\n');
            if line.starts_with("-----END") {
                if trimmed != "-----END CERTIFICATE-----" {
                    return Err(invalid());
                }
                let block = current.take().unwrap();
                let mut parsed = parse_cert_multi(block.as_bytes())?;
                if parsed.len() != 1 {
                    return Err(invalid());
                }
                let root = parsed.pop().ok_or_else(invalid)?;
                let (trailing, certificate) = x509_parser::parse_x509_certificate(&root.der)?;
                if !trailing.is_empty() || !certificate.is_ca() {
                    return Err(invalid());
                }
                // Validate the trust anchor before replacing the working bundle.
                rustls::RootCertStore::empty().add(root.der.clone())?;
                if !roots.iter().any(|r: &Certificate| r.der == root.der) {
                    roots.push(root);
                }
            }
        } else if line.starts_with("-----BEGIN") {
            if trimmed != "-----BEGIN CERTIFICATE-----" {
                return Err(invalid());
            }
            let mut block = String::with_capacity(line.len() + 1);
            block.push_str(line);
            block.push('\n');
            current = Some(block);
        } else if line.starts_with("-----END") {
            return Err(invalid());
        }
    }
    if current.is_some() || roots.is_empty() {
        return Err(invalid());
    }
    roots.sort_by(|a, b| a.der.as_ref().cmp(b.der.as_ref()));
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::tls::WorkloadCertificate;
    use crate::tls::mock::{
        TEST_ROOT, TEST_ROOT_KEY, TEST_ROOT2, TEST_ROOT2_KEY, TestIdentity,
        generate_test_certs_with_root,
    };
    use std::io::Cursor;
    use std::time::SystemTime;

    fn workload(root: &[u8], key: &[u8], identity: &str) -> Arc<WorkloadCertificate> {
        let identity = identity.parse::<Identity>().unwrap();
        let (key, cert) = generate_test_certs_with_root(
            &TestIdentity::Identity(identity),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(3600),
            None,
            key,
        );
        Arc::new(WorkloadCertificate::new(key.as_bytes(), cert.as_bytes(), vec![root]).unwrap())
    }

    fn handshake(
        client: &WorkloadCertificate,
        server: &WorkloadCertificate,
        expected: &str,
    ) -> bool {
        handshake_with_crl(client, server, expected, None, None)
    }

    fn handshake_with_crl(
        client: &WorkloadCertificate,
        server: &WorkloadCertificate,
        expected: &str,
        client_crl: Option<Arc<crate::tls::crl::CrlManager>>,
        server_crl: Option<Arc<crate::tls::crl::CrlManager>>,
    ) -> bool {
        let mut client = rustls::ClientConnection::new(
            Arc::new(
                client
                    .client_config(vec![expected.parse().unwrap()], client_crl)
                    .unwrap(),
            ),
            "unused".try_into().unwrap(),
        )
        .unwrap();
        let mut server =
            rustls::ServerConnection::new(Arc::new(server.server_config(server_crl).unwrap()))
                .unwrap();
        for _ in 0..10 {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            server.read_tls(&mut Cursor::new(wire)).unwrap();
            if server.process_new_packets().is_err() {
                return false;
            }
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            client.read_tls(&mut Cursor::new(wire)).unwrap();
            if client.process_new_packets().is_err() {
                return false;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return true;
            }
        }
        panic!("handshake did not complete");
    }

    #[test]
    fn additional_roots_apply_to_both_directions_without_reissuing() {
        let id = "spiffe://td/ns/n/sa/a";
        let local = workload(TEST_ROOT, TEST_ROOT_KEY, id);
        let remote = workload(TEST_ROOT2, TEST_ROOT2_KEY, id);
        let remote = remote.with_trust_bundle(Arc::new(Bundle {
            roots: parse_bundle(TEST_ROOT).unwrap(),
        }));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bundle.pem");
        let manager = TrustBundleManager::new(path.clone()).unwrap();
        assert!(!handshake(&local, &remote, id));
        assert!(!handshake(&remote, &local, id));
        std::fs::write(&path, TEST_ROOT2).unwrap();
        manager.reload().unwrap();
        let effective = local.with_trust_bundle(manager.bundle());
        assert!(handshake(&effective, &remote, id));
        assert!(handshake(&remote, &effective, id));
        assert_eq!(effective.cert.der, local.cert.der);
        assert!(Arc::ptr_eq(
            &effective,
            &local.with_trust_bundle(manager.bundle())
        ));
        assert!(!handshake(&effective, &remote, "spiffe://td/ns/n/sa/wrong"));
        let other_td = workload(TEST_ROOT2, TEST_ROOT2_KEY, "spiffe://other/ns/n/sa/a");
        assert!(!handshake(&other_td, &effective, id));
        std::fs::write(&path, b"").unwrap();
        manager.reload().unwrap();
        let cleared = local.with_trust_bundle(manager.bundle());
        assert!(!handshake(&cleared, &remote, id));
        assert!(!handshake(&remote, &cleared, id));
        assert!(handshake(&cleared, &local, id));
        // A snapshot already used by a connection keeps its trust store.
        assert!(handshake(&effective, &remote, id));
    }

    #[tokio::test]
    async fn established_connection_survives_root_removal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let id = "spiffe://td/ns/n/sa/a";
        let local = workload(TEST_ROOT, TEST_ROOT_KEY, id);
        let peer = workload(TEST_ROOT2, TEST_ROOT2_KEY, id);
        let peer = peer.with_trust_bundle(Arc::new(Bundle {
            roots: parse_bundle(TEST_ROOT).unwrap(),
        }));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("trust.pem");
        std::fs::write(&path, TEST_ROOT2).unwrap();
        let manager = TrustBundleManager::new(path.clone()).unwrap();
        let effective = local.with_trust_bundle(manager.bundle());
        let client = tokio_rustls::TlsConnector::from(Arc::new(
            effective
                .client_config(vec![id.parse().unwrap()], None)
                .unwrap(),
        ));
        let server = tokio_rustls::TlsAcceptor::from(Arc::new(peer.server_config(None).unwrap()));
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (client, server) = tokio::join!(
            client.connect("unused".try_into().unwrap(), client_io),
            server.accept(server_io)
        );
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        std::fs::write(path, b"").unwrap();
        manager.reload().unwrap();
        assert!(!handshake(
            &local.with_trust_bundle(manager.bundle()),
            &peer,
            id
        ));
        server.write_all(b"open").await.unwrap();
        let mut received = [0; 4];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"open");
    }

    #[test]
    fn crl_checks_use_additional_anchors() {
        let id = "spiffe://td/ns/n/sa/a";
        let local = workload(TEST_ROOT2, TEST_ROOT2_KEY, id);
        let peer = workload(TEST_ROOT, TEST_ROOT_KEY, id);
        let local = local.with_trust_bundle(Arc::new(Bundle {
            roots: parse_bundle(TEST_ROOT).unwrap(),
        }));
        let peer = peer.with_trust_bundle(Arc::new(Bundle {
            roots: parse_bundle(TEST_ROOT2).unwrap(),
        }));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("crl.pem");
        std::fs::write(
            &path,
            crate::tls::mock::crl_pem_revoking_cert(&peer.cert.serial_bytes()),
        )
        .unwrap();
        let crl = Arc::new(
            crate::tls::crl::CrlManager::new(
                path,
                crate::test_helpers::helpers::test_proxy_metrics(),
            )
            .unwrap(),
        );
        assert!(handshake(&local, &peer, id));
        assert!(!handshake_with_crl(
            &local,
            &peer,
            id,
            Some(crl.clone()),
            None
        ));
        assert!(!handshake_with_crl(&peer, &local, id, None, Some(crl)));
    }

    #[tokio::test]
    async fn crl_revocation_rechecks_established_connection_after_bundle_cleared() {
        let id = "spiffe://td/ns/n/sa/a";
        let local = workload(TEST_ROOT2, TEST_ROOT2_KEY, id);
        let peer = workload(TEST_ROOT, TEST_ROOT_KEY, id);
        let peer = peer.with_trust_bundle(Arc::new(Bundle {
            roots: parse_bundle(TEST_ROOT2).unwrap(),
        }));
        let directory = tempfile::tempdir().unwrap();
        let trust_path = directory.path().join("trust.pem");
        let crl_path = directory.path().join("crl.pem");
        std::fs::write(&trust_path, TEST_ROOT).unwrap();
        std::fs::write(&crl_path, b"").unwrap();
        let manager = TrustBundleManager::new(trust_path.clone()).unwrap();
        let crl = Arc::new(
            crate::tls::crl::CrlManager::new(
                crl_path.clone(),
                crate::test_helpers::helpers::test_proxy_metrics(),
            )
            .unwrap(),
        );
        let effective = local.with_trust_bundle(manager.bundle());
        let server = tokio_rustls::TlsAcceptor::from(Arc::new(
            effective.server_config(Some(crl.clone())).unwrap(),
        ));
        let client = tokio_rustls::TlsConnector::from(Arc::new(
            peer.client_config(vec![id.parse().unwrap()], None).unwrap(),
        ));
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (client_tls, server_tls) = tokio::join!(
            client.connect("unused".try_into().unwrap(), client_io),
            server.accept(server_io)
        );
        let _client_tls = client_tls.unwrap();
        let server_tls = server_tls.unwrap();
        let (_, ssl) = server_tls.get_ref();
        let mut revocation = crl.register(crate::tls::revocation::ConnRegistration::from_conn(
            ssl,
            None,
            effective.root_store(),
            webpki::KeyUsage::client_auth(),
            crate::proxy::metrics::Reporter::destination,
        ));
        std::fs::write(&trust_path, b"").unwrap();
        manager.reload().unwrap();
        assert!(manager.bundle().roots.is_empty());
        std::fs::write(
            &crl_path,
            crate::tls::mock::crl_pem_revoking_cert(&peer.cert.serial_bytes()),
        )
        .unwrap();
        crl.load_crl().unwrap();
        tokio::time::timeout(Duration::from_secs(1), revocation.revoked())
            .await
            .expect("established connection was not revoked after CRL reload");
    }

    #[test]
    fn comments_are_allowed_in_bundle() {
        let commented = [
            b"# Cluster root\n# -----BEGIN CERTIFICATE-----\nSubject: CN=Root\nBag Attributes\n"
                .as_slice(),
            TEST_ROOT,
            b"\n  # Trailing comment mentioning -----END CERTIFICATE-----\n",
        ]
        .concat();
        assert_eq!(parse_bundle(&commented).unwrap().len(), 1);
        assert!(parse_bundle(b"# only a comment\n").unwrap().is_empty());
        assert!(
            parse_bundle(b"# -----BEGIN CERTIFICATE-----\n")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn invalid_updates_keep_the_last_valid_bundle() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bundle.pem");
        let manager = TrustBundleManager::new(path.clone()).unwrap();
        assert!(manager.bundle().roots.is_empty());
        std::fs::write(&path, TEST_ROOT).unwrap();
        manager.reload().unwrap();
        let valid = manager.bundle();
        for data in [
            b"junk".as_slice(),
            &TEST_ROOT[..TEST_ROOT.len() / 2],
            b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
            &[TEST_ROOT, &TEST_ROOT[..TEST_ROOT.len() / 2]].concat(),
            &[&TEST_ROOT[..TEST_ROOT.len() / 2], TEST_ROOT].concat(),
            &[TEST_ROOT, b"-----END CERTIFICATE-----"].concat(),
            &[b"-----END CERTIFICATE-----\n", TEST_ROOT].concat(),
        ] {
            std::fs::write(&path, data).unwrap();
            assert!(manager.reload().is_err());
            assert!(Arc::ptr_eq(&valid, &manager.bundle()));
        }
        std::fs::remove_file(&path).unwrap();
        assert!(manager.reload().is_err());
        assert!(Arc::ptr_eq(&valid, &manager.bundle()));
        std::fs::create_dir(&path).unwrap();
        assert!(manager.reload().is_err());
        assert!(Arc::ptr_eq(&valid, &manager.bundle()));
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, b" \n\t").unwrap();
        manager.reload().unwrap();
        assert!(manager.bundle().roots.is_empty());
    }

    #[test]
    fn roots_are_deduplicated_and_ca_roots_are_retained() {
        let local = workload(TEST_ROOT, TEST_ROOT_KEY, "spiffe://td/ns/n/sa/a");
        let roots = parse_bundle(&[TEST_ROOT2, TEST_ROOT, TEST_ROOT2, TEST_ROOT].concat()).unwrap();
        assert_eq!(roots.len(), 2);
        let effective = local.with_trust_bundle(Arc::new(Bundle { roots }));
        assert_eq!(effective.root_store().len(), 2);
        let only_ca = local.with_trust_bundle(Arc::new(Bundle {
            roots: parse_bundle(TEST_ROOT).unwrap(),
        }));
        assert_eq!(only_ca.root_store().len(), 1);
        let cleared = local.with_trust_bundle(Arc::new(Bundle::default()));
        assert_eq!(cleared.root_store().len(), 1);
        let duplicate_ca = workload(
            &[TEST_ROOT, TEST_ROOT].concat(),
            TEST_ROOT_KEY,
            "spiffe://td/ns/n/sa/a",
        );
        assert_eq!(duplicate_ca.roots.len(), 1);
        assert_eq!(duplicate_ca.root_store().len(), 1);
        assert_eq!(
            duplicate_ca
                .with_trust_bundle(Arc::new(Bundle::default()))
                .root_store()
                .len(),
            1
        );
        // Clearing the bundle releases the cached effective certificate.
        let non_empty = Arc::new(Bundle {
            roots: parse_bundle(TEST_ROOT2).unwrap(),
        });
        let weak_bundle = Arc::downgrade(&non_empty);
        let _effective = local.with_trust_bundle(non_empty);
        let _cleared = local.with_trust_bundle(Arc::new(Bundle::default()));
        assert!(weak_bundle.upgrade().is_none());
        assert!(parse_bundle(local.cert.as_pem().as_bytes()).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn watches_atomic_projection_and_late_creation() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bundle.pem");
        let manager = TrustBundleManager::new(path).unwrap();
        symlink("..data/bundle.pem", directory.path().join("bundle.pem")).unwrap();
        for (generation, data, count) in [
            ("..one", TEST_ROOT, 1),
            ("..two", TEST_ROOT2, 1),
            ("..empty", b"".as_slice(), 0),
        ] {
            let previous = manager.bundle();
            let projected = directory.path().join(generation);
            std::fs::create_dir(&projected).unwrap();
            std::fs::write(projected.join("bundle.pem"), data).unwrap();
            symlink(generation, directory.path().join("..data_tmp")).unwrap();
            std::fs::rename(
                directory.path().join("..data_tmp"),
                directory.path().join("..data"),
            )
            .unwrap();
            tokio::time::timeout(Duration::from_secs(15), async {
                while Arc::ptr_eq(&previous, &manager.bundle()) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("projection was not reloaded");
            assert_eq!(manager.bundle().roots.len(), count);
        }
        let weak = Arc::downgrade(&manager);
        drop(manager);
        assert!(weak.upgrade().is_none());
    }
}
