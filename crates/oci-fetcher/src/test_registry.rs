//! Tiny in-process OCI Distribution v2 HTTP test server for unit tests and `alembic-verify`.
//!
//! Serves arbitrary OCI manifests and config/layer blobs over an ephemeral local TCP port
//! (`127.0.0.1:0`) with zero external crates.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use crate::registry::{OciDescriptor, OciImageConfig, OciManifest};
use crate::{OciError, sha256_bytes};

pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
pub const OCI_LAYER_TAR_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";
pub const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

#[derive(Default)]
struct RegistryStore {
    manifests: BTreeMap<(String, String), (String, Vec<u8>)>,
    blobs: BTreeMap<(String, String), Vec<u8>>,
    required_bearer: Option<(String, String)>, // (realm_url, expected_token)
    blob_redirect_host: Option<String>,
    blob_requests: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedImage {
    pub manifest_sha256: String,
    pub config_digest: String,
    pub layer_digests: Vec<String>,
}

/// In-process HTTP/1.1 OCI Distribution v2 registry server for deterministic offline tests.
pub struct TestRegistry {
    addr: SocketAddr,
    store: Arc<RwLock<RegistryStore>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestRegistry {
    pub fn start() -> Result<Self, OciError> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let store = Arc::new(RwLock::new(RegistryStore::default()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let store_bg = Arc::clone(&store);
        let shutdown_bg = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            while !shutdown_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let _ = handle_connection(&mut stream, &store_bg);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        });

        Ok(Self {
            addr,
            store,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Formats `<host>:<port>/<repo>:<tag>` pointing at this in-process registry.
    pub fn image_ref(&self, host: &str, repo: &str, tag: &str) -> String {
        format!("{host}:{}/{repo}:{tag}", self.addr.port())
    }

    /// Publishes an OCI image with computed SHA-256 digests for config and all layers.
    pub fn publish_image(
        &self,
        repo: &str,
        tag: &str,
        config: &OciImageConfig,
        layers: &[(&str, Vec<u8>)],
    ) -> Result<PublishedImage, OciError> {
        let config_bytes = serde_json::to_vec(config)?;
        let config_digest = format!("sha256:{}", sha256_bytes(&config_bytes));

        let mut layer_descriptors = Vec::with_capacity(layers.len());
        let mut layer_digests = Vec::with_capacity(layers.len());

        let mut guard = self
            .store
            .write()
            .map_err(|_| OciError::InvalidConfig("test registry lock poisoned".to_string()))?;

        guard.blobs.insert(
            (repo.to_string(), config_digest.clone()),
            config_bytes.clone(),
        );

        for (media_type, bytes) in layers {
            let digest = format!("sha256:{}", sha256_bytes(bytes));
            layer_descriptors.push(OciDescriptor {
                media_type: (*media_type).to_string(),
                digest: digest.clone(),
                size: bytes.len() as u64,
            });
            layer_digests.push(digest.clone());
            guard
                .blobs
                .insert((repo.to_string(), digest), bytes.clone());
        }

        let manifest = OciManifest {
            schema_version: 2,
            media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_string()),
            config: OciDescriptor {
                media_type: OCI_CONFIG_MEDIA_TYPE.to_string(),
                digest: config_digest.clone(),
                size: config_bytes.len() as u64,
            },
            layers: layer_descriptors,
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_sha256 = sha256_bytes(&manifest_bytes);
        let manifest_digest = format!("sha256:{manifest_sha256}");

        guard.manifests.insert(
            (repo.to_string(), tag.to_string()),
            (OCI_MANIFEST_MEDIA_TYPE.to_string(), manifest_bytes.clone()),
        );
        guard.manifests.insert(
            (repo.to_string(), manifest_digest),
            (OCI_MANIFEST_MEDIA_TYPE.to_string(), manifest_bytes),
        );

        Ok(PublishedImage {
            manifest_sha256,
            config_digest,
            layer_digests,
        })
    }

    /// Overwrites or inserts a raw blob under `(repo, digest)` (useful for digest-tamper red-team tests).
    pub fn publish_raw_blob(&self, repo: &str, digest: &str, bytes: Vec<u8>) {
        if let Ok(mut guard) = self.store.write() {
            guard
                .blobs
                .insert((repo.to_string(), digest.to_string()), bytes);
        }
    }

    /// Overwrites or inserts a raw manifest under `(repo, reference)`.
    pub fn publish_raw_manifest(
        &self,
        repo: &str,
        reference: &str,
        media_type: &str,
        bytes: Vec<u8>,
    ) {
        if let Ok(mut guard) = self.store.write() {
            guard.manifests.insert(
                (repo.to_string(), reference.to_string()),
                (media_type.to_string(), bytes),
            );
        }
    }

    /// Enable Bearer token auth challenge (`401`) pointing at `/token` on `host`.
    pub fn enable_bearer_auth(&self, host: &str, token: &str) {
        let realm = format!("http://{host}:{}/token", self.addr.port());
        if let Ok(mut guard) = self.store.write() {
            guard.required_bearer = Some((realm, token.to_string()));
        }
    }

    /// Redirect `/v2/<repo>/blobs/<digest>` to `http://<redirect_host>:<port>/cdn/<repo>/blobs/<digest>`.
    pub fn enable_blob_redirect(&self, redirect_host: &str) {
        if let Ok(mut guard) = self.store.write() {
            guard.blob_redirect_host = Some(format!("http://{redirect_host}:{}", self.addr.port()));
        }
    }

    /// Return how many times blob `digest` was actually served (after any redirect).
    pub fn blob_fetch_count(&self, digest: &str) -> usize {
        self.store
            .read()
            .ok()
            .and_then(|g| g.blob_requests.get(digest).copied())
            .unwrap_or(0)
    }

    /// Publish a multi-arch OCI image index referencing an existing child manifest digest.
    pub fn publish_index(
        &self,
        repo: &str,
        tag: &str,
        child_manifest_sha256: &str,
        os: &str,
        arch: &str,
    ) -> Result<String, OciError> {
        let index_json = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                    "digest": format!("sha256:{child_manifest_sha256}"),
                    "size": 0,
                    "platform": { "os": os, "architecture": arch }
                }
            ]
        });
        let bytes = serde_json::to_vec(&index_json)?;
        let index_sha = sha256_bytes(&bytes);
        self.publish_raw_manifest(repo, tag, OCI_INDEX_MEDIA_TYPE, bytes);
        Ok(index_sha)
    }
}

impl Drop for TestRegistry {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(stream: &mut TcpStream, store: &Arc<RwLock<RegistryStore>>) -> io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16 * 1024 {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let req_str = String::from_utf8_lossy(&buf);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");

    if method != "GET" && method != "HEAD" {
        return write_response(
            stream,
            405,
            "Method Not Allowed",
            "text/plain",
            b"method not allowed",
            false,
        );
    }

    let path = extract_path(raw_target);
    let auth_header = req_str.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("authorization")
            .then(|| v.trim())
    });

    if path == "/token" {
        let token = store
            .read()
            .ok()
            .and_then(|g| g.required_bearer.as_ref().map(|(_, t)| t.clone()))
            .unwrap_or_else(|| "test-token".to_string());
        let body = format!("{{\"token\":\"{token}\"}}");
        return write_response(
            stream,
            200,
            "OK",
            "application/json",
            body.as_bytes(),
            method == "HEAD",
        );
    }

    if let Some(cdn_rest) = path.strip_prefix("/cdn/")
        && let Some((repo, digest)) = cdn_rest.rsplit_once("/blobs/")
    {
        let body_opt = store.write().ok().and_then(|mut guard| {
            let body = guard
                .blobs
                .get(&(repo.to_string(), digest.to_string()))
                .cloned()?;
            *guard.blob_requests.entry(digest.to_string()).or_insert(0) += 1;
            Some(body)
        });
        if let Some(body) = body_opt {
            return write_response(
                stream,
                200,
                "OK",
                "application/octet-stream",
                &body,
                method == "HEAD",
            );
        }
    }

    if path == "/v2/" {
        return write_response(
            stream,
            200,
            "OK",
            "application/json",
            b"{}",
            method == "HEAD",
        );
    }

    let Some(rest) = path.strip_prefix("/v2/") else {
        return write_response(
            stream,
            404,
            "Not Found",
            "text/plain",
            b"not found",
            method == "HEAD",
        );
    };

    let mut guard = match store.write() {
        Ok(g) => g,
        Err(_) => {
            return write_response(
                stream,
                500,
                "Internal Server Error",
                "text/plain",
                b"lock poisoned",
                false,
            );
        }
    };

    if let Some((realm, expected)) = &guard.required_bearer {
        let want = format!("Bearer {expected}");
        if auth_header != Some(want.as_str()) {
            let header = format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{realm}\",service=\"test\",scope=\"repository:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(header.as_bytes())?;
            return stream.flush();
        }
    }

    if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
        if let Some((media_type, body)) = guard
            .manifests
            .get(&(repo.to_string(), reference.to_string()))
        {
            return write_response(stream, 200, "OK", media_type, body, method == "HEAD");
        }
    } else if let Some((repo, digest)) = rest.rsplit_once("/blobs/")
        && guard
            .blobs
            .contains_key(&(repo.to_string(), digest.to_string()))
    {
        if let Some(redirect_base) = guard.blob_redirect_host.clone() {
            let loc = format!("{redirect_base}/cdn/{repo}/blobs/{digest}");
            let header = format!(
                "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(header.as_bytes())?;
            return stream.flush();
        }
        let body = guard
            .blobs
            .get(&(repo.to_string(), digest.to_string()))
            .cloned()
            .unwrap();
        *guard.blob_requests.entry(digest.to_string()).or_insert(0) += 1;
        return write_response(
            stream,
            200,
            "OK",
            "application/octet-stream",
            &body,
            method == "HEAD",
        );
    }

    write_response(
        stream,
        404,
        "Not Found",
        "text/plain",
        b"not found",
        method == "HEAD",
    )
}

fn extract_path(target: &str) -> &str {
    let without_scheme = if let Some(rest) = target.strip_prefix("http://") {
        rest.find('/').map_or("/", |i| &rest[i..])
    } else {
        target
    };
    without_scheme.split('?').next().unwrap_or(without_scheme)
}

fn write_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nDocker-Distribution-Api-Version: registry/2.0\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !head_only {
        stream.write_all(body)?;
    }
    stream.flush()
}
