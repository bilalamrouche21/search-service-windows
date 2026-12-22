//! Named Pipe IPC server and client.
//!
//! Pipe name: `\\.\pipe\rust_search_engine`.
//! Framing: `[u32 little-endian payload length][bincode(serde) payload]`.
//! One pipe connection may carry multiple request/response pairs; the CLI sends
//! one request, reads one response, and closes the connection.

use std::ffi::c_void;
use std::future::Future;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::debug;

use crate::indexer::FileIndex;
use crate::live::LiveIndex;
use crate::metrics::{LoopCounter, LoopRateLogger};
use crate::proto::{
    self, ProtoError, SearchRequest, SearchResponse, MAX_REQUEST_FRAME_BYTES,
    MAX_RESPONSE_FRAME_BYTES, PROTOCOL_VERSION,
};
use crate::security::{PipeSecurityDescriptor, SecurityError};

/// Default Named Pipe name used by the service, foreground server, and CLI.
pub const PIPE_NAME: &str = r"\\.\pipe\rust_search_engine";

static PIPE_ACCEPT_ITERATIONS: LoopCounter = LoopCounter::new();
static PIPE_CONNECTIONS: LoopCounter = LoopCounter::new();

/// How long the CLI waits for a response before giving up.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Windows `ERROR_PIPE_BUSY`: every pipe instance is momentarily busy while the
/// server creates the next listening instance after accepting a client.
const ERROR_PIPE_BUSY: i32 = 231;

/// Errors returned by the Named Pipe server and client.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("named pipe I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("pipe security descriptor error: {0}")]
    Security(#[from] SecurityError),

    #[error("frame of {size} bytes exceeds the {limit}-byte limit")]
    FrameTooLarge { size: usize, limit: usize },

    #[error("failed to bind named pipe '{pipe}': {source}")]
    Bind {
        pipe: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to accept a connection on named pipe '{pipe}': {source}")]
    Accept {
        pipe: String,
        #[source]
        source: std::io::Error,
    },

    #[error("search server is not available on '{pipe}': {source}")]
    ServerUnavailable {
        pipe: String,
        #[source]
        source: std::io::Error,
    },

    #[error("search request timed out after {0:?}")]
    Timeout(Duration),
}

/// A bound Named Pipe server that has not started accepting connections yet.
///
/// Binding is separate from [`IpcServer::run`] so the Windows Service can bind
/// the pipe first and then report `Running` to the Service Control Manager.
/// `bind` must be called from within a Tokio runtime.
///
/// Every pipe instance is created with an explicit DACL (see
/// [`crate::security::PIPE_SDDL`]) so standard users can connect even when the
/// service runs as `LocalSystem`.
pub struct IpcServer {
    pipe_name: String,
    next_instance: NamedPipeServer,
    _security: PipeSecurityDescriptor,
}

impl IpcServer {
    /// Create the first pipe instance using the default explicit DACL
    /// ([`crate::security::PIPE_SDDL`]). Fails if another server already owns
    /// the pipe name.
    pub fn bind(pipe_name: &str) -> Result<Self, IpcError> {
        Self::bind_with_sddl(pipe_name, crate::security::PIPE_SDDL)
    }

    /// Create the first pipe instance using a custom SDDL DACL. Exposed so
    /// tests and future configuration can exercise custom descriptors.
    pub fn bind_with_sddl(pipe_name: &str, sddl: &str) -> Result<Self, IpcError> {
        let security = PipeSecurityDescriptor::from_sddl(sddl)?;
        let next_instance =
            create_pipe_instance(pipe_name, true, &security).map_err(|source| IpcError::Bind {
                pipe: pipe_name.to_owned(),
                source,
            })?;
        Ok(Self {
            pipe_name: pipe_name.to_owned(),
            next_instance,
            _security: security,
        })
    }

    /// Accept connections until `shutdown` resolves.
    ///
    /// Each connection is handled on its own Tokio task so slow or idle clients
    /// cannot block new connections. On shutdown, in-flight client tasks are
    /// aborted and awaited before returning.
    pub async fn run<F>(self, index: Arc<LiveIndex>, shutdown: F) -> Result<(), IpcError>
    where
        F: Future<Output = ()> + Send,
    {
        tokio::pin!(shutdown);

        let Self {
            pipe_name,
            mut next_instance,
            _security: security,
        } = self;
        let mut clients: JoinSet<()> = JoinSet::new();
        let mut metrics = LoopRateLogger::new("ipc-accept");

        loop {
            PIPE_ACCEPT_ITERATIONS.incr();
            metrics.log_if_due(&PIPE_ACCEPT_ITERATIONS, &PIPE_CONNECTIONS);
            while let Some(result) = clients.try_join_next() {
                if let Err(err) = result {
                    if err.is_panic() {
                        eprintln!("[ipc] client task panicked: {err}");
                    }
                }
            }

            tokio::select! {
                biased;

                _ = &mut shutdown => break,

                result = next_instance.connect() => {
                    result.map_err(|source| IpcError::Accept {
                        pipe: pipe_name.clone(),
                        source,
                    })?;
                    PIPE_CONNECTIONS.incr();

                    // Hand the connected instance to a task and immediately
                    // publish a fresh listening instance for the next client.
                    let connected = next_instance;
                    next_instance = create_pipe_instance(&pipe_name, false, &security)
                        .map_err(|source| IpcError::Bind {
                            pipe: pipe_name.clone(),
                            source,
                        })?;

                    let index = Arc::clone(&index);
                    clients.spawn(async move {
                        if let Err(err) = handle_connection(connected, index).await {
                            if !is_disconnect(&err) {
                                eprintln!("[ipc] client error: {err}");
                            }
                        }
                    });
                }
            }
        }

        clients.abort_all();
        while clients.join_next().await.is_some() {}
        Ok(())
    }
}

/// Bind the default pipe and serve until `shutdown` resolves.
pub async fn serve<F>(index: Arc<LiveIndex>, shutdown: F) -> Result<(), IpcError>
where
    F: Future<Output = ()> + Send,
{
    IpcServer::bind(PIPE_NAME)?.run(index, shutdown).await
}

/// Create one Named Pipe instance with the explicit DACL.
fn create_pipe_instance(
    pipe_name: &str,
    first: bool,
    security: &PipeSecurityDescriptor,
) -> std::io::Result<NamedPipeServer> {
    let mut attributes = security.security_attributes();
    let mut options = ServerOptions::new();
    if first {
        options.first_pipe_instance(true);
    }
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES referencing the
    // live descriptor held by `IpcServer`; CreateNamedPipeW copies it before
    // returning, so the stack pointer does not escape this call.
    unsafe {
        options.create_with_security_attributes_raw(
            pipe_name,
            &mut attributes as *mut _ as *mut c_void,
        )
    }
}

/// Send a [`SearchRequest`] to the server on the default pipe.
pub async fn query(request: &SearchRequest) -> Result<SearchResponse, IpcError> {
    query_on(PIPE_NAME, request).await
}

/// Send a lightweight health/status request (empty query) on a specific pipe.
pub async fn status_on(pipe_name: &str) -> Result<SearchResponse, IpcError> {
    query_on(pipe_name, &SearchRequest::new("").with_limit(1)).await
}

/// Send a [`SearchRequest`] to a server on a specific pipe name.
///
/// This is public so integration tests can use a unique pipe name; normal
/// callers should use [`query`].
pub async fn query_on(
    pipe_name: &str,
    request: &SearchRequest,
) -> Result<SearchResponse, IpcError> {
    let mut client = open_client(pipe_name).await?;

    timeout(CLIENT_TIMEOUT, async {
        let payload = proto::encode_request(request)?;
        write_payload(&mut client, &payload).await?;

        let payload = read_payload(&mut client, MAX_RESPONSE_FRAME_BYTES).await?;
        let response = proto::decode_response(&payload)?;
        Ok::<SearchResponse, IpcError>(response)
    })
    .await
    .map_err(|_| IpcError::Timeout(CLIENT_TIMEOUT))?
}

/// Run one search request against an immutable [`FileIndex`] and time it.
///
/// Kept for local index tests and offline tools; the pipe server uses
/// [`execute_search_live`] so it also observes readiness/progress and protocol
/// version checks.
pub fn execute_search(index: &FileIndex, request: &SearchRequest) -> SearchResponse {
    let started = std::time::Instant::now();
    if !request.is_version_compatible() {
        let mut response = SearchResponse::version_mismatch(request.protocol_version);
        response.elapsed_us = elapsed_us(started);
        return response;
    }
    let results = index.search(&request.query, request.mode, request.effective_limit());
    SearchResponse {
        protocol_version: PROTOCOL_VERSION,
        matches: results.matches,
        total_matches: results.total_matches,
        truncated: results.truncated,
        elapsed_us: elapsed_us(started),
        index_ready: true,
        files_indexed_so_far: index.len() as u64,
        indexer_mode: "walk".to_owned(),
        last_error: None,
        error: None,
    }
}

/// Handle one request against the live index, including protocol version
/// validation and "index not ready" responses.
pub fn execute_search_live(index: &LiveIndex, request: &SearchRequest) -> SearchResponse {
    let started = std::time::Instant::now();
    if !request.is_version_compatible() {
        debug!(
            client_version = request.protocol_version,
            server_version = PROTOCOL_VERSION,
            "rejecting request with mismatched protocol version"
        );
        let mut response = SearchResponse::version_mismatch(request.protocol_version);
        response.elapsed_us = elapsed_us(started);
        return response;
    }

    let results = index.search(&request.query, request.mode, request.effective_limit());
    SearchResponse {
        protocol_version: PROTOCOL_VERSION,
        matches: results.matches,
        total_matches: results.total_matches,
        truncated: results.truncated,
        elapsed_us: elapsed_us(started),
        index_ready: results.index_ready,
        files_indexed_so_far: results.files_indexed_so_far,
        indexer_mode: results.indexer_mode,
        last_error: results.last_error,
        error: None,
    }
}

fn elapsed_us(started: std::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

async fn handle_connection(
    mut pipe: NamedPipeServer,
    index: Arc<LiveIndex>,
) -> Result<(), IpcError> {
    loop {
        let payload = match read_payload(&mut pipe, MAX_REQUEST_FRAME_BYTES).await {
            Ok(payload) => payload,
            // The client closed the connection cleanly between requests.
            Err(IpcError::Io(err)) if err.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };

        let request = proto::decode_request(&payload)?;
        debug!(
            query_len = request.query.len(),
            mode = %request.mode,
            limit = request.limit,
            "handling search request"
        );
        let response = execute_search_live(&index, &request);
        let payload = proto::encode_response(&response)?;
        write_payload(&mut pipe, &payload).await?;
    }
}

async fn open_client(pipe_name: &str) -> Result<NamedPipeClient, IpcError> {
    // A listening instance normally exists at all times, but there is a tiny
    // window while the server replaces the instance it just accepted. Retry
    // ERROR_PIPE_BUSY briefly before declaring the server unavailable.
    const MAX_BUSY_RETRIES: u32 = 10;
    const BUSY_RETRY_DELAY: Duration = Duration::from_millis(10);

    let mut attempts = 0;
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(source)
                if source.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    && attempts < MAX_BUSY_RETRIES =>
            {
                attempts += 1;
                tokio::time::sleep(BUSY_RETRY_DELAY).await;
            }
            Err(source) => {
                return Err(IpcError::ServerUnavailable {
                    pipe: pipe_name.to_owned(),
                    source,
                });
            }
        }
    }
}

async fn write_payload<W>(writer: &mut W, payload: &[u8]) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
{
    let len = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        size: payload.len(),
        limit: u32::MAX as usize,
    })?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_payload<R>(reader: &mut R, max_len: usize) -> Result<Vec<u8>, IpcError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len {
        return Err(IpcError::FrameTooLarge {
            size: len,
            limit: max_len,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

fn is_disconnect(err: &IpcError) -> bool {
    matches!(
        err,
        IpcError::Io(io_err)
            if matches!(
                io_err.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::MatchMode;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_pipe_name() -> String {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        format!(
            r"\\.\pipe\rust_search_engine_test_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[tokio::test]
    async fn framed_messages_roundtrip_over_duplex() {
        let (mut client_side, mut server_side) = tokio::io::duplex(4096);

        let request = SearchRequest::new("report")
            .with_mode(MatchMode::Prefix)
            .with_limit(7);
        let payload = proto::encode_request(&request).expect("encode request");
        write_payload(&mut client_side, &payload)
            .await
            .expect("write request");

        let received = read_payload(&mut server_side, MAX_REQUEST_FRAME_BYTES)
            .await
            .expect("read request");
        assert_eq!(
            proto::decode_request(&received).expect("decode request"),
            request
        );

        let response = SearchResponse {
            matches: vec![r"C:\tmp\report.txt".to_owned()],
            total_matches: 1,
            truncated: false,
            elapsed_us: 42,
            index_ready: true,
            files_indexed_so_far: 1,
            ..SearchResponse::default()
        };
        let payload = proto::encode_response(&response).expect("encode response");
        write_payload(&mut server_side, &payload)
            .await
            .expect("write response");

        let received = read_payload(&mut client_side, MAX_RESPONSE_FRAME_BYTES)
            .await
            .expect("read response");
        assert_eq!(
            proto::decode_response(&received).expect("decode response"),
            response
        );
    }

    #[tokio::test]
    async fn oversized_length_prefix_is_rejected_without_reading_body() {
        let announced = MAX_REQUEST_FRAME_BYTES as u32 + 1;
        let data = announced.to_le_bytes();
        let mut reader: &[u8] = &data;

        let err = read_payload(&mut reader, MAX_REQUEST_FRAME_BYTES)
            .await
            .expect_err("oversized frame must be rejected");
        assert!(
            matches!(err, IpcError::FrameTooLarge { size, limit } if size == announced as usize && limit == MAX_REQUEST_FRAME_BYTES)
        );
    }

    #[tokio::test]
    async fn empty_stream_reports_unexpected_eof() {
        let mut reader: &[u8] = &[];
        let err = read_payload(&mut reader, MAX_REQUEST_FRAME_BYTES)
            .await
            .expect_err("EOF must be reported");
        assert!(
            matches!(err, IpcError::Io(ref io_err) if io_err.kind() == ErrorKind::UnexpectedEof)
        );
    }

    #[test]
    fn execute_search_clamps_limit_and_times_request() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("alpha.txt"), b"x").expect("write");
        fs::write(dir.path().join("alphabet.txt"), b"x").expect("write");
        let index = FileIndex::scan(dir.path()).expect("scan");

        let response = execute_search(&index, &SearchRequest::new("alpha").with_limit(1));
        assert_eq!(response.matches.len(), 1);
        assert_eq!(response.total_matches, 2);
        assert!(response.truncated);
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);
        assert!(response.index_ready);
        assert_eq!(response.files_indexed_so_far, 2);
        assert!(response.error.is_none());

        let response = execute_search(&index, &SearchRequest::new("").with_limit(1));
        assert!(response.matches.is_empty());
        assert_eq!(response.total_matches, 0);
        assert!(!response.truncated);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn named_pipe_search_roundtrip() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("report_2026.txt"), b"x").expect("write");
        fs::write(dir.path().join("budget.csv"), b"x").expect("write");
        fs::write(dir.path().join("report_draft.txt"), b"x").expect("write");

        let live = Arc::new(LiveIndex::from_index(
            FileIndex::scan(dir.path()).expect("scan"),
        ));
        let pipe = unique_pipe_name();
        let server = IpcServer::bind(&pipe).expect("bind test pipe");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            server
                .run(live, async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        let response = query_on(&pipe, &SearchRequest::new("REPORT"))
            .await
            .expect("substring query");
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);
        assert!(response.index_ready);
        assert_eq!(response.files_indexed_so_far, 3);
        assert_eq!(response.matches.len(), 2);
        assert_eq!(response.total_matches, 2);
        assert!(!response.truncated);
        assert!(response.matches.iter().all(|path| path.contains("report_")));

        let response = query_on(
            &pipe,
            &SearchRequest::new("report")
                .with_mode(MatchMode::Prefix)
                .with_limit(1),
        )
        .await
        .expect("prefix query");
        assert_eq!(response.matches.len(), 1);
        assert_eq!(response.total_matches, 2);
        assert!(response.truncated);

        let response = query_on(&pipe, &SearchRequest::new("budget"))
            .await
            .expect("second client");
        assert_eq!(response.matches.len(), 1);
        assert!(response.matches[0].ends_with("budget.csv"));

        shutdown_tx.send(()).expect("signal shutdown");
        server_task
            .await
            .expect("server task join")
            .expect("server run");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn query_during_build_returns_not_ready_then_ready() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("report.txt"), b"x").expect("write");

        let live = Arc::new(LiveIndex::building_with_mode(
            vec![dir.path().to_path_buf()],
            "mft",
        ));
        live.set_last_error(Some("simulated initial MFT failure".to_owned()));
        let pipe = unique_pipe_name();
        let server = IpcServer::bind(&pipe).expect("bind test pipe");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn({
            let live = Arc::clone(&live);
            async move {
                server
                    .run(live, async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
            }
        });

        // During the build the pipe accepts requests and answers with progress.
        let response = query_on(&pipe, &SearchRequest::new("report"))
            .await
            .expect("query while building");
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);
        assert_eq!(response.protocol_version, 3);
        assert!(!response.index_ready);
        assert_eq!(response.files_indexed_so_far, 0);
        assert_eq!(response.indexer_mode, "mft");
        assert_eq!(
            response.last_error.as_deref(),
            Some("simulated initial MFT failure")
        );
        assert!(response.matches.is_empty());
        assert!(response.error.is_none());

        live.progress_counter()
            .store(5, std::sync::atomic::Ordering::Relaxed);
        let response = status_on(&pipe).await.expect("status while building");
        assert!(!response.index_ready);
        assert_eq!(response.files_indexed_so_far, 5);
        assert_eq!(response.indexer_mode, "mft");
        assert_eq!(
            response.last_error.as_deref(),
            Some("simulated initial MFT failure")
        );

        // Installing the base index flips subsequent requests to ready and
        // clears last_error.
        live.finish_initial(FileIndex::scan(dir.path()).expect("scan"));
        let response = query_on(&pipe, &SearchRequest::new("report"))
            .await
            .expect("query after build");
        assert!(response.index_ready);
        assert_eq!(response.files_indexed_so_far, 1);
        assert_eq!(response.indexer_mode, "mft");
        assert_eq!(response.last_error, None);
        assert_eq!(response.matches.len(), 1);
        assert!(response.matches[0].ends_with("report.txt"));

        let response = status_on(&pipe).await.expect("status after build");
        assert!(response.index_ready);
        assert_eq!(response.files_indexed_so_far, 1);
        assert_eq!(response.indexer_mode, "mft");
        assert_eq!(response.last_error, None);

        shutdown_tx.send(()).expect("signal shutdown");
        server_task
            .await
            .expect("server task join")
            .expect("server run");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mismatched_protocol_version_is_rejected_with_clear_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("alpha.txt"), b"x").expect("write");
        let live = Arc::new(LiveIndex::from_index(
            FileIndex::scan(dir.path()).expect("scan"),
        ));
        let pipe = unique_pipe_name();
        let server = IpcServer::bind(&pipe).expect("bind test pipe");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            server
                .run(live, async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        let old_request = SearchRequest::new("alpha").with_protocol_version(PROTOCOL_VERSION - 1);
        let response = query_on(&pipe, &old_request)
            .await
            .expect("server should answer with a structured error");
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);
        assert!(!response.index_ready);
        assert!(response.matches.is_empty());
        let message = response.error.expect("error message");
        assert!(message.contains("protocol version mismatch"), "{message}");
        assert!(message.contains("v2"), "{message}");
        assert!(message.contains("v3"), "{message}");
        assert!(message.contains(&format!("v{}", PROTOCOL_VERSION - 1)));
        assert!(message.contains(&format!("v{PROTOCOL_VERSION}")));

        // A compatible request on a fresh connection still succeeds.
        let response = query_on(&pipe, &SearchRequest::new("alpha"))
            .await
            .expect("compatible query");
        assert!(response.error.is_none());
        assert_eq!(response.matches.len(), 1);

        shutdown_tx.send(()).expect("signal shutdown");
        server_task
            .await
            .expect("server task join")
            .expect("server run");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pipe_is_created_with_explicit_users_dacl_and_client_connects() {
        use std::os::windows::io::AsRawHandle;
        use windows::core::PWSTR;
        use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_KERNEL_OBJECT,
        };
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("secured.txt"), b"x").expect("write");
        let live = Arc::new(LiveIndex::from_index(
            FileIndex::scan(dir.path()).expect("scan"),
        ));
        let pipe = unique_pipe_name();
        let server = IpcServer::bind(&pipe).expect("bind test pipe with default DACL");

        // Inspect the DACL the kernel attached to the actual pipe instance.
        let raw_handle = server.next_instance.as_raw_handle();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let result = unsafe {
            GetSecurityInfo(
                HANDLE(raw_handle),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut descriptor),
            )
        };
        assert_eq!(result, ERROR_SUCCESS, "GetSecurityInfo failed");
        let mut sddl_ptr = PWSTR::null();
        let convert = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                None,
            )
        };
        assert!(convert.is_ok(), "DACL conversion failed: {convert:?}");
        let sddl = unsafe { sddl_ptr.to_string() }.expect("DACL is UTF-16");
        unsafe {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            let _ = LocalFree(Some(HLOCAL(sddl_ptr.0 as *mut c_void)));
        }
        // Windows reports the BUILTIN\Users generic read/write ACE as either
        // GRGW/GWGR or the equivalent specific mask 0x12019f on the pipe.
        let bu_ace = sddl
            .split('(')
            .skip(1)
            .find(|ace| ace.ends_with(";;;BU)"))
            .unwrap_or_else(|| panic!("BUILTIN\\Users ACE missing: {sddl}"));
        assert!(
            ["A;;GRGW;;;BU)", "A;;GWGR;;;BU)", "A;;0x12019f;;;BU)"]
                .iter()
                .any(|masked| bu_ace.ends_with(masked)),
            "BUILTIN\\Users ACE does not grant read/write: {sddl}"
        );
        assert!(
            sddl.split('(').skip(1).any(|ace| ace.ends_with(";;;SY)")),
            "SYSTEM ACE missing: {sddl}"
        );
        assert!(
            sddl.split('(').skip(1).any(|ace| ace.ends_with(";;;BA)")),
            "Administrators ACE missing: {sddl}"
        );
        assert!(
            !sddl.split('(').skip(1).any(|ace| ace.ends_with(";;;WD)")),
            "Everyone must not be granted: {sddl}"
        );

        // And a normal client can open the secured pipe.
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            server
                .run(live, async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        let response = query_on(&pipe, &SearchRequest::new("secured"))
            .await
            .expect("client connects to secured pipe");
        assert_eq!(response.matches.len(), 1);

        shutdown_tx.send(()).expect("signal shutdown");
        server_task
            .await
            .expect("server task join")
            .expect("server run");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn query_on_missing_pipe_reports_server_unavailable() {
        let pipe = unique_pipe_name();
        let err = query_on(&pipe, &SearchRequest::new("anything"))
            .await
            .expect_err("missing pipe must fail");
        assert!(matches!(err, IpcError::ServerUnavailable { .. }));
    }
}
