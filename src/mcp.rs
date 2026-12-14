//! Cầu nối MCP (Model Context Protocol — Streamable HTTP) nhúng trực tiếp trong Zalux.
//!
//! Thiết kế an toàn cục bộ (local-first):
//! - Mặc định **tắt** cho đến khi người dùng bật tường minh qua `<data_dir>/mcp_bridge.json`
//!   hoặc biến môi trường `ZALUX_MCP_ENABLED=1`.
//! - Chỉ lắng nghe trên `127.0.0.1:<port>` (mặc định `47891`), tuyệt đối không mở ra LAN/WAN.
//! - Bắt buộc xác thực `Authorization: Bearer <token>` so sánh hằng thời gian (`ring::constant_time`),
//!   chặn DNS rebinding (kiểm tra `Host`) và chặn truy cập từ trình duyệt (từ chối header `Origin`).
//! - Tuyệt đối không lộ cookie/token phiên Zalo và tự động lọc bỏ mọi hội thoại ẩn / khoá mã PIN.
//! - Không hỗ trợ gửi tin hàng loạt/spam; các công cụ ghi có giới hạn tần suất bảo vệ chống vòng lặp.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ring::constant_time::verify_slices_are_equal;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::api;

pub const DEFAULT_MCP_PORT: u16 = 47891;
const MIN_TOKEN_LEN: usize = 16;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_TEXT_CHARS: usize = 4000;
const WRITE_WINDOW: Duration = Duration::from_secs(60);
const WRITE_MAX_PER_WINDOW: usize = 15;
const WRITE_MIN_GAP: Duration = Duration::from_millis(400);
const IO_TIMEOUT: Duration = Duration::from_secs(15);

static STARTED: OnceLock<()> = OnceLock::new();

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct McpBridgeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub allow_write: bool,
}

fn default_port() -> u16 {
    DEFAULT_MCP_PORT
}

impl Default for McpBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: DEFAULT_MCP_PORT,
            token: String::new(),
            allow_write: false,
        }
    }
}

struct McpState {
    cfg: McpBridgeConfig,
    write_stamps: Mutex<VecDeque<Instant>>,
}

impl McpState {
    fn new(cfg: McpBridgeConfig) -> Self {
        Self {
            cfg,
            write_stamps: Mutex::new(VecDeque::new()),
        }
    }

    fn check_write_allowed(&self) -> Result<(), String> {
        if !self.cfg.allow_write {
            return Err(
                "Cầu nối MCP đang ở chế độ chỉ đọc (allow_write = false trong mcp_bridge.json)."
                    .into(),
            );
        }
        let now = Instant::now();
        let mut guard = self
            .write_stamps
            .lock()
            .map_err(|_| "Lỗi khoá nội bộ của bộ giới hạn tốc độ.".to_string())?;
        while let Some(&front) = guard.front() {
            if now.duration_since(front) > WRITE_WINDOW {
                guard.pop_front();
            } else {
                break;
            }
        }
        if let Some(&last) = guard.back() {
            if now.duration_since(last) < WRITE_MIN_GAP {
                return Err("Thao tác gửi quá nhanh; vui lòng chờ một nhịp ngắn rồi thử lại.".into());
            }
        }
        if guard.len() >= WRITE_MAX_PER_WINDOW {
            return Err(format!(
                "Đã chạm giới hạn an toàn ({WRITE_MAX_PER_WINDOW} thao tác ghi / 60 giây)."
            ));
        }
        guard.push_back(now);
        Ok(())
    }
}

fn parse_env_bool(key: &str) -> Option<bool> {
    let raw = std::env::var(key).ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn config_path() -> Option<PathBuf> {
    zalo_app::default_data_dir()
        .ok()
        .map(|d| d.join("mcp_bridge.json"))
}

fn load_config_from_path(path: Option<&Path>) -> McpBridgeConfig {
    let mut cfg = path
        .and_then(|p| {
            if p.is_file() {
                zalo_app::vault::set_file_mode_0600(p);
                std::fs::read_to_string(p).ok()
            } else {
                None
            }
        })
        .and_then(|txt| serde_json::from_str::<McpBridgeConfig>(&txt).ok())
        .unwrap_or_default();

    if let Some(enabled) = parse_env_bool("ZALUX_MCP_ENABLED") {
        cfg.enabled = enabled;
    }
    if let Ok(port_s) = std::env::var("ZALUX_MCP_PORT") {
        if let Ok(p) = port_s.trim().parse::<u16>() {
            if p >= 1024 {
                cfg.port = p;
            }
        }
    }
    if let Ok(tok) = std::env::var("ZALUX_MCP_TOKEN") {
        let t = tok.trim();
        if !t.is_empty() {
            cfg.token = t.to_string();
        }
    }
    if let Some(aw) = parse_env_bool("ZALUX_MCP_ALLOW_WRITE") {
        cfg.allow_write = aw;
    }
    cfg.token = cfg.token.trim().to_string();
    if cfg.port == 0 {
        cfg.port = DEFAULT_MCP_PORT;
    }
    cfg
}

/// Khởi động máy chủ MCP cục bộ trên nền Tokio nếu người dùng đã cấu hình bật.
pub fn start_if_configured() {
    let cfg_path = config_path();
    let cfg = load_config_from_path(cfg_path.as_deref());
    if !cfg.enabled {
        return;
    }
    if cfg.token.len() < MIN_TOKEN_LEN {
        tracing::warn!(
            "[mcp] bỏ qua khởi động: token trong mcp_bridge.json phải dài tối thiểu {MIN_TOKEN_LEN} ký tự"
        );
        return;
    }
    if STARTED.set(()).is_err() {
        return;
    }
    let state = Arc::new(McpState::new(cfg));
    crate::app::spawn_bg(async move {
        serve_loop(state).await;
    });
}

async fn serve_loop(state: Arc<McpState>) {
    let addr = SocketAddr::from(([127, 0, 0, 1], state.cfg.port));
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::warn!("[mcp] không thể mở cổng cục bộ {addr}: {err}");
            return;
        }
    };
    tracing::info!(
        "[mcp] cầu nối MCP Streamable HTTP đang lắng nghe tại http://{addr}/mcp (allow_write={})",
        state.cfg.allow_write
    );

    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let st = state.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(stream, st).await {
                        tracing::debug!("[mcp] lỗi xử lý kết nối cục bộ: {err}");
                    }
                });
            }
            Err(err) => {
                tracing::warn!("[mcp] lỗi accept TCP: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 Parser & Security Checks
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
enum HttpParseError {
    BadRequest(&'static str),
    PayloadTooLarge,
    Io(String),
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_headers_block(raw: &[u8]) -> Result<(String, String, HashMap<String, String>), HttpParseError> {
    let text = std::str::from_utf8(raw).map_err(|_| HttpParseError::BadRequest("Invalid UTF-8 headers"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(HttpParseError::BadRequest("Missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpParseError::BadRequest("Missing method"))?
        .to_ascii_uppercase();
    let path = parts
        .next()
        .ok_or(HttpParseError::BadRequest("Missing path"))?
        .to_string();
    let version = parts
        .next()
        .ok_or(HttpParseError::BadRequest("Missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpParseError::BadRequest("Unsupported HTTP version"));
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpParseError::BadRequest("Malformed header"));
        };
        let key = name.trim().to_ascii_lowercase();
        let val = val.trim().to_string();
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }
    Ok((method, path, headers))
}

fn decode_chunked_complete(buf: &[u8]) -> Result<Option<Vec<u8>>, HttpParseError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = find_subslice(&buf[pos..], b"\r\n") else {
            return Ok(None);
        };
        let size_line_bytes = &buf[pos..pos + rel_crlf];
        let size_line = std::str::from_utf8(size_line_bytes)
            .map_err(|_| HttpParseError::BadRequest("Invalid chunk size line"))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| HttpParseError::BadRequest("Invalid hex chunk size"))?;
        pos += rel_crlf + 2;

        if chunk_size == 0 {
            // Đợi đủ phần trailer kết thúc (`\r\n` ngay sau `0\r\n` hoặc `\r\n\r\n` sau trailer headers).
            if buf.len() >= pos + 2 && &buf[pos..pos + 2] == b"\r\n" {
                return Ok(Some(out));
            }
            if find_subslice(&buf[pos..], b"\r\n\r\n").is_some() {
                return Ok(Some(out));
            }
            return Ok(None);
        }

        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(HttpParseError::PayloadTooLarge);
        }
        if buf.len() < pos + chunk_size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&buf[pos..pos + chunk_size]);
        pos += chunk_size;
        if &buf[pos..pos + 2] != b"\r\n" {
            return Err(HttpParseError::BadRequest("Missing CRLF after chunk"));
        }
        pos += 2;
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpParseError> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(idx) = find_subslice(&raw, b"\r\n\r\n") {
            break idx;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(HttpParseError::PayloadTooLarge);
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| HttpParseError::Io("read header timeout".into()))?
            .map_err(|e| HttpParseError::Io(e.to_string()))?;
        if n == 0 {
            return Err(HttpParseError::BadRequest("Unexpected EOF before headers"));
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let (method, path, headers) = parse_headers_block(&raw[..header_end])?;
    let mut body_buf = raw.split_off(header_end + 4);

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    if is_chunked {
        loop {
            if let Some(decoded) = decode_chunked_complete(&body_buf)? {
                return Ok(HttpRequest {
                    method,
                    path,
                    headers,
                    body: decoded,
                });
            }
            if body_buf.len() > MAX_BODY_BYTES + 64 * 1024 {
                return Err(HttpParseError::PayloadTooLarge);
            }
            let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| HttpParseError::Io("read chunked body timeout".into()))?
                .map_err(|e| HttpParseError::Io(e.to_string()))?;
            if n == 0 {
                return Err(HttpParseError::BadRequest("Unexpected EOF in chunked body"));
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
    }

    let content_len = match headers.get("content-length") {
        Some(v) => v
            .trim()
            .parse::<usize>()
            .map_err(|_| HttpParseError::BadRequest("Invalid Content-Length"))?,
        None => 0,
    };
    if content_len > MAX_BODY_BYTES {
        return Err(HttpParseError::PayloadTooLarge);
    }

    while body_buf.len() < content_len {
        let need = (content_len - body_buf.len()).min(tmp.len());
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp[..need]))
            .await
            .map_err(|_| HttpParseError::Io("read body timeout".into()))?
            .map_err(|e| HttpParseError::Io(e.to_string()))?;
        if n == 0 {
            return Err(HttpParseError::BadRequest("Unexpected EOF in body"));
        }
        body_buf.extend_from_slice(&tmp[..n]);
    }
    body_buf.truncate(content_len);

    Ok(HttpRequest {
        method,
        path,
        headers,
        body: body_buf,
    })
}

fn is_allowed_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if h == "127.0.0.1" || h == "localhost" || h == "[::1]" {
        return true;
    }
    for prefix in ["127.0.0.1:", "localhost:", "[::1]:"] {
        if let Some(port_s) = h.strip_prefix(prefix) {
            return !port_s.is_empty() && port_s.parse::<u16>().is_ok();
        }
    }
    false
}

fn extract_bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim();
    if trimmed.len() < 7 {
        return None;
    }
    let (scheme, rest) = trimmed.split_at(7);
    if !scheme.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

fn verify_bearer_auth(headers: &HashMap<String, String>, expected_token: &str) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(provided) = extract_bearer_token(auth) else {
        return false;
    };
    verify_slices_are_equal(provided.as_bytes(), expected_token.as_bytes()).is_ok()
}

fn generate_session_id() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    let _ = rng.fill(&mut bytes);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(), String> {
    let mut head = String::with_capacity(256);
    let _ = write!(head, "HTTP/1.1 {status} {reason}\r\n");
    if let Some(ct) = content_type {
        let _ = write!(head, "Content-Type: {ct}\r\n");
    }
    for (k, v) in extra_headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    let _ = write!(head, "Cache-Control: no-store\r\n");
    let _ = write!(head, "Content-Length: {}\r\n", body.len());
    let _ = write!(head, "Connection: close\r\n\r\n");

    tokio::time::timeout(IO_TIMEOUT, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_| "write header timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        tokio::time::timeout(IO_TIMEOUT, stream.write_all(body))
            .await
            .map_err(|_| "write body timeout".to_string())?
            .map_err(|e| e.to_string())?;
    }
    let _ = stream.flush().await;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, state: Arc<McpState>) -> Result<(), String> {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(HttpParseError::PayloadTooLarge) => {
            let body = br#"{"error":"Payload too large"}"#;
            return write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                &[],
                Some("application/json; charset=utf-8"),
                body,
            )
            .await;
        }
        Err(HttpParseError::BadRequest(msg)) => {
            let body = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
            return write_http_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                Some("application/json; charset=utf-8"),
                &body,
            )
            .await;
        }
        Err(HttpParseError::Io(err)) => return Err(err),
    };

    if let Some(host) = req.headers.get("host") {
        if !is_allowed_local_host(host) {
            let body = br#"{"error":"Forbidden host"}"#;
            return write_http_response(
                &mut stream,
                403,
                "Forbidden",
                &[],
                Some("application/json; charset=utf-8"),
                body,
            )
            .await;
        }
    }

    if let Some(origin) = req.headers.get("origin") {
        if !origin.trim().is_empty() {
            let body = br#"{"error":"Browser origins are not allowed"}"#;
            return write_http_response(
                &mut stream,
                403,
                "Forbidden",
                &[],
                Some("application/json; charset=utf-8"),
                body,
            )
            .await;
        }
    }

    if !verify_bearer_auth(&req.headers, &state.cfg.token) {
        let body = br#"{"error":"Unauthorized"}"#;
        return write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            &[("WWW-Authenticate", "Bearer realm=\"zalux-mcp\"")],
            Some("application/json; charset=utf-8"),
            body,
        )
        .await;
    }

    let route = req.path.split('?').next().unwrap_or(&req.path);
    match (req.method.as_str(), route) {
        ("GET", "/health") => {
            let body = serde_json::to_vec(&json!({
                "ok": true,
                "app": "zalux-r",
                "version": env!("CARGO_PKG_VERSION"),
                "logged_in": api::is_logged_in(),
                "allow_write": state.cfg.allow_write,
            }))
            .unwrap_or_default();
            write_http_response(
                &mut stream,
                200,
                "OK",
                &[],
                Some("application/json; charset=utf-8"),
                &body,
            )
            .await
        }
        ("GET", "/mcp") => {
            write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "POST, DELETE")],
                Some("application/json; charset=utf-8"),
                br#"{"error":"SSE stream on GET /mcp is not offered; use POST /mcp"}"#,
            )
            .await
        }
        ("DELETE", "/mcp") => {
            write_http_response(&mut stream, 204, "No Content", &[], None, &[]).await
        }
        ("POST", "/mcp") => {
            let incoming_sid = req
                .headers
                .get("mcp-session-id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let parsed: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(err) => {
                    let body = serde_json::to_vec(&rpc_error(
                        Value::Null,
                        -32700,
                        &format!("Parse error: {err}"),
                    ))
                    .unwrap_or_default();
                    return write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        &[],
                        Some("application/json; charset=utf-8"),
                        &body,
                    )
                    .await;
                }
            };

            let mut new_sid: Option<String> = None;
            let response_val: Option<Value> = match parsed {
                Value::Array(items) => {
                    if items.is_empty() {
                        Some(rpc_error(Value::Null, -32600, "Invalid Request: empty batch"))
                    } else {
                        let mut out = Vec::new();
                        for item in items {
                            if let Some(resp) = handle_rpc_message(&state, &item, &mut new_sid).await {
                                out.push(resp);
                            }
                        }
                        if out.is_empty() {
                            None
                        } else {
                            Some(Value::Array(out))
                        }
                    }
                }
                obj @ Value::Object(_) => handle_rpc_message(&state, &obj, &mut new_sid).await,
                _ => Some(rpc_error(Value::Null, -32600, "Invalid Request")),
            };

            let sid_header = new_sid.or(incoming_sid);
            match response_val {
                None => {
                    if let Some(sid) = sid_header.as_deref() {
                        write_http_response(
                            &mut stream,
                            202,
                            "Accepted",
                            &[("Mcp-Session-Id", sid)],
                            None,
                            &[],
                        )
                        .await
                    } else {
                        write_http_response(&mut stream, 202, "Accepted", &[], None, &[]).await
                    }
                }
                Some(resp) => {
                    let body = serde_json::to_vec(&resp).unwrap_or_default();
                    if let Some(sid) = sid_header.as_deref() {
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            &[("Mcp-Session-Id", sid)],
                            Some("application/json; charset=utf-8"),
                            &body,
                        )
                        .await
                    } else {
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            &[],
                            Some("application/json; charset=utf-8"),
                            &body,
                        )
                        .await
                    }
                }
            }
        }
        _ => {
            write_http_response(
                &mut stream,
                404,
                "Not Found",
                &[],
                Some("application/json; charset=utf-8"),
                br#"{"error":"Not found"}"#,
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 & MCP Protocol Dispatch
// ---------------------------------------------------------------------------

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "isError": false,
    })
}

fn tool_err(message: impl AsRef<str>) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message.as_ref(),
            }
        ],
        "isError": true,
    })
}

fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested.unwrap_or("") {
        "2025-06-18" => "2025-06-18",
        "2025-03-26" => "2025-03-26",
        "2024-11-05" => "2024-11-05",
        _ => "2025-03-26",
    }
}

async fn handle_rpc_message(
    state: &McpState,
    msg: &Value,
    new_sid: &mut Option<String>,
) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(rpc_error(Value::Null, -32600, "Invalid Request"));
    };

    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return id.map(|req_id| rpc_error(req_id, -32600, "Missing method"));
    };

    // JSON-RPC notifications (không có `id`) trả về None -> HTTP 202 Accepted.
    let Some(req_id) = id else {
        return None;
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(|v| v.as_str());
            let negotiated = negotiate_protocol_version(requested);
            *new_sid = Some(generate_session_id());
            Some(rpc_ok(
                req_id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "zalux-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Local MCP bridge to the running Zalux desktop client for Zalo. Hidden/PIN-protected conversations are excluded automatically. Always confirm with the user before sending messages or files unless explicitly instructed."
                }),
            ))
        }
        "ping" => Some(rpc_ok(req_id, json!({}))),
        "tools/list" => Some(rpc_ok(
            req_id,
            json!({
                "tools": tool_definitions(state.cfg.allow_write)
            }),
        )),
        "resources/list" => Some(rpc_ok(req_id, json!({ "resources": [] }))),
        "prompts/list" => Some(rpc_ok(req_id, json!({ "prompts": [] }))),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return Some(rpc_error(req_id, -32602, "Missing tool name"));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let res = dispatch_tool(state, name, &args).await;
            Some(rpc_ok(req_id, res))
        }
        _ => Some(rpc_error(
            req_id,
            -32601,
            &format!("Method not found: {method}"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Tool Catalog
// ---------------------------------------------------------------------------

fn tool_definitions(allow_write: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "zalux_status",
            "description": "Check whether Zalux is logged in, get current user profile summary, My Cloud thread ID, and MCP write mode.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "list_threads",
            "description": "List Zalo conversations (DMs, groups, OA, My Cloud) from Zalux. Hidden/PIN-protected threads are always excluded.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive filter matching conversation name, thread ID, or last message preview."
                    },
                    "filter": {
                        "type": "string",
                        "enum": ["all", "unread", "groups", "direct", "pinned", "oa"],
                        "description": "Filter category (default: all)."
                    },
                    "refresh": {
                        "type": "boolean",
                        "description": "When true, fetches fresh thread list from Zalo server instead of instant local SQLite cache (default: false)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of conversations to return (default: 30, max: 100)."
                    }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "get_messages",
            "description": "Read messages in a Zalo conversation by thread_id. Supports pagination via before_ts / after_ts and optional remote sync.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "thread_id": {
                        "type": "string",
                        "description": "Conversation ID obtained from list_threads or search_messages."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of messages to return (default: 30, max: 100)."
                    },
                    "before_ts": {
                        "type": "integer",
                        "description": "Optional epoch millisecond timestamp to fetch older messages strictly before this time."
                    },
                    "after_ts": {
                        "type": "integer",
                        "description": "Optional epoch millisecond timestamp to fetch newer messages strictly after this time."
                    },
                    "sync_remote": {
                        "type": "boolean",
                        "description": "If true, sync recent history from Zalo server before returning (default: false)."
                    }
                },
                "required": ["thread_id"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "search_messages",
            "description": "Instant offline FTS5 full-text search (supports Vietnamese without diacritics) across all messages or inside one thread.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search keyword or phrase."
                    },
                    "thread_id": {
                        "type": "string",
                        "description": "Optional conversation ID to restrict search scope."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum hits to return (default: 25, max: 100)."
                    }
                },
                "required": ["query"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "list_friends",
            "description": "List Zalo friends with optional name search filter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive filter matching display name, Zalo name, or UID."
                    },
                    "refresh": {
                        "type": "boolean",
                        "description": "Force refresh friend list from Zalo server (default: false)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum friends to return (default: 50, max: 200)."
                    }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "get_user_profile",
            "description": "Get profile details of a Zalo user by UID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "uid": {
                        "type": "string",
                        "description": "Zalo user ID."
                    }
                },
                "required": ["uid"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "get_group_info",
            "description": "Get group metadata, admins, and member list for a group thread_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "thread_id": {
                        "type": "string",
                        "description": "Group conversation ID."
                    },
                    "include_members": {
                        "type": "boolean",
                        "description": "Include full member list (default: true)."
                    }
                },
                "required": ["thread_id"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "get_thread_media",
            "description": "List shared photos, files, and links in a conversation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "thread_id": {
                        "type": "string",
                        "description": "Conversation ID."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum items per category (photos/files/links; default: 20, max: 50)."
                    }
                },
                "required": ["thread_id"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "get_pinned_messages",
            "description": "List pinned messages/topics in a conversation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "thread_id": {
                        "type": "string",
                        "description": "Conversation ID."
                    }
                },
                "required": ["thread_id"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "list_reminders",
            "description": "List reminders in a conversation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "thread_id": {
                        "type": "string",
                        "description": "Conversation ID."
                    }
                },
                "required": ["thread_id"]
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "list_todos",
            "description": "List Zalo to-do tasks for the logged-in account.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "save_media",
            "description": "Download an image/file URL from a Zalo message into Zalux local storage and return the saved file path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Attachment URL or href from get_messages / get_thread_media."
                    },
                    "filename": {
                        "type": "string",
                        "description": "Optional filename hint (default: zalux-media)."
                    },
                    "thread_id": {
                        "type": "string",
                        "description": "Optional conversation ID to organize the saved file under that thread."
                    }
                },
                "required": ["url"]
            },
            "annotations": { "readOnlyHint": false }
        }),
        json!({
            "name": "open_thread_in_app",
            "description": "Focus the Zalux desktop window and navigate directly to the specified conversation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "thread_id": {
                        "type": "string",
                        "description": "Conversation ID to open in Zalux."
                    }
                },
                "required": ["thread_id"]
            },
            "annotations": { "readOnlyHint": false }
        }),
    ];

    if allow_write {
        tools.extend([
            json!({
                "name": "send_message",
                "description": "Send a single text message to a Zalo conversation. Never use for spam or bulk messaging.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "thread_id": {
                            "type": "string",
                            "description": "Target conversation ID."
                        },
                        "text": {
                            "type": "string",
                            "description": "Message text content (1 to 4000 characters)."
                        }
                    },
                    "required": ["thread_id", "text"]
                },
                "annotations": { "readOnlyHint": false }
            }),
            json!({
                "name": "send_file",
                "description": "Send a single local file or image to a Zalo conversation, with an optional caption.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "thread_id": {
                            "type": "string",
                            "description": "Target conversation ID."
                        },
                        "path": {
                            "type": "string",
                            "description": "Absolute local path to an existing file."
                        },
                        "caption": {
                            "type": "string",
                            "description": "Optional text caption."
                        }
                    },
                    "required": ["thread_id", "path"]
                },
                "annotations": { "readOnlyHint": false }
            }),
            json!({
                "name": "react_message",
                "description": "React to a specific message with an emoji (e.g., ❤️, 👍, 😂, 😮, 😢, 😡).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "thread_id": {
                            "type": "string",
                            "description": "Conversation ID."
                        },
                        "msg_id": {
                            "type": "string",
                            "description": "Server message ID (`id` from get_messages)."
                        },
                        "cli_id": {
                            "type": "string",
                            "description": "Client message ID (`cli_id` from get_messages)."
                        },
                        "emoji": {
                            "type": "string",
                            "description": "Reaction emoji or Zalo code (e.g. ❤️, 👍, /-heart, /-strong)."
                        }
                    },
                    "required": ["thread_id", "msg_id", "cli_id", "emoji"]
                },
                "annotations": { "readOnlyHint": false }
            }),
            json!({
                "name": "mark_seen",
                "description": "Mark a conversation as seen (automatically respects Zalux hide-seen / hide-delivered privacy settings).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "thread_id": {
                            "type": "string",
                            "description": "Conversation ID."
                        }
                    },
                    "required": ["thread_id"]
                },
                "annotations": { "readOnlyHint": false }
            }),
            json!({
                "name": "create_reminder",
                "description": "Create a reminder in a conversation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "thread_id": {
                            "type": "string",
                            "description": "Conversation ID."
                        },
                        "title": {
                            "type": "string",
                            "description": "Reminder title."
                        },
                        "start_ms": {
                            "type": "integer",
                            "description": "Optional start time in Unix epoch milliseconds (default: 0)."
                        }
                    },
                    "required": ["thread_id", "title"]
                },
                "annotations": { "readOnlyHint": false }
            }),
            json!({
                "name": "create_todo",
                "description": "Create a Zalo to-do task.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "Task description."
                        },
                        "assignees": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional array of assignee user UIDs."
                        },
                        "due_ms": {
                            "type": "integer",
                            "description": "Optional due date in Unix epoch milliseconds (default: 0)."
                        },
                        "thread_id": {
                            "type": "string",
                            "description": "Optional conversation ID associated with the task."
                        }
                    },
                    "required": ["content"]
                },
                "annotations": { "readOnlyHint": false }
            }),
        ]);
    }

    tools
}

// ---------------------------------------------------------------------------
// Tool Execution Helpers
// ---------------------------------------------------------------------------

fn arg_str<'a>(args: &'a Value, key: &str) -> &'a str {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
}

fn arg_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn arg_usize(args: &Value, key: &str, default: usize, min: usize, max: usize) -> usize {
    args.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(min, max))
        .unwrap_or(default)
}

fn arg_i64(args: &Value, key: &str, default: i64) -> i64 {
    args.get(key).and_then(|v| v.as_i64()).unwrap_or(default)
}

fn format_ts_iso(ts_raw: i64) -> String {
    if ts_raw <= 0 {
        return String::new();
    }
    let secs = if ts_raw > 10_000_000_000 {
        ts_raw / 1000
    } else {
        ts_raw
    };
    let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(secs) else {
        return String::new();
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn require_logged_in() -> Result<(), String> {
    if !api::is_logged_in() {
        return Err("Zalux chưa đăng nhập tài khoản Zalo. Hãy mở Zalux và đăng nhập trước.".into());
    }
    Ok(())
}

async fn ensure_thread_accessible(tid: &str) -> Result<(), String> {
    if tid.is_empty() {
        return Err("Thiếu tham số `thread_id`.".into());
    }
    let hidden = api::hidden_thread_ids_async().await;
    if hidden.contains(tid) {
        return Err(
            "Hội thoại này đang ẩn hoặc được khoá bằng mã PIN nên không thể truy cập qua MCP."
                .into(),
        );
    }
    Ok(())
}

fn emit_refresh_thread(tid: &str) {
    let _ = api::events_tx().send((
        "system-event".to_string(),
        json!({
            "action": "mcp-refresh-thread",
            "thread_id": tid,
        }),
    ));
}

fn thread_to_json(t: &api::Thread) -> Value {
    let kind = if t.cloud {
        "cloud"
    } else if t.group {
        "group"
    } else if t.oa {
        "oa"
    } else {
        "direct"
    };
    json!({
        "id": t.id,
        "name": t.name,
        "kind": kind,
        "unread": t.unread,
        "pinned": t.pinned,
        "muted": t.muted,
        "archived": t.archived,
        "last_message": t.last,
        "last_mine": t.last_mine,
        "last_sender": t.last_sender,
        "last_ts": t.last_ts,
        "last_time_utc": format_ts_iso(t.last_ts),
        "member_count": t.member,
        "presence": t.presence,
    })
}

fn message_to_json(m: &api::Message) -> Value {
    let quote = m.quote.as_ref().map(|q| {
        json!({
            "owner": q.owner,
            "owner_id": q.owner_id,
            "msg": q.msg,
            "msg_id": q.msg_id,
            "cli_id": q.cli_id,
            "ts": q.ts,
        })
    });
    let attachment = m.attachment.as_ref().map(|a| {
        json!({
            "kind": a.kind,
            "title": a.title,
            "size": a.size,
            "url": a.url,
            "href": a.href,
            "detail": a.detail,
        })
    });
    let reactions: Vec<Value> = m
        .reactions
        .iter()
        .map(|r| {
            json!({
                "emoji": r.emoji,
                "icon": r.icon,
                "count": r.count,
                "users": r.users,
            })
        })
        .collect();
    json!({
        "id": m.id,
        "cli_id": m.cli_id,
        "ts": m.ts,
        "time_utc": format_ts_iso(m.ts),
        "mine": m.mine,
        "sender": m.sender,
        "sender_uid": m.sender_uid,
        "kind": m.kind,
        "text": m.text,
        "starred": m.starred,
        "quote": quote,
        "attachment": attachment,
        "reactions": reactions,
    })
}

async fn resolve_thread_names_batch(tids: Vec<String>) -> HashMap<String, String> {
    tokio::task::spawn_blocking(move || {
        let mut map = HashMap::new();
        for tid in tids {
            if map.contains_key(&tid) {
                continue;
            }
            if let Some(name) = api::thread_name_from_db(&tid) {
                map.insert(tid, name);
            }
        }
        map
    })
    .await
    .unwrap_or_default()
}

async fn dispatch_tool(state: &McpState, name: &str, args: &Value) -> Value {
    let result: Result<Value, String> = match name {
        "zalux_status" => {
            let logged_in = api::is_logged_in();
            let uid = api::current_uid();
            let profile = if logged_in {
                let p = api::own_profile().await;
                Some(json!({
                    "uid": p.uid,
                    "name": p.name,
                    "phone": p.phone,
                    "status": p.status,
                }))
            } else {
                None
            };
            Ok(json!({
                "app": "zalux-r",
                "version": env!("CARGO_PKG_VERSION"),
                "logged_in": logged_in,
                "uid": uid,
                "my_cloud_id": api::send2me_id(),
                "allow_write": state.cfg.allow_write,
                "profile": profile,
            }))
        }

        "list_threads" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let query = arg_str(args, "query").to_ascii_lowercase();
            let filter = arg_str(args, "filter").to_ascii_lowercase();
            let refresh = arg_bool(args, "refresh", false);
            let limit = arg_usize(args, "limit", 30, 1, 100);

            let hidden = api::hidden_thread_ids_async().await;
            let mut list = if refresh {
                match api::threads().await {
                    Ok(v) => v,
                    Err(e) => return tool_err(e),
                }
            } else {
                let local = api::threads_local_instant_async().await;
                if local.is_empty() {
                    api::threads().await.unwrap_or_default()
                } else {
                    local
                }
            };

            list.retain(|t| {
                if t.hidden || t.pin_protected || hidden.contains(&t.id) {
                    return false;
                }
                let pass_filter = match filter.as_str() {
                    "" | "all" => true,
                    "unread" => t.unread > 0,
                    "groups" => t.group,
                    "direct" => !t.group && !t.oa && !t.cloud,
                    "pinned" => t.pinned,
                    "oa" => t.oa,
                    _ => true,
                };
                if !pass_filter {
                    return false;
                }
                if query.is_empty() {
                    true
                } else {
                    t.name.to_ascii_lowercase().contains(&query)
                        || t.id.to_ascii_lowercase().contains(&query)
                        || t.last.to_ascii_lowercase().contains(&query)
                }
            });

            let total_matched = list.len();
            list.truncate(limit);
            let items: Vec<Value> = list.iter().map(thread_to_json).collect();
            Ok(json!({
                "total_matched": total_matched,
                "returned": items.len(),
                "threads": items,
            }))
        }

        "get_messages" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let limit = arg_usize(args, "limit", 30, 1, 100);
            let before_ts = arg_i64(args, "before_ts", 0);
            let after_ts = arg_i64(args, "after_ts", 0);
            let sync_remote = arg_bool(args, "sync_remote", false);

            if sync_remote {
                let _ = api::sync_history_remote(tid).await;
            }

            let mut msgs = if before_ts > 0 {
                match api::history_before(tid, before_ts).await {
                    Ok(v) => v,
                    Err(e) => return tool_err(e),
                }
            } else if after_ts > 0 {
                match api::history_newer(tid, after_ts).await {
                    Ok(v) => v,
                    Err(e) => return tool_err(e),
                }
            } else {
                let local = match api::history_local_fresh_async(tid).await {
                    Ok(v) => v,
                    Err(e) => return tool_err(e),
                };
                if local.is_empty() {
                    api::history(tid).await.unwrap_or_default()
                } else {
                    local
                }
            };

            msgs.retain(|m| !m.hidden);
            if after_ts > 0 {
                msgs.truncate(limit);
            } else if msgs.len() > limit {
                let drop_count = msgs.len() - limit;
                msgs.drain(..drop_count);
            }

            let oldest_ts = msgs.first().map(|m| m.ts).unwrap_or(0);
            let newest_ts = msgs.last().map(|m| m.ts).unwrap_or(0);
            let names = resolve_thread_names_batch(vec![tid.to_string()]).await;
            let thread_name = names.get(tid).cloned().unwrap_or_default();
            let items: Vec<Value> = msgs.iter().map(message_to_json).collect();

            Ok(json!({
                "thread_id": tid,
                "thread_name": thread_name,
                "count": items.len(),
                "oldest_ts": oldest_ts,
                "newest_ts": newest_ts,
                "messages": items,
            }))
        }

        "search_messages" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let query = arg_str(args, "query");
            if query.is_empty() {
                return tool_err("Thiếu tham số `query`.");
            }
            let tid_raw = arg_str(args, "thread_id");
            let tid_opt = if tid_raw.is_empty() {
                None
            } else {
                if let Err(e) = ensure_thread_accessible(tid_raw).await {
                    return tool_err(e);
                }
                Some(tid_raw)
            };
            let limit = arg_usize(args, "limit", 25, 1, 100);
            let hidden: HashSet<String> = api::hidden_thread_ids_async().await;

            let fetch_limit = limit.saturating_mul(2).min(200);
            let mut hits = api::search_messages(tid_opt, query, fetch_limit).await;
            hits.retain(|h| !hidden.contains(&h.thread_id));
            hits.truncate(limit);

            let tids: Vec<String> = hits.iter().map(|h| h.thread_id.clone()).collect();
            let names = resolve_thread_names_batch(tids).await;

            let items: Vec<Value> = hits
                .iter()
                .map(|h| {
                    json!({
                        "thread_id": h.thread_id,
                        "thread_name": names.get(&h.thread_id).cloned().unwrap_or_default(),
                        "msg_id": h.msg_id,
                        "cli_id": h.cli_id,
                        "sender": h.sender,
                        "mine": h.mine,
                        "text": h.text,
                        "ts": h.ts,
                        "time_utc": format_ts_iso(h.ts),
                    })
                })
                .collect();

            Ok(json!({
                "query": query,
                "count": items.len(),
                "hits": items,
            }))
        }

        "list_friends" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let query = arg_str(args, "query").to_ascii_lowercase();
            let refresh = arg_bool(args, "refresh", false);
            let limit = arg_usize(args, "limit", 50, 1, 200);

            let mut friends = match api::friends_list_refresh(refresh).await {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            if !query.is_empty() {
                friends.retain(|f| {
                    f.name.to_ascii_lowercase().contains(&query)
                        || f.zalo_name.to_ascii_lowercase().contains(&query)
                        || f.uid.to_ascii_lowercase().contains(&query)
                });
            }
            let total_matched = friends.len();
            friends.truncate(limit);
            let items: Vec<Value> = friends
                .iter()
                .map(|f| {
                    json!({
                        "uid": f.uid,
                        "name": f.name,
                        "zalo_name": f.zalo_name,
                        "online": f.online,
                        "status": f.status,
                        "sdob": f.sdob,
                        "gender": f.gender,
                    })
                })
                .collect();
            Ok(json!({
                "total_matched": total_matched,
                "returned": items.len(),
                "friends": items,
            }))
        }

        "get_user_profile" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let uid = arg_str(args, "uid");
            if uid.is_empty() {
                return tool_err("Thiếu tham số `uid`.");
            }
            match api::user_profile(uid).await {
                Ok(u) => Ok(json!({
                    "uid": u.uid,
                    "name": u.name,
                    "zalo_name": u.zalo_name,
                    "status": u.status,
                    "sdob": u.sdob,
                    "phone": u.phone,
                    "gender": u.gender,
                    "is_friend": u.is_friend,
                    "online": u.online,
                    "oa": u.oa,
                })),
                Err(e) => Err(e),
            }
        }

        "get_group_info" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let include_members = arg_bool(args, "include_members", true);
            let g = api::group_info(tid).await;
            let members: Vec<Value> = if include_members {
                g.members
                    .iter()
                    .map(|m| {
                        json!({
                            "uid": m.uid,
                            "name": m.name,
                            "admin": m.admin,
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            Ok(json!({
                "id": g.id,
                "name": g.name,
                "total": g.total,
                "creator_id": g.creator_id,
                "admin_ids": g.admin_ids,
                "members": members,
            }))
        }

        "get_thread_media" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let limit = arg_usize(args, "limit", 20, 1, 50);
            let m = api::media(tid).await;
            let photos: Vec<Value> = m
                .photos
                .iter()
                .take(limit)
                .map(|p| {
                    json!({
                        "kind": p.kind,
                        "url": p.url,
                        "href": p.href,
                        "ts": p.ts,
                        "time_utc": format_ts_iso(p.ts),
                        "msg_id": p.msg_id,
                    })
                })
                .collect();
            let files: Vec<Value> = m
                .files
                .iter()
                .take(limit)
                .map(|f| {
                    json!({
                        "title": f.title,
                        "ext": f.ext,
                        "size": f.size,
                        "href": f.href,
                        "local_path": f.local_path,
                        "ts": f.ts,
                        "time_utc": format_ts_iso(f.ts),
                        "msg_id": f.msg_id,
                    })
                })
                .collect();
            let links: Vec<Value> = m
                .links
                .iter()
                .take(limit)
                .map(|l| {
                    json!({
                        "url": l.url,
                        "title": l.title,
                        "host": l.host,
                        "ts": l.ts,
                        "time_utc": format_ts_iso(l.ts),
                        "msg_id": l.msg_id,
                    })
                })
                .collect();
            Ok(json!({
                "thread_id": tid,
                "photos": photos,
                "files": files,
                "links": links,
            }))
        }

        "get_pinned_messages" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let list = api::pinned(tid).await;
            let items: Vec<Value> = list
                .iter()
                .map(|p| {
                    json!({
                        "id": p.id,
                        "msg_id": p.msg_id,
                        "cli_id": p.cli_id,
                        "title": p.title,
                        "sender": p.sender,
                        "ts": p.ts,
                        "time_utc": format_ts_iso(p.ts),
                    })
                })
                .collect();
            Ok(json!({
                "thread_id": tid,
                "count": items.len(),
                "pinned": items,
            }))
        }

        "list_reminders" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let list = api::reminders(tid).await;
            let items: Vec<Value> = list
                .iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "title": r.title,
                        "emoji": r.emoji,
                        "ts": r.ts,
                        "time_utc": format_ts_iso(r.ts),
                    })
                })
                .collect();
            Ok(json!({
                "thread_id": tid,
                "count": items.len(),
                "reminders": items,
            }))
        }

        "list_todos" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            match api::todo_list().await {
                Ok(list) => {
                    let items: Vec<Value> = list
                        .iter()
                        .map(|t| {
                            json!({
                                "id": t.id,
                                "content": t.content,
                                "done": t.done,
                                "due_ms": t.due_ms,
                                "due_utc": format_ts_iso(t.due_ms),
                                "created_ms": t.created_ms,
                                "created_utc": format_ts_iso(t.created_ms),
                            })
                        })
                        .collect();
                    Ok(json!({
                        "count": items.len(),
                        "todos": items,
                    }))
                }
                Err(e) => Err(e),
            }
        }

        "save_media" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let url = arg_str(args, "url");
            if url.is_empty() {
                return tool_err("Thiếu tham số `url`.");
            }
            if !url.starts_with("https://") && !url.starts_with("http://") {
                return tool_err("URL phải bắt đầu bằng http:// hoặc https://.");
            }
            let filename = {
                let f = arg_str(args, "filename");
                if f.is_empty() { "zalux-media" } else { f }
            };
            let tid = arg_str(args, "thread_id");
            let saved = if tid.is_empty() {
                api::save_media(url, filename).await
            } else {
                if let Err(e) = ensure_thread_accessible(tid).await {
                    return tool_err(e);
                }
                api::save_media_for_thread(tid, "", "", url, filename).await
            };
            saved.map(|path| json!({ "ok": true, "saved_path": path }))
        }

        "open_thread_in_app" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let _ = api::events_tx().send((
                "system-event".to_string(),
                json!({
                    "action": "open-thread",
                    "thread_id": tid,
                }),
            ));
            Ok(json!({ "ok": true, "thread_id": tid }))
        }

        "send_message" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            if let Err(e) = state.check_write_allowed() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let text = arg_str(args, "text");
            if text.is_empty() {
                return tool_err("Nội dung `text` không được để trống.");
            }
            if text.chars().count() > MAX_TEXT_CHARS {
                return tool_err(format!("Nội dung vượt quá giới hạn {MAX_TEXT_CHARS} ký tự."));
            }
            match api::send_text(tid, text).await {
                Ok((cli_id, msg_id)) => {
                    emit_refresh_thread(tid);
                    Ok(json!({
                        "ok": true,
                        "thread_id": tid,
                        "client_id": cli_id,
                        "msg_id": msg_id,
                    }))
                }
                Err(e) => Err(e),
            }
        }

        "send_file" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            if let Err(e) = state.check_write_allowed() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let path = arg_str(args, "path");
            if path.is_empty() {
                return tool_err("Thiếu tham số `path`.");
            }
            let is_regular = std::fs::metadata(path)
                .map(|m| m.is_file())
                .unwrap_or(false);
            if !is_regular {
                return tool_err(format!("Tệp không tồn tại hoặc không phải tệp thường: {path}"));
            }
            let caption = arg_str(args, "caption");
            let sent = if caption.is_empty() {
                api::send_file(tid, path).await
            } else {
                api::send_file_with_caption(tid, path, caption).await
            };
            match sent {
                Ok(()) => {
                    emit_refresh_thread(tid);
                    Ok(json!({
                        "ok": true,
                        "thread_id": tid,
                        "path": path,
                    }))
                }
                Err(e) => Err(e),
            }
        }

        "react_message" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            if let Err(e) = state.check_write_allowed() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let msg_id = arg_str(args, "msg_id");
            let cli_id = arg_str(args, "cli_id");
            let emoji = arg_str(args, "emoji");
            if msg_id.is_empty() || cli_id.is_empty() || emoji.is_empty() {
                return tool_err("Cần đủ `thread_id`, `msg_id`, `cli_id`, `emoji`.");
            }
            match api::react(tid, msg_id, cli_id, emoji).await {
                Ok(()) => {
                    emit_refresh_thread(tid);
                    Ok(json!({
                        "ok": true,
                        "thread_id": tid,
                        "msg_id": msg_id,
                        "emoji": emoji,
                    }))
                }
                Err(e) => Err(e),
            }
        }

        "mark_seen" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            if let Err(e) = state.check_write_allowed() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            match api::mark_seen(tid).await {
                Ok(()) => {
                    api::clear_unread_local(tid).await;
                    emit_refresh_thread(tid);
                    Ok(json!({ "ok": true, "thread_id": tid }))
                }
                Err(e) => Err(e),
            }
        }

        "create_reminder" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            if let Err(e) = state.check_write_allowed() {
                return tool_err(e);
            }
            let tid = arg_str(args, "thread_id");
            if let Err(e) = ensure_thread_accessible(tid).await {
                return tool_err(e);
            }
            let title = arg_str(args, "title");
            if title.is_empty() {
                return tool_err("Thiếu tham số `title`.");
            }
            let start_ms = arg_i64(args, "start_ms", 0);
            api::reminder_create_at(tid, title, start_ms)
                .await
                .map(|()| {
                    json!({
                        "ok": true,
                        "thread_id": tid,
                        "title": title,
                        "start_ms": start_ms,
                    })
                })
        }

        "create_todo" => {
            if let Err(e) = require_logged_in() {
                return tool_err(e);
            }
            if let Err(e) = state.check_write_allowed() {
                return tool_err(e);
            }
            let content = arg_str(args, "content");
            if content.is_empty() {
                return tool_err("Thiếu tham số `content`.");
            }
            let due_ms = arg_i64(args, "due_ms", 0);
            let tid_raw = arg_str(args, "thread_id");
            let tid_opt = if tid_raw.is_empty() {
                None
            } else {
                if let Err(e) = ensure_thread_accessible(tid_raw).await {
                    return tool_err(e);
                }
                Some(tid_raw)
            };
            let assignees: Vec<String> = args
                .get("assignees")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::trim))
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            api::todo_create(content, &assignees, due_ms, tid_opt)
                .await
                .map(|()| {
                    json!({
                        "ok": true,
                        "content": content,
                        "due_ms": due_ms,
                    })
                })
        }

        other => Err(format!("Không tồn tại công cụ MCP `{other}`.")),
    };

    match result {
        Ok(val) => tool_ok(val),
        Err(err) => tool_err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation_accepts_only_loopback() {
        assert!(is_allowed_local_host("127.0.0.1"));
        assert!(is_allowed_local_host("127.0.0.1:47891"));
        assert!(is_allowed_local_host("localhost:47891"));
        assert!(is_allowed_local_host("LOCALHOST:8080"));
        assert!(is_allowed_local_host("[::1]:47891"));
        assert!(!is_allowed_local_host("evil.com"));
        assert!(!is_allowed_local_host("127.0.0.1.evil.com:47891"));
        assert!(!is_allowed_local_host("localhost.evil.com"));
        assert!(!is_allowed_local_host("192.168.1.5:47891"));
    }

    #[test]
    fn bearer_auth_checks_scheme_and_constant_time_token() {
        let mut h = HashMap::new();
        h.insert(
            "authorization".to_string(),
            "Bearer secret-token-123456".to_string(),
        );
        assert!(verify_bearer_auth(&h, "secret-token-123456"));
        assert!(!verify_bearer_auth(&h, "secret-token-123457"));
        assert!(!verify_bearer_auth(&h, "short"));

        let mut h_lower = HashMap::new();
        h_lower.insert(
            "authorization".to_string(),
            "bearer secret-token-123456".to_string(),
        );
        assert!(verify_bearer_auth(&h_lower, "secret-token-123456"));

        let empty = HashMap::new();
        assert!(!verify_bearer_auth(&empty, "secret-token-123456"));
    }

    #[test]
    fn chunked_body_decoder_handles_multi_chunk_and_extensions() {
        let raw = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_complete(raw).unwrap().unwrap();
        assert_eq!(decoded, b"hello world");

        let partial = b"5\r\nhel";
        assert_eq!(decode_chunked_complete(partial).unwrap(), None);
    }

    #[test]
    fn parse_headers_extracts_method_path_and_lowercased_headers() {
        let raw = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:47891\r\nAuthorization: Bearer abcdef1234567890\r\nContent-Length: 2";
        let (method, path, headers) = parse_headers_block(raw).unwrap();
        assert_eq!(method, "POST");
        assert_eq!(path, "/mcp");
        assert_eq!(headers.get("host").map(String::as_str), Some("127.0.0.1:47891"));
        assert_eq!(headers.get("content-length").map(String::as_str), Some("2"));
    }

    #[test]
    fn read_only_tool_list_hides_write_tools() {
        let ro = tool_definitions(false);
        let rw = tool_definitions(true);
        let names = |v: &[Value]| -> Vec<String> {
            v.iter()
                .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        };
        let ro_names = names(&ro);
        let rw_names = names(&rw);
        assert!(ro_names.contains(&"list_threads".to_string()));
        assert!(ro_names.contains(&"search_messages".to_string()));
        assert!(!ro_names.contains(&"send_message".to_string()));
        assert!(rw_names.contains(&"send_message".to_string()));
        assert!(rw_names.contains(&"send_file".to_string()));
    }

    #[test]
    fn rpc_initialize_ping_and_notification_behave_per_mcp_spec() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let state = McpState::new(McpBridgeConfig {
                enabled: true,
                port: DEFAULT_MCP_PORT,
                token: "0123456789abcdef".into(),
                allow_write: false,
            });
            let mut sid = None;

            let init_req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            });
            let init_res = handle_rpc_message(&state, &init_req, &mut sid)
                .await
                .unwrap();
            assert!(sid.is_some());
            assert_eq!(init_res["result"]["protocolVersion"], "2025-03-26");
            assert_eq!(init_res["result"]["serverInfo"]["name"], "zalux-mcp");

            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            });
            assert!(handle_rpc_message(&state, &notif, &mut sid).await.is_none());

            let ping_req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            });
            let ping_res = handle_rpc_message(&state, &ping_req, &mut sid)
                .await
                .unwrap();
            assert_eq!(ping_res["id"], 2);
            assert_eq!(ping_res["result"], json!({}));

            let tools_req = json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list"
            });
            let tools_res = handle_rpc_message(&state, &tools_req, &mut sid)
                .await
                .unwrap();
            assert!(tools_res["result"]["tools"].as_array().unwrap().len() >= 10);
        });
    }

    #[test]
    fn format_ts_iso_formats_epoch_ms_cleanly() {
        assert_eq!(format_ts_iso(0), "");
        assert_eq!(format_ts_iso(1_700_000_000_000), "2023-11-14T22:13:20Z");
    }
}
