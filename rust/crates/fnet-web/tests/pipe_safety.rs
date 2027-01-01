//! Pipe-safety contract tests for the MCP stdio loop.

mod common;

use std::io::{self, Cursor, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::*;
use fnet_web::mcp::{serve_stdio_io, McpServer};
use serde_json::Value;

fn server(state: &fnet_web::AppState) -> McpServer {
    McpServer::new(
        Arc::new(state.config.lock().clone()),
        state.toolbox.clone(),
        state.jobs.clone(),
        String::new(),
        None,
    )
}

#[test]
fn mcp_stdio_io_writes_only_jsonrpc_frames() {
    let (_dir, state) = test_state();
    let mut server = server(&state);
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n",
        "{oops\n"
    );
    let mut output = Vec::new();
    let code = serve_stdio_io(&mut server, Cursor::new(input), &mut output);
    assert_eq!(code, 0);
    let text = String::from_utf8(output).expect("stdout must be UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    for line in &lines {
        let value: Value = serde_json::from_str(line).expect("stdout line must be JSON-RPC");
        assert_eq!(value["jsonrpc"], "2.0");
        assert!(!line.contains("[fnet-mcp]"), "logs must not reach stdout: {line}");
    }
    let first: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["id"], 1);
    assert_eq!(first["result"]["serverInfo"]["name"], "fnet");
    let second: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(second["id"], 2);
    assert_eq!(second["result"], serde_json::json!({}));
    let third: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(third["error"]["code"], -32700);
}

struct FailingWriter {
    kind: io::ErrorKind,
    writes: Arc<AtomicUsize>,
}

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::new(self.kind, "write failed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn mcp_stdio_io_stops_quietly_when_stdout_fails() {
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
    );
    for kind in [
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::PermissionDenied,
    ] {
        let (_dir, state) = test_state();
        let mut server = server(&state);
        let writes = Arc::new(AtomicUsize::new(0));
        let writer = FailingWriter {
            kind,
            writes: writes.clone(),
        };
        let code = serve_stdio_io(&mut server, Cursor::new(input), writer);
        assert_eq!(code, 0, "{kind:?} must end the loop cleanly");
        assert_eq!(
            writes.load(Ordering::SeqCst),
            1,
            "{kind:?} should stop after the first failed response"
        );
    }
}

#[cfg(unix)]
#[test]
fn mcp_stdio_io_survives_closed_socket_stdout() {
    use std::os::unix::net::UnixStream;

    let (_dir, state) = test_state();
    let mut server = server(&state);
    let (reader, writer) = UnixStream::pair().expect("unix socket pair");
    drop(reader);
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    let code = serve_stdio_io(&mut server, Cursor::new(input), writer);
    assert_eq!(code, 0);
}
