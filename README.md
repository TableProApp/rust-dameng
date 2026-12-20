# dameng

A blocking Rust client for the DM8 (Dameng) wire protocol, as TablePro links it. This is the
`tablepro` branch of a fork of [rarnu/rust-dameng](https://github.com/rarnu/rust-dameng); the wire
layouts follow DM's own JDBC driver and are pinned by the tests in each crate.

- `dameng-types`: charsets, temporal and number encodings, intervals.
- `dameng-protocol`: frames, STARTUP and LOGIN (DH key exchange and DES-CFB login encryption),
  EXEC_DIRECT, PREPARE and PUT_DATA2 for LOB binds, FETCH, GET_LOB_DATA, reply parsing.
- `dameng`: `Client`, one session over one statement handle.

```rust
use dameng::{Client, ConnectOptions, MessageLanguage, Param, TlsMode};
use std::time::Duration;

let mut client = Client::connect(ConnectOptions {
    host: "127.0.0.1".into(),
    port: 5236,
    user: "SYSDBA".into(),
    password: "...".into(),
    connect_timeout: Duration::from_secs(10),
    language: MessageLanguage::English,
    session_time_zone_minutes: 0,
    tls_mode: TlsMode::Preferred,
    tls: None,
    app_name: "example".into(),
})?;
let outcome = client.execute("SELECT ? FROM DUAL", &[Param::Text("x".into())], 0, None, 0)?;
client.close();
```

- TLS is the caller's: pass a `TlsConnector`. The server's STARTUP reply decides whether TLS is
  used; `TlsMode` decides which answers are accepted.
- `Client::canceller()` stops the statement in flight from another thread. The client runs
  `SP_CANCEL_SESSION_OPERATION` from a second session, which needs the DBA role; without it the
  connection is closed instead.

Tests: `cargo +1.91.1 test -p dameng -p dameng-protocol -p dameng-types`.
