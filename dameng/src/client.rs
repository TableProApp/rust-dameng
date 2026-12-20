//! One DM8 session over one statement handle, as DM's JDBC driver runs a statement: typed binds
//! in EXEC_DIRECT, LOB binds through PREPARE and PUT_DATA2, rows paged with FETCH, LOBs read
//! with GET_LOB_DATA, and a cancel sent from a second session.

use crate::cell::{self, Cell, Column};
use crate::error::{self, Error, TlsRefusal};
use crate::io::Io;
use crate::options::{ConnectOptions, MessageLanguage, TlsMode};
use crate::param::{self, Bound, Param};
use crate::transport::{TlsFailure, Transport};
use dameng_protocol::crypto::{encrypt_field, KeyExchange};
use dameng_protocol::exec::{self, BindValue, ExecOptions, ParamType};
use dameng_protocol::lob::{self, LobCursor, LobLayout, LobReadRequest};
use dameng_protocol::reply::{self, ColumnDesc, ExecReply, Layout};
use dameng_protocol::startup::{self, ServerTls};
use dameng_protocol::{fetch, login, Reply, Request};
use dameng_types::{
    decode_from_server, encode_to_server, encode_to_server_chunks, wire, ServerEncoding,
};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long one read waits before the cancel flag and the deadlines are looked at again.
const TICK: Duration = Duration::from_millis(200);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// A cancel lands in 2-4 s (measured); after this the connection is closed instead.
const CANCEL_GRACE: Duration = Duration::from_secs(10);
/// The server checks its timeout coarsely: 1 s fired at 5 s (measured).
const TIMEOUT_GRACE: Duration = Duration::from_secs(10);
/// Bound on one request that is not the statement itself: a PUT_DATA2 chunk, a LOB read.
const STEP_LIMIT: Duration = Duration::from_secs(60);
const SIDE_SESSION_LIMIT: Duration = Duration::from_secs(10);
const CLOSE_LIMIT: Duration = Duration::from_secs(2);
// A LOB is read whole into memory, so a larger one is refused rather than allocated.
const LOB_LIMIT: usize = 64 * 1024 * 1024;
const ZONE_MINUTES: std::ops::RangeInclusive<i16> = -779..=840;

type RowSink<'a> = dyn FnMut(&[Column], Vec<Cell>) -> bool + 'a;
pub type BatchSink<'a> = dyn FnMut(&[Column], &[Vec<Cell>]) -> bool + 'a;

/// Stops the statement in flight. Safe from any thread; it only sets a flag.
///
/// The flag stays set until `reset`: a statement or a commit that finds it set before it is sent
/// is refused, so a cancel arriving while the caller prepares a call is not lost. The caller resets
/// it when it starts the work a later cancel belongs to.
#[derive(Clone)]
pub struct Canceller(Arc<AtomicBool>);

impl Canceller {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn reset(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Cell>>,
    /// The update count, or the rows a query delivered.
    pub rows_affected: u64,
    pub truncated: bool,
    /// The positive code of a statement that succeeded with a warning.
    pub warning_code: i32,
    /// PRINT and DBMS_OUTPUT lines.
    pub output: Vec<String>,
    pub elapsed: Duration,
    pub has_result_set: bool,
}

struct Session {
    encoding: ServerEncoding,
    message_version: u16,
    new_lob: bool,
    long_lob: bool,
    db_time_zone: i16,
    session_time_zone: i16,
    buffer_prefetch_kb: i32,
    session_id: i64,
    base_column_names: bool,
}

enum OnCancel {
    Ignore,
    AskServer,
    Disconnect,
}

struct Wait {
    deadline: Option<Instant>,
    on_cancel: OnCancel,
}

pub struct Client {
    io: Io,
    options: Arc<ConnectOptions>,
    session: Session,
    statement: i32,
    autocommit: bool,
    cancel: Arc<AtomicBool>,
    /// The user lacks the DBA role SP_CANCEL_SESSION_OPERATION needs, so a cancel closes the
    /// connection instead of opening a second session that will be refused again.
    side_cancel_refused: bool,
}

// An EUC-KR server writes its Chinese message templates in GB18030 and the names it quotes in
// [brackets] in EUC-KR (measured). DM's JDBC driver (y.N()) decodes the whole text as GB18030,
// which garbles the name. Every other server writes the whole message in its own charset.
fn error_text(bytes: &[u8], encoding: ServerEncoding, language: MessageLanguage) -> String {
    if encoding != ServerEncoding::EucKr || language != MessageLanguage::Chinese {
        return decode_from_server(encoding, bytes);
    }
    let mut out = String::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'[' {
            out.push_str(&decode_from_server(
                ServerEncoding::Gb18030,
                &bytes[start..=index],
            ));
            let name_start = index + 1;
            let name_end = bytes[name_start..]
                .iter()
                .position(|b| *b == b']')
                .map_or(bytes.len(), |end| name_start + end);
            out.push_str(&decode_from_server(
                ServerEncoding::EucKr,
                &bytes[name_start..name_end],
            ));
            start = name_end;
            index = name_end;
            continue;
        }
        index += match byte {
            0x81..=0xFE
                if bytes
                    .get(index + 1)
                    .is_some_and(|b| (0x30..=0x39).contains(b)) =>
            {
                4
            }
            0x81..=0xFE => 2,
            _ => 1,
        };
    }
    out.push_str(&decode_from_server(
        ServerEncoding::Gb18030,
        &bytes[start.min(bytes.len())..],
    ));
    out
}

fn server_error(reply: &Reply, encoding: ServerEncoding, language: MessageLanguage) -> Error {
    let text = reply::error_message(&reply.body);
    Error::server(reply.code(), error_text(&text, encoding, language))
}

fn connect_tcp(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, Error> {
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| Error::client(format!("Cannot resolve {host}: {error}")))?;
    let mut last = None;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(Error::client(match last {
        Some(error) => format!("Cannot connect to {host}:{port}: {error}"),
        None => format!("Cannot connect to {host}:{port}: the connect timeout passed"),
    }))
}

fn login_time_left(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(Error::lost(
            "The server did not answer within the connect timeout.",
        ))
    } else {
        Ok(left)
    }
}

/// One request and its reply within `deadline`, for the login exchange.
fn exchange(
    io: &mut Io,
    socket: &TcpStream,
    request: &Request,
    deadline: Instant,
) -> Result<Reply, Error> {
    let left = login_time_left(deadline).inspect_err(|_| io.kill())?;
    socket
        .set_write_timeout(Some(left))
        .map_err(|error| Error::client(format!("Setting the write timeout failed: {error}")))?;
    io.send(request)?;
    loop {
        let left = login_time_left(deadline).inspect_err(|_| io.kill())?;
        if let Some(reply) = io.poll(left.min(TICK))? {
            return Ok(reply);
        }
    }
}

// The error names the charset only, so no character of the password reaches a log.
fn encode_password(password: &str, encoding: ServerEncoding) -> Result<Vec<u8>, Error> {
    encode_to_server(encoding, password).map_err(|_| {
        Error::client(format!(
            "The password has a character this database's {} character set cannot hold.",
            encoding.name()
        ))
    })
}

fn protocol(io: &mut Io, error: dameng_protocol::Error) -> Error {
    io.kill();
    Error::lost(error.to_string())
}

fn tls_failure(failure: TlsFailure) -> Error {
    match failure {
        TlsFailure::Certificate(reason) => Error::tls(
            TlsRefusal::Certificate,
            format!("The server's certificate was not accepted: {reason}"),
        ),
        TlsFailure::Handshake(reason) => {
            Error::client(format!("The TLS handshake failed: {reason}"))
        }
    }
}

fn negotiate_tls(
    options: &ConnectOptions,
    server: ServerTls,
    stream: TcpStream,
    deadline: Instant,
) -> Result<Box<dyn Transport>, Error> {
    let mode = options.tls_mode;
    let connector = || {
        options
            .tls
            .clone()
            .ok_or_else(|| Error::client("The server uses TLS, and no TLS layer was supplied."))
    };
    let bound_handshake = |stream: &TcpStream| {
        let left = login_time_left(deadline)?;
        stream
            .set_read_timeout(Some(left))
            .and_then(|()| stream.set_write_timeout(Some(left)))
            .map_err(|error| Error::client(format!("Setting the socket timeouts failed: {error}")))
    };
    match server {
        ServerTls::None if mode.needs_encrypted_session() => Err(Error::tls(
            TlsRefusal::ServerHasNoTls,
            "The server does not offer TLS (ENABLE_ENCRYPT=0), and this connection requires it.",
        )),
        ServerTls::None => Ok(Box::new(stream)),
        ServerTls::Session | ServerTls::HandshakeOnly if mode == TlsMode::Disabled => {
            Err(Error::tls(
                TlsRefusal::ServerRequiresTls,
                "The server requires TLS, and TLS is turned off for this connection.",
            ))
        }
        ServerTls::Session => {
            bound_handshake(&stream)?;
            connector()?
                .wrap(stream, &options.host)
                .map_err(tls_failure)
        }
        ServerTls::HandshakeOnly if mode == TlsMode::Preferred => {
            bound_handshake(&stream)?;
            connector()?
                .handshake_only(&stream, &options.host)
                .map_err(tls_failure)?;
            Ok(Box::new(stream))
        }
        ServerTls::HandshakeOnly => Err(Error::tls(
            TlsRefusal::AuthenticationOnly,
            "The server uses TLS only to log in (ENABLE_ENCRYPT=2) and sends the session in plaintext, and this connection requires an encrypted session.",
        )),
        ServerTls::Gmssl | ServerTls::Unknown(_) => Err(Error::tls(
            TlsRefusal::UnsupportedEncryption,
            "The server asks for GMSSL encryption, which this driver does not speak.",
        )),
    }
}

impl Client {
    pub fn connect(options: ConnectOptions) -> Result<Client, Error> {
        Client::connect_shared(Arc::new(options))
    }

    fn connect_shared(options: Arc<ConnectOptions>) -> Result<Client, Error> {
        if !ZONE_MINUTES.contains(&options.session_time_zone_minutes) {
            return Err(Error::client(format!(
                "The session time zone {} minutes is outside DM's range of -12:59 to +14:00.",
                options.session_time_zone_minutes
            )));
        }
        let deadline = Instant::now() + options.connect_timeout;
        let stream = connect_tcp(&options.host, options.port, deadline)?;
        let _ = stream.set_nodelay(true);
        // Reaches the socket's timeouts after TLS takes `stream` over.
        let socket = stream
            .try_clone()
            .map_err(|error| Error::client(format!("Cannot use the socket: {error}")))?;

        let mut random = [0u8; 64];
        getrandom::fill(&mut random)
            .map_err(|error| Error::client(format!("The system random source failed: {error}")))?;
        let key_exchange = KeyExchange::new(&random);

        // STARTUP runs in plaintext; TLS, when the server asks for it, starts on the same socket.
        let plain = stream
            .try_clone()
            .map_err(|error| Error::client(format!("Cannot use the socket: {error}")))?;
        let mut io = Io::new(Box::new(plain));
        let reply = exchange(
            &mut io,
            &socket,
            &startup::request(&key_exchange.public_key()),
            deadline,
        )?;
        if reply.code() < 0 {
            let encoding = ServerEncoding::from_code(startup::error_encoding(&reply))
                .unwrap_or(ServerEncoding::Gb18030);
            return Err(server_error(&reply, encoding, options.language));
        }
        let startup = startup::parse_reply(&reply).map_err(|error| protocol(&mut io, error))?;
        drop(io);
        let encoding = ServerEncoding::from_code(startup.encoding).ok_or_else(|| {
            Error::client(format!(
                "The server uses character set {}, which this driver does not know.",
                startup.encoding
            ))
        })?;
        if startup.requires_session_cipher() {
            return Err(Error::tls(
                TlsRefusal::UnsupportedEncryption,
                "The server encrypts every session with the cipher COMM_ENCRYPT_NAME names, which this driver does not speak.",
            ));
        }
        let transport = negotiate_tls(&options, startup.tls, stream, deadline)?;
        let mut io = Io::new(transport);

        let mut user = encode_to_server(encoding, &options.user)
            .map_err(|c| param::unencodable(c, encoding))?;
        let mut password = encode_password(&options.password, encoding)?;
        if let Some(server_key) = startup.login_encryption_key() {
            let key = key_exchange.session_key(server_key).ok_or_else(|| {
                io.kill();
                Error::client("The server sent an unusable login encryption key.")
            })?;
            user = encrypt_field(&key, &user);
            password = encrypt_field(&key, &password);
        }
        let login_request = login::request(&login::LoginRequest {
            user: &user,
            password: &password,
            isolation: login::READ_COMMITTED,
            language: options.language as i32,
            time_zone_minutes: options.session_time_zone_minutes,
            app_name: options.app_name.as_bytes(),
            os_name: std::env::consts::OS.as_bytes(),
            host_name: b"",
        });
        let reply = exchange(&mut io, &socket, &login_request, deadline)?;
        if reply.code() < 0 {
            io.kill();
            return Err(server_error(&reply, encoding, options.language));
        }
        let login = login::parse_reply(&reply).map_err(|error| protocol(&mut io, error))?;

        let reply = exchange(&mut io, &socket, &exec::allocate_statement(), deadline)?;
        if reply.code() < 0 {
            io.kill();
            return Err(server_error(&reply, encoding, options.language));
        }
        socket
            .set_write_timeout(Some(WRITE_TIMEOUT))
            .map_err(|error| Error::client(format!("Setting the write timeout failed: {error}")))?;
        let statement = reply.header.handle();
        let base_column_names = reply.header.u8(20) == 1;
        Ok(Client {
            io,
            session: Session {
                encoding,
                message_version: startup.message_version,
                new_lob: login.new_lob,
                long_lob: login.long_lob,
                db_time_zone: login.db_time_zone_minutes,
                session_time_zone: options.session_time_zone_minutes,
                buffer_prefetch_kb: login.buffer_prefetch_kb,
                session_id: login.session_id,
                base_column_names,
            },
            options,
            statement,
            autocommit: true,
            cancel: Arc::new(AtomicBool::new(false)),
            side_cancel_refused: false,
        })
    }

    pub fn canceller(&self) -> Canceller {
        Canceller(Arc::clone(&self.cancel))
    }

    pub fn is_open(&self) -> bool {
        !self.io.is_lost()
    }

    pub fn server_encoding(&self) -> ServerEncoding {
        self.session.encoding
    }

    pub fn session_id(&self) -> i64 {
        self.session.session_id
    }

    /// Runs one statement. `row_cap` above zero stops the server after that many rows and marks
    /// the outcome truncated when more existed. `byte_limit` stops the read at the row that takes
    /// the decoded values past that many bytes: the row is kept, the outcome is marked truncated,
    /// and no LOB of the next row is requested.
    pub fn execute(
        &mut self,
        sql: &str,
        params: &[Param],
        row_cap: usize,
        byte_limit: Option<usize>,
        timeout_seconds: u32,
    ) -> Result<Outcome, Error> {
        let started = Instant::now();
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut past_limit = false;
        let mut outcome = self.run(sql, params, row_cap, timeout_seconds, &mut |_, row| {
            bytes = bytes.saturating_add(byte_count(&row));
            rows.push(row);
            past_limit = byte_limit.is_some_and(|limit| bytes > limit);
            !past_limit
        })?;
        outcome.truncated |= past_limit;
        if outcome.has_result_set {
            outcome.rows_affected = rows.len() as u64;
        }
        outcome.rows = rows;
        outcome.elapsed = started.elapsed();
        Ok(outcome)
    }

    /// Runs one statement and hands its rows over `batch_rows` at a time, or fewer when the batch
    /// reaches `batch_bytes` in memory first; a row is never split. `on_batch` returns false to
    /// stop; the cursor is then closed and the session stays usable. A result set with no rows
    /// still gets one call, with its columns.
    pub fn stream(
        &mut self,
        sql: &str,
        params: &[Param],
        batch_rows: usize,
        batch_bytes: usize,
        timeout_seconds: u32,
        on_batch: &mut BatchSink<'_>,
    ) -> Result<Outcome, Error> {
        let started = Instant::now();
        let mut pending: Vec<Vec<Cell>> = Vec::new();
        let mut pending_bytes = 0usize;
        let mut delivered = 0u64;
        let mut calls = 0usize;
        let mut stopped = false;
        let mut outcome = self.run(sql, params, 0, timeout_seconds, &mut |columns, row| {
            // The cells themselves count too: a batch of wide rows full of NULLs takes memory.
            pending_bytes = pending_bytes
                .saturating_add(byte_count(&row))
                .saturating_add(size_of_val(row.as_slice()));
            pending.push(row);
            if pending.len() < batch_rows && pending_bytes < batch_bytes {
                return true;
            }
            delivered += pending.len() as u64;
            calls += 1;
            stopped = !on_batch(columns, &pending);
            pending.clear();
            pending_bytes = 0;
            !stopped
        })?;
        if outcome.has_result_set && !stopped && (!pending.is_empty() || calls == 0) {
            delivered += pending.len() as u64;
            on_batch(&outcome.columns, &pending);
        }
        if outcome.has_result_set {
            outcome.rows_affected = delivered;
        }
        outcome.elapsed = started.elapsed();
        Ok(outcome)
    }

    pub fn begin(&mut self) -> Result<(), Error> {
        self.ensure_open()?;
        self.autocommit = false;
        Ok(())
    }

    pub fn commit(&mut self) -> Result<(), Error> {
        self.end_transaction(exec::commit())
    }

    pub fn rollback(&mut self) -> Result<(), Error> {
        self.end_transaction(exec::rollback())
    }

    /// DM's JDBC isValid: a trivial query on the session's statement handle. No FROM: an unqualified DUAL resolves
    /// through the session's schema, where an object of that name could answer instead.
    pub fn ping(&mut self) -> Result<(), Error> {
        let limit = self.options.connect_timeout;
        self.simple_statement("SELECT 1", limit)
    }

    /// Frees the statement handle, waiting briefly for the answer, then closes the socket.
    pub fn close(mut self) {
        if self.is_open() && self.io.send(&exec::free_statement(self.statement)).is_ok() {
            let deadline = Instant::now() + CLOSE_LIMIT;
            while Instant::now() < deadline {
                match self.io.poll(TICK) {
                    Ok(None) => continue,
                    _ => break,
                }
            }
        }
        self.io.kill();
    }

    fn ensure_open(&self) -> Result<(), Error> {
        if self.io.is_lost() {
            Err(Error::lost("The connection is closed."))
        } else {
            Ok(())
        }
    }

    fn layout(&self) -> Layout {
        Layout {
            message_version: self.session.message_version,
            base_column_names: self.session.base_column_names,
        }
    }

    fn lob_layout(&self) -> LobLayout {
        LobLayout {
            message_version: self.session.message_version,
            new_lob: self.session.new_lob,
            long_lob: self.session.long_lob,
        }
    }

    fn cancel_requested(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn statement_wait(&self, timeout: Option<Duration>) -> Wait {
        Wait {
            deadline: timeout.map(|limit| Instant::now() + limit),
            on_cancel: OnCancel::AskServer,
        }
    }

    fn step_wait(&self, timeout: Option<Duration>) -> Wait {
        Wait {
            deadline: Some(Instant::now() + timeout.unwrap_or(STEP_LIMIT).max(STEP_LIMIT)),
            on_cancel: OnCancel::Ignore,
        }
    }

    fn protocol(&mut self, error: dameng_protocol::Error) -> Error {
        protocol(&mut self.io, error)
    }

    fn check(&self, reply: Reply) -> Result<Reply, Error> {
        if reply.code() < 0 {
            Err(server_error(
                &reply,
                self.session.encoding,
                self.options.language,
            ))
        } else {
            Ok(reply)
        }
    }

    fn round_trip(&mut self, request: &Request, wait: Wait) -> Result<Reply, Error> {
        self.io.send(request)?;
        let mut cancel_deadline: Option<Instant> = None;
        loop {
            if let Some(reply) = self.io.poll(TICK)? {
                return Ok(reply);
            }
            if cancel_deadline.is_none() && self.cancel_requested() {
                match wait.on_cancel {
                    OnCancel::Ignore => {}
                    OnCancel::Disconnect => {
                        self.io.kill();
                        return Err(Error::cancelled_lost(
                            "Stopping the request closed the connection.",
                        ));
                    }
                    OnCancel::AskServer => match self.side_cancel() {
                        Ok(()) => cancel_deadline = Some(Instant::now() + CANCEL_GRACE),
                        Err(reason) => {
                            self.io.kill();
                            return Err(Error::cancelled_lost(format!(
                                "Stopping the statement closed the connection: {reason}"
                            )));
                        }
                    },
                }
            }
            let now = Instant::now();
            if cancel_deadline.is_some_and(|deadline| now >= deadline) {
                self.io.kill();
                return Err(Error::cancelled_lost(format!(
                    "The server did not stop the statement within {} s, so the connection was closed.",
                    CANCEL_GRACE.as_secs()
                )));
            }
            if wait.deadline.is_some_and(|deadline| now >= deadline) {
                self.io.kill();
                return Err(Error {
                    timed_out: true,
                    ..Error::lost(
                        "The server did not end the statement within its timeout, so the connection was closed.",
                    )
                });
            }
        }
    }

    /// Runs SP_CANCEL_SESSION_OPERATION for this session from a second one, as DM's JDBC
    /// driver's Statement.cancel does.
    fn side_cancel(&mut self) -> Result<(), String> {
        const REFUSED: &str = "cancelling a statement needs the DBA role.";
        if self.side_cancel_refused {
            return Err(REFUSED.into());
        }
        let mut options = (*self.options).clone();
        options.connect_timeout = options.connect_timeout.min(SIDE_SESSION_LIMIT);
        let mut side = Client::connect_shared(Arc::new(options))
            .map_err(|error| format!("the cancel session could not log in: {error}"))?;
        let sql = format!("SP_CANCEL_SESSION_OPERATION({})", self.session.session_id);
        let result = side.simple_statement(&sql, SIDE_SESSION_LIMIT);
        side.io.kill();
        match result {
            Ok(()) => Ok(()),
            Err(error) if error.code == error::NO_EXECUTE_PRIVILEGE => {
                self.side_cancel_refused = true;
                Err(REFUSED.into())
            }
            Err(error) => Err(format!("the cancel request failed: {error}")),
        }
    }

    fn simple_statement(&mut self, sql: &str, limit: Duration) -> Result<(), Error> {
        self.ensure_open()?;
        let encoding = self.session.encoding;
        let sql = encode_to_server(encoding, sql).map_err(|c| param::unencodable(c, encoding))?;
        let options = ExecOptions {
            autocommit: self.autocommit,
            max_rows: i64::MAX,
            timeout_seconds: -1,
        };
        let request = exec::exec_direct(self.statement, &sql, &[], &[], options)
            .map_err(|error| self.protocol(error))?;
        let wait = Wait {
            deadline: Some(Instant::now() + limit),
            on_cancel: OnCancel::Ignore,
        };
        let reply = self.round_trip(&request, wait)?;
        self.check(reply).map(|_| ())
    }

    fn end_transaction(&mut self, request: Request) -> Result<(), Error> {
        self.ensure_open()?;
        self.refuse_if_cancelled()?;
        let wait = Wait {
            deadline: None,
            on_cancel: OnCancel::Disconnect,
        };
        let reply = self.round_trip(&request, wait)?;
        // Whether a refused COMMIT or ROLLBACK left the transaction open is not known, so the session is
        // closed, which rolls it back, rather than kept with autocommit in doubt.
        if let Err(mut error) = self.check(reply) {
            self.io.kill();
            error.connection_lost = true;
            return Err(error);
        }
        self.autocommit = true;
        Ok(())
    }

    fn refuse_if_cancelled(&self) -> Result<(), Error> {
        if self.cancel_requested() {
            Err(Error::cancelled(
                "The operation was cancelled before it was sent.",
            ))
        } else {
            Ok(())
        }
    }

    fn output_lines(&self, print: &[u8]) -> Vec<String> {
        if print.is_empty() {
            return Vec::new();
        }
        let text = decode_from_server(self.session.encoding, print);
        let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
        if lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines
    }

    fn run(
        &mut self,
        sql: &str,
        params: &[Param],
        row_cap: usize,
        timeout_seconds: u32,
        sink: &mut RowSink<'_>,
    ) -> Result<Outcome, Error> {
        self.ensure_open()?;
        self.refuse_if_cancelled()?;
        let encoding = self.session.encoding;
        let sql = encode_to_server(encoding, sql).map_err(|c| param::unencodable(c, encoding))?;
        if params.len() > usize::from(u16::MAX) {
            return Err(Error::client("A statement takes at most 65535 parameters."));
        }
        let max_rows = if row_cap > 0 {
            i64::try_from(row_cap)
                .unwrap_or(i64::MAX - 1)
                .saturating_add(1)
        } else {
            i64::MAX
        };
        let options = ExecOptions {
            autocommit: self.autocommit,
            max_rows,
            timeout_seconds: if timeout_seconds > 0 {
                i32::try_from(timeout_seconds).unwrap_or(i32::MAX)
            } else {
                -1
            },
        };
        let timeout = (timeout_seconds > 0)
            .then(|| Duration::from_secs(u64::from(timeout_seconds)) + TIMEOUT_GRACE);
        let (reply, described) = if params.is_empty() {
            (
                self.execute_direct(&sql, Vec::new(), options, timeout)?,
                Vec::new(),
            )
        } else {
            self.execute_prepared(&sql, params, options, timeout)?
        };
        let reply = self.check(reply)?;
        let parsed = reply::parse_exec(&reply, self.layout(), &described)
            .map_err(|error| self.protocol(error))?;

        let mut outcome = Outcome {
            warning_code: parsed.code.max(0),
            output: self.output_lines(&parsed.print),
            ..Outcome::default()
        };
        if let Some(minutes) = parsed.time_zone_minutes {
            self.session.session_time_zone = minutes;
        }
        if !parsed.has_result_set() {
            outcome.rows_affected = u64::try_from(parsed.update_count).unwrap_or(0);
            return Ok(outcome);
        }
        outcome.has_result_set = true;
        outcome.columns = parsed
            .columns
            .iter()
            .map(|desc| Column::from_desc(desc, encoding))
            .collect();
        let columns = outcome.columns.clone();
        let mut finished = parsed
            .row_total()
            .is_some_and(|total| parsed.rows.len() as i64 >= total);
        let mut result = self.drain(parsed, &columns, row_cap, timeout, &mut finished, sink);
        if !finished && self.is_open() {
            let closed = self.close_cursor();
            if let (Ok(_), Err(error)) = (&result, closed) {
                return Err(error);
            }
        }
        // A cleanup that cost the connection has to show on the error the caller gets.
        if let Err(error) = &mut result {
            error.connection_lost |= !self.is_open();
        }
        result.map(|truncated| Outcome {
            truncated,
            ..outcome
        })
    }

    fn execute_direct(
        &mut self,
        sql: &[u8],
        bound: Vec<Bound>,
        options: ExecOptions,
        timeout: Option<Duration>,
    ) -> Result<Reply, Error> {
        let (types, values): (Vec<ParamType>, Vec<BindValue>) =
            bound.into_iter().map(Bound::inline).unzip();
        let request = exec::exec_direct(self.statement, sql, &types, &values, options)
            .map_err(|error| self.protocol(error))?;
        self.refuse_if_cancelled()?;
        let wait = self.statement_wait(timeout);
        self.round_trip(&request, wait)
    }

    /// Every value is bound in the type PREPARE describes for its parameter, as DM's JDBC driver
    /// binds it. A long value goes as a CLOB or BLOB (`J2DB.isOffRow`) only when its parameter
    /// is one; otherwise it goes inline.
    fn execute_prepared(
        &mut self,
        sql: &[u8],
        params: &[Param],
        options: ExecOptions,
        timeout: Option<Duration>,
    ) -> Result<(Reply, Vec<ColumnDesc>), Error> {
        let wait = self.step_wait(timeout);
        let reply = self.round_trip(&exec::prepare(self.statement, sql, options), wait)?;
        let reply = self.check(reply)?;
        let prepared =
            reply::parse_prepare(&reply, self.layout()).map_err(|error| self.protocol(error))?;
        let encoding = self.session.encoding;
        let threshold = exec::lob_threshold(self.session.message_version);
        let bound = params
            .iter()
            .enumerate()
            .map(|(index, param)| {
                let param = match prepared.params.get(index) {
                    Some(desc) => param::as_described(param, desc.wire_type, desc.scale),
                    None => param.clone(),
                };
                param::bind(&param, encoding, threshold)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut lobs = Vec::new();
        let mut inline = Vec::with_capacity(bound.len());
        for (index, bound) in bound.into_iter().enumerate() {
            let server_type = prepared.params.get(index).map(|param| param.wire_type);
            match bound {
                Bound::Long { text, bytes }
                    if matches!(server_type, Some(wire::CLOB | wire::BLOB)) =>
                {
                    let clob = server_type == Some(wire::CLOB);
                    let chunks = match &text {
                        Some(text) if clob => {
                            encode_to_server_chunks(encoding, text, exec::LOB_CHUNK)
                                .map_err(|c| param::unencodable(c, encoding))?
                        }
                        None if clob => param::clob_chunks(&bytes, encoding, exec::LOB_CHUNK)
                            .ok_or_else(|| {
                                Error::client(format!(
                                    "Parameter {} is a CLOB, and its bytes are not {} text.",
                                    index + 1,
                                    encoding.name()
                                ))
                            })?,
                        _ => bytes.chunks(exec::LOB_CHUNK).map(<[u8]>::to_vec).collect(),
                    };
                    let param_type = if clob {
                        ParamType::CLOB
                    } else {
                        ParamType::BLOB
                    };
                    inline.push((param_type, BindValue::Null));
                    lobs.push((index, chunks));
                }
                Bound::Long { bytes, .. } if bytes.len() > exec::INLINE_LIMIT => {
                    return Err(Error::client(format!(
                        "Parameter {} holds {} bytes. The server takes more than {} bytes only for a CLOB or BLOB parameter.",
                        index + 1,
                        bytes.len(),
                        exec::INLINE_LIMIT
                    )));
                }
                bound => inline.push(bound.inline()),
            }
        }
        if lobs.is_empty() {
            let bound = inline
                .into_iter()
                .map(|(param_type, value)| Bound::Inline(param_type, value))
                .collect();
            return Ok((
                self.execute_direct(sql, bound, options, timeout)?,
                Vec::new(),
            ));
        }
        if self.session.message_version < 10 {
            return Err(Error::client(
                "This server's protocol is older than DM 8.1.1, and this driver sends values past 16 KB to it only inline, up to 65280 bytes.",
            ));
        }
        let types: Vec<ParamType> = inline.iter().map(|(param_type, _)| *param_type).collect();
        let mut values: Vec<BindValue> = inline.into_iter().map(|(_, value)| value).collect();
        let wait = self.step_wait(timeout);
        let reply = self.round_trip(&exec::pre_exec(self.statement, &types), wait)?;
        let reply = self.check(reply)?;
        let described = reply::parse_prepare(&reply, self.layout())
            .map_err(|error| self.protocol(error))?
            .columns;
        let described = if described.is_empty() {
            prepared.columns
        } else {
            described
        };
        for (index, chunks) in lobs {
            let mut lob_ctl = exec::LOB_CTL_INITIAL;
            for chunk in chunks {
                if self.cancel_requested() {
                    return Err(Error {
                        cancelled: true,
                        ..Error::client("The statement was stopped before it ran.")
                    });
                }
                let request = exec::put_data2(self.statement, index as u16, &lob_ctl, &chunk);
                let wait = self.step_wait(timeout);
                let reply = self.round_trip(&request, wait)?;
                let reply = self.check(reply)?;
                lob_ctl = exec::lob_ctl(&reply).map_err(|error| self.protocol(error))?;
            }
            values[index] = BindValue::Lob(lob_ctl);
        }
        let request = exec::execute2(self.statement, &types, &values, options)
            .map_err(|error| self.protocol(error))?;
        self.refuse_if_cancelled()?;
        let wait = self.statement_wait(timeout);
        Ok((self.round_trip(&request, wait)?, described))
    }

    fn close_cursor(&mut self) -> Result<(), Error> {
        let wait = self.step_wait(None);
        let reply = self.round_trip(&exec::close_cursor(self.statement), wait)?;
        self.check(reply).map(|_| ())
    }

    /// Hands the first reply's rows and every FETCHed one to `sink` until the cursor ends, the row
    /// limit is reached or `sink` declines more. `finished` tells the caller whether the server's
    /// cursor is still open; the result, whether rows past `row_cap` were dropped.
    fn drain(
        &mut self,
        first: ExecReply,
        columns: &[Column],
        row_cap: usize,
        timeout: Option<Duration>,
        finished: &mut bool,
        sink: &mut RowSink<'_>,
    ) -> Result<bool, Error> {
        if let Some(desc) = first.columns.iter().find(|desc| desc.complex.is_some()) {
            return Err(Error::client(format!(
                "Column {} has the object type {}, which this driver cannot read. Select the object's attributes instead.",
                decode_from_server(self.session.encoding, &desc.name),
                decode_from_server(self.session.encoding, &desc.type_name)
            )));
        }
        let mut total = first.row_total();
        let mut held = first.rows.len() as i64;
        let descs = first.columns;
        let (rows, mut truncated) = cap_rows(first.rows, held, row_cap);
        if !self.hand_over(&descs, rows, columns, timeout, sink)? {
            return Ok(truncated);
        }
        loop {
            if *finished || truncated {
                return Ok(truncated);
            }
            if self.cancel_requested() {
                return Err(Error::cancelled("The statement was stopped."));
            }
            let request = fetch::request(self.statement, held, self.session.buffer_prefetch_kb);
            let wait = self.statement_wait(timeout);
            let reply = self.round_trip(&request, wait)?;
            if reply.code() == error::PAST_LAST_ROW {
                *finished = true;
                return Ok(truncated);
            }
            let reply = self.check(reply)?;
            let batch = fetch::parse(&reply, descs.len(), self.layout())
                .map_err(|error| self.protocol(error))?;
            if batch.rows.is_empty() {
                *finished = true;
                return Ok(truncated);
            }
            held += batch.rows.len() as i64;
            if batch.total.is_some() {
                total = batch.total;
            }
            *finished = total.is_some_and(|total| held >= total);
            let (rows, cut) = cap_rows(batch.rows, held, row_cap);
            truncated = cut;
            if !self.hand_over(&descs, rows, columns, timeout, sink)? {
                return Ok(truncated);
            }
        }
    }

    // A row at a time, so a `sink` that declines leaves the LOBs of the next row unread.
    fn hand_over(
        &mut self,
        descs: &[ColumnDesc],
        rows: Vec<reply::Row>,
        columns: &[Column],
        timeout: Option<Duration>,
        sink: &mut RowSink<'_>,
    ) -> Result<bool, Error> {
        let encoding = self.session.encoding;
        let shift =
            i32::from(self.session.session_time_zone) - i32::from(self.session.db_time_zone);
        for row in rows {
            let mut cells = Vec::with_capacity(descs.len());
            for (desc, raw) in descs.iter().zip(row) {
                cells.push(match raw {
                    None => Cell::Null,
                    Some(raw) if cell::is_lob(desc.wire_type) => {
                        self.read_lob(desc, raw, timeout)?
                    }
                    Some(raw) => cell::decode(desc, raw, encoding, shift),
                });
            }
            if !sink(columns, cells) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn read_lob(
        &mut self,
        desc: &ColumnDesc,
        raw: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Cell, Error> {
        let layout = self.lob_layout();
        let Ok(head) = lob::parse_head(&raw, layout) else {
            return Ok(Cell::Bytes(raw));
        };
        let clob = desc.wire_type == wire::CLOB;
        let encoding = self.session.encoding;
        let data = if head.in_row() {
            lob::in_row_data(&raw, &head).to_vec()
        } else {
            check_lob_size(head.byte_length as usize)?;
            let mut out = Vec::with_capacity(head.byte_length as usize);
            let mut cursor = LobCursor::start(&head);
            loop {
                if self.cancel_requested() {
                    return Err(Error::cancelled("The statement was stopped."));
                }
                let request = lob::read_request(&LobReadRequest {
                    handle: self.statement,
                    head: &head,
                    clob,
                    table_id: desc.lob_table_id,
                    column_id: desc.lob_column_id,
                    cursor,
                    length: if clob {
                        lob::CLOB_CHUNK_CHARS
                    } else {
                        lob::BLOB_CHUNK_BYTES
                    },
                    layout,
                });
                let wait = self.step_wait(timeout);
                let reply = self.round_trip(&request, wait)?;
                let reply = self.check(reply)?;
                let chunk =
                    lob::parse_read(&reply, layout).map_err(|error| self.protocol(error))?;
                cursor.file = chunk.cursor_file;
                cursor.page = chunk.cursor_page;
                cursor.total = chunk.total;
                cursor.offset += if clob {
                    i64::from(chunk.char_count.unwrap_or_else(|| {
                        decode_from_server(encoding, &chunk.data).chars().count() as u32
                    }))
                } else {
                    chunk.data.len() as i64
                };
                let empty = chunk.data.is_empty();
                check_lob_size(out.len().saturating_add(chunk.data.len()))?;
                out.extend_from_slice(&chunk.data);
                if chunk.over || empty {
                    break;
                }
            }
            out
        };
        Ok(if clob {
            Cell::Text(decode_from_server(encoding, &data))
        } else {
            Cell::Bytes(data)
        })
    }
}

// Rows past the cap only show that more exist, so they are dropped before their LOBs are read.
fn cap_rows(mut rows: Vec<reply::Row>, held: i64, row_cap: usize) -> (Vec<reply::Row>, bool) {
    let over = held.saturating_sub(i64::try_from(row_cap).unwrap_or(i64::MAX));
    if row_cap == 0 || over <= 0 {
        return (rows, false);
    }
    rows.truncate(
        rows.len()
            .saturating_sub(usize::try_from(over).unwrap_or(usize::MAX)),
    );
    (rows, true)
}

fn byte_count(row: &[Cell]) -> usize {
    row.iter().map(Cell::byte_count).sum()
}

fn check_lob_size(bytes: usize) -> Result<(), Error> {
    if bytes > LOB_LIMIT {
        Err(Error::client(format!(
            "A LOB holds more than {} MiB, the most this driver reads into memory.",
            LOB_LIMIT >> 20
        )))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -2106 from the EUC-KR server: the template in GB18030, the name in EUC-KR.
    #[test]
    fn euc_kr_chinese_errors_decode_the_name_in_euc_kr() {
        let mut bytes =
            dameng_types::encode_to_server(ServerEncoding::Gb18030, "无效的表或视图名[").unwrap();
        bytes.extend(dameng_types::encode_to_server(ServerEncoding::EucKr, "없는표").unwrap());
        bytes.push(b']');
        assert_eq!(
            error_text(&bytes, ServerEncoding::EucKr, MessageLanguage::Chinese),
            "无效的表或视图名[없는표]"
        );
        let english = dameng_types::encode_to_server(
            ServerEncoding::EucKr,
            "Invalid table or view name [없는표]",
        )
        .unwrap();
        assert_eq!(
            error_text(&english, ServerEncoding::EucKr, MessageLanguage::English),
            "Invalid table or view name [없는표]"
        );
        assert_eq!(
            error_text(
                "错误[名]".as_bytes(),
                ServerEncoding::Utf8,
                MessageLanguage::Chinese
            ),
            "错误[名]"
        );
    }

    // -2106 as DM 8.1 sent it from a UTF-8 server with Chinese messages.
    #[test]
    fn server_errors_keep_code_and_text() {
        let text = "第1 行附近出现错误: 无效的表或视图名[없는테이블]";
        let mut body = vec![0u8; 12];
        body.extend((text.len() as i32).to_le_bytes());
        body.extend(text.as_bytes());
        let mut header = [0u8; 64];
        header[10..14].copy_from_slice(&(-2106i32).to_le_bytes());
        let reply = Reply {
            header: dameng_protocol::Header(header),
            body,
        };
        let error = server_error(&reply, ServerEncoding::Utf8, MessageLanguage::Chinese);
        assert_eq!(error.code, -2106);
        assert_eq!(error.message, text);
        assert!(!error.cancelled && !error.timed_out && !error.connection_lost);
    }

    #[test]
    fn cancel_and_timeout_codes_set_their_flags() {
        let cancelled = Error::server(error::CANCELLED, "The operation is canceled");
        assert!(cancelled.cancelled && !cancelled.connection_lost);
        let timed_out = Error::server(error::TIMED_OUT, "");
        assert!(timed_out.timed_out && !timed_out.cancelled);
    }

    use dameng_protocol::cmd;
    use dameng_protocol::reply::UNFINISHED;
    use std::collections::VecDeque;
    use std::io::{self, Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    // Writing the `cancel_on` command sets the cancel flag, as a cancel during that request would.
    struct Server {
        replies: VecDeque<Vec<u8>>,
        sent: Arc<Mutex<Vec<u16>>>,
        cancel_on: Option<(u16, Arc<AtomicBool>)>,
    }

    impl Read for Server {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let Some(reply) = self.replies.pop_front() else {
                return Ok(0);
            };
            out[..reply.len()].copy_from_slice(&reply);
            Ok(reply.len())
        }
    }

    impl Write for Server {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let command = u16::from_le_bytes([data[4], data[5]]);
            self.sent.lock().unwrap().push(command);
            if let Some((on, cancel)) = &self.cancel_on {
                if *on == command {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Transport for Server {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn shutdown(&self) {}
    }

    fn scripted(replies: Vec<Vec<u8>>, cancel_on: Option<u16>) -> (Client, Arc<Mutex<Vec<u16>>>) {
        let cancel = Arc::new(AtomicBool::new(false));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let server = Server {
            replies: replies.into(),
            sent: Arc::clone(&sent),
            cancel_on: cancel_on.map(|command| (command, Arc::clone(&cancel))),
        };
        let client = Client {
            io: Io::new(Box::new(server)),
            options: Arc::new(ConnectOptions {
                host: "localhost".into(),
                port: 5236,
                user: "SYSDBA".into(),
                password: String::new(),
                connect_timeout: Duration::from_secs(1),
                language: MessageLanguage::English,
                session_time_zone_minutes: 0,
                tls_mode: TlsMode::Disabled,
                tls: None,
                app_name: String::new(),
            }),
            session: Session {
                encoding: ServerEncoding::Utf8,
                message_version: 10,
                new_lob: true,
                long_lob: false,
                db_time_zone: 0,
                session_time_zone: 0,
                buffer_prefetch_kb: 0,
                session_id: 1,
                base_column_names: false,
            },
            statement: 1,
            autocommit: true,
            cancel,
            side_cancel_refused: true,
        };
        (client, sent)
    }

    fn column(wire_type: i32) -> Vec<u8> {
        let lob = cell::is_lob(wire_type);
        let mut out = Vec::new();
        out.extend(wire_type.to_le_bytes());
        out.extend(0i32.to_le_bytes());
        out.extend(0i32.to_le_bytes());
        out.extend(1i32.to_le_bytes());
        out.extend(if lob { 2i16 } else { 0i16 }.to_le_bytes());
        out.extend([0; 6]);
        out.extend(1u16.to_le_bytes());
        out.extend([0; 6]);
        out.push(b'V');
        if lob {
            out.extend(1234i32.to_le_bytes());
            out.extend(1i16.to_le_bytes());
        }
        out
    }

    fn row(value: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 2 + 12 + 2];
        out.extend((value.len() as u16).to_le_bytes());
        out.extend(value);
        out
    }

    fn lob_head(storage: u8, length: u32, data: &[u8]) -> Vec<u8> {
        let mut raw = vec![storage];
        raw.extend(747i64.to_le_bytes());
        raw.extend(length.to_le_bytes());
        raw.extend([0; 8]);
        raw.extend(1234i32.to_le_bytes());
        raw.extend(1u16.to_le_bytes());
        raw.extend([0; 12 + 8]);
        raw.extend(data);
        raw
    }

    fn query_reply(wire_type: i32, update_count: i64, rows: &[Vec<u8>]) -> Vec<u8> {
        let mut body = column(wire_type);
        rows.iter().for_each(|value| body.extend(row(value)));
        Request::new(cmd::EXEC_DIRECT, 1)
            .i16(20, reply::sql_type::SELECT)
            .i16(22, 1)
            .i64(24, update_count)
            .i32(35, rows.len() as i32)
            .body(body)
            .encode()
    }

    fn fetch_reply(rows: &[Vec<u8>]) -> Vec<u8> {
        let body = rows.iter().flat_map(|value| row(value)).collect();
        Request::new(cmd::FETCH, 1)
            .i64(20, UNFINISHED)
            .i32(28, rows.len() as i32)
            .body(body)
            .encode()
    }

    fn lob_reply(over: bool, data: &[u8]) -> Vec<u8> {
        let mut chunk = vec![u8::from(over)];
        chunk.extend((data.len() as u32).to_le_bytes());
        chunk.extend([0; 2 + 4 + 4]);
        chunk.extend(data);
        Request::new(cmd::GET_LOB_DATA, 1).body(chunk).encode()
    }

    fn prepare_reply(param_type: i32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(param_type.to_le_bytes());
        body.extend([0; 28]);
        Request::new(cmd::PREPARE, 1)
            .i16(20, reply::sql_type::INSERT)
            .u16(22, 1)
            .body(body)
            .encode()
    }

    fn ok_reply(command: u16) -> Vec<u8> {
        Request::new(command, 1).encode()
    }

    fn sent(log: &Arc<Mutex<Vec<u16>>>) -> Vec<u16> {
        log.lock().unwrap().clone()
    }

    #[test]
    fn a_cancel_during_prepare_stops_the_statement_before_it_runs() {
        let (mut client, log) = scripted(vec![prepare_reply(wire::VARCHAR)], Some(cmd::PREPARE));
        let error = client
            .execute(
                "INSERT INTO T VALUES (?)",
                &[Param::Text("x".into())],
                0,
                None,
                0,
            )
            .unwrap_err();
        assert!(error.cancelled && !error.connection_lost);
        assert_eq!(sent(&log), vec![cmd::PREPARE]);
        assert!(client.is_open());
    }

    #[test]
    fn a_cancel_during_the_last_lob_chunk_stops_the_statement_before_it_runs() {
        let replies = vec![
            prepare_reply(wire::BLOB),
            ok_reply(cmd::PRE_EXEC),
            Request::new(cmd::PUT_DATA2, 1).body(vec![0; 21]).encode(),
        ];
        let (mut client, log) = scripted(replies, Some(cmd::PUT_DATA2));
        let error = client
            .execute(
                "INSERT INTO T VALUES (?)",
                &[Param::Bytes(vec![1; 20000])],
                0,
                None,
                0,
            )
            .unwrap_err();
        assert!(error.cancelled && !error.connection_lost);
        assert_eq!(
            sent(&log),
            vec![cmd::PREPARE, cmd::PRE_EXEC, cmd::PUT_DATA2]
        );
    }

    #[test]
    fn bytes_that_are_not_server_text_are_refused_for_a_clob() {
        let (mut client, log) = scripted(vec![prepare_reply(wire::CLOB)], None);
        let error = client
            .execute(
                "INSERT INTO T VALUES (?)",
                &[Param::Bytes(vec![0xFF; 20000])],
                0,
                None,
                0,
            )
            .unwrap_err();
        assert!(error.message.contains("CLOB") && !error.connection_lost);
        assert_eq!(sent(&log), vec![cmd::PREPARE]);
    }

    #[test]
    fn the_row_past_the_cap_is_not_decoded() {
        let rows = [lob_head(1, 2, b"ab"), lob_head(2, 10, b"")];
        let replies = vec![
            query_reply(wire::BLOB, UNFINISHED, &rows),
            ok_reply(cmd::STMT_CLOSE),
        ];
        let (mut client, log) = scripted(replies, None);
        let outcome = client.execute("SELECT V FROM T", &[], 1, None, 0).unwrap();
        assert_eq!(outcome.rows, vec![vec![Cell::Bytes(b"ab".to_vec())]]);
        assert!(outcome.truncated);
        assert_eq!(outcome.rows_affected, 1);
        assert_eq!(sent(&log), vec![cmd::EXEC_DIRECT, cmd::STMT_CLOSE]);
    }

    #[test]
    fn a_fetched_row_past_the_cap_marks_the_outcome_truncated() {
        let int = |value: i32| value.to_le_bytes().to_vec();
        let replies = vec![
            query_reply(wire::INT, UNFINISHED, &[int(1)]),
            fetch_reply(&[int(2), int(3)]),
            ok_reply(cmd::STMT_CLOSE),
        ];
        let (mut client, log) = scripted(replies, None);
        let outcome = client.execute("SELECT V FROM T", &[], 2, None, 0).unwrap();
        assert_eq!(outcome.rows.len(), 2);
        assert!(outcome.truncated);
        assert_eq!(
            sent(&log),
            vec![cmd::EXEC_DIRECT, cmd::FETCH, cmd::STMT_CLOSE]
        );

        let replies = vec![
            query_reply(wire::INT, UNFINISHED, &[int(1)]),
            fetch_reply(&[int(2)]),
            Request::new(cmd::FETCH, 1)
                .i32(10, error::PAST_LAST_ROW)
                .encode(),
        ];
        let (mut client, _) = scripted(replies, None);
        let outcome = client.execute("SELECT V FROM T", &[], 2, None, 0).unwrap();
        assert_eq!(outcome.rows.len(), 2);
        assert!(!outcome.truncated);
    }

    #[test]
    fn the_lob_of_the_row_past_the_byte_limit_is_not_read() {
        let rows = [
            lob_head(1, 2, b"ab"),
            lob_head(2, 3, b""),
            lob_head(2, 10, b""),
        ];
        let replies = vec![
            query_reply(wire::BLOB, UNFINISHED, &rows),
            lob_reply(true, b"cde"),
            ok_reply(cmd::STMT_CLOSE),
            query_reply(wire::INT, 1, &[7i32.to_le_bytes().to_vec()]),
        ];
        let (mut client, log) = scripted(replies, None);
        let outcome = client
            .execute("SELECT V FROM T", &[], 0, Some(4), 0)
            .unwrap();
        assert_eq!(
            outcome.rows,
            vec![
                vec![Cell::Bytes(b"ab".to_vec())],
                vec![Cell::Bytes(b"cde".to_vec())]
            ]
        );
        assert!(outcome.truncated);
        assert_eq!(outcome.rows_affected, 2);
        let next = client.execute("SELECT 7", &[], 0, Some(4), 0).unwrap();
        assert_eq!(next.rows, vec![vec![Cell::Text("7".into())]]);
        assert!(!next.truncated);
        assert_eq!(
            sent(&log),
            vec![
                cmd::EXEC_DIRECT,
                cmd::GET_LOB_DATA,
                cmd::STMT_CLOSE,
                cmd::EXEC_DIRECT
            ]
        );
    }

    #[test]
    fn only_a_row_past_the_byte_limit_stops_the_read() {
        let int = |value: i32| value.to_le_bytes().to_vec();
        let read = |limit: Option<usize>| {
            let replies = vec![
                query_reply(wire::INT, UNFINISHED, &[int(10)]),
                fetch_reply(&[int(20), int(30)]),
                ok_reply(cmd::STMT_CLOSE),
            ];
            let (mut client, log) = scripted(replies, None);
            let outcome = client.execute("SELECT V FROM T", &[], 0, limit, 0);
            (
                outcome.map(|outcome| (outcome.rows.len(), outcome.truncated)),
                sent(&log),
            )
        };
        assert_eq!(
            read(Some(0)),
            (Ok((1, true)), vec![cmd::EXEC_DIRECT, cmd::STMT_CLOSE])
        );
        assert_eq!(
            read(Some(2)),
            (
                Ok((2, true)),
                vec![cmd::EXEC_DIRECT, cmd::FETCH, cmd::STMT_CLOSE]
            )
        );

        let replies = vec![query_reply(wire::INT, 2, &[int(10), int(20)])];
        let (mut client, _) = scripted(replies, None);
        let outcome = client
            .execute("SELECT V FROM T", &[], 0, Some(4), 0)
            .unwrap();
        assert_eq!((outcome.rows.len(), outcome.truncated), (2, false));
    }

    #[test]
    fn a_stream_hands_a_batch_over_before_it_reads_the_next_rows_lob() {
        let value = [7u8; 1000];
        let rows = vec![lob_head(2, 1000, b""); 5];
        let read = [cmd::GET_LOB_DATA; 2];
        let mut replies = vec![query_reply(wire::BLOB, UNFINISHED, &rows)];
        replies.extend(vec![lob_reply(true, &value); 4]);
        replies.push(ok_reply(cmd::STMT_CLOSE));
        let (mut client, log) = scripted(replies, None);
        let mut batches = Vec::new();
        let outcome = client
            .stream("SELECT V FROM T", &[], 100, 2000, 0, &mut |_, batch| {
                batches.push((batch.len(), sent(&log).len()));
                batches.len() < 2
            })
            .unwrap();
        assert_eq!(batches, vec![(2, 3), (2, 5)]);
        assert_eq!(outcome.rows_affected, 4);
        assert_eq!(
            sent(&log),
            [
                &[cmd::EXEC_DIRECT],
                &read[..],
                &read[..],
                &[cmd::STMT_CLOSE]
            ]
            .concat()
        );
    }

    #[test]
    fn a_stream_keeps_its_row_count_and_its_last_short_batch() {
        let int = |value: i32| value.to_le_bytes().to_vec();
        let replies = vec![
            query_reply(wire::INT, UNFINISHED, &[int(1), int(2), int(3)]),
            fetch_reply(&[int(4), int(5)]),
            Request::new(cmd::FETCH, 1)
                .i32(10, error::PAST_LAST_ROW)
                .encode(),
        ];
        let (mut client, _) = scripted(replies, None);
        let mut batches = Vec::new();
        let outcome = client
            .stream("SELECT V FROM T", &[], 2, 1 << 20, 0, &mut |_, batch| {
                batches.push(batch.len());
                true
            })
            .unwrap();
        assert_eq!(batches, vec![2, 2, 1]);
        assert_eq!(outcome.rows_affected, 5);
        assert!(!outcome.truncated);
    }

    #[test]
    fn a_cancel_between_lob_chunks_stops_the_read_and_closes_the_cursor() {
        let replies = vec![
            query_reply(wire::BLOB, UNFINISHED, &[lob_head(2, 10, b"")]),
            lob_reply(false, b"abc"),
            ok_reply(cmd::STMT_CLOSE),
        ];
        let (mut client, log) = scripted(replies, Some(cmd::GET_LOB_DATA));
        let error = client
            .execute("SELECT V FROM T", &[], 0, None, 0)
            .unwrap_err();
        assert!(error.cancelled && !error.connection_lost);
        assert!(client.is_open());
        assert_eq!(
            sent(&log),
            vec![cmd::EXEC_DIRECT, cmd::GET_LOB_DATA, cmd::STMT_CLOSE]
        );
    }

    #[test]
    fn a_lob_past_the_limit_is_refused_before_it_is_read() {
        let replies = vec![query_reply(wire::BLOB, 1, &[lob_head(2, u32::MAX, b"")])];
        let (mut client, log) = scripted(replies, None);
        let error = client
            .execute("SELECT V FROM T", &[], 0, None, 0)
            .unwrap_err();
        assert!(!error.connection_lost && client.is_open());
        assert_eq!(sent(&log), vec![cmd::EXEC_DIRECT]);
        assert!(check_lob_size(LOB_LIMIT).is_ok());
        assert!(check_lob_size(LOB_LIMIT + 1).is_err());
    }

    #[test]
    fn a_cleanup_that_loses_the_connection_marks_the_error() {
        let replies = vec![query_reply(
            wire::INT,
            UNFINISHED,
            &[1i32.to_le_bytes().to_vec()],
        )];
        let (mut client, log) = scripted(replies, Some(cmd::EXEC_DIRECT));
        let error = client
            .execute("SELECT V FROM T", &[], 0, None, 0)
            .unwrap_err();
        assert!(error.cancelled && error.connection_lost);
        assert!(!client.is_open());
        assert_eq!(sent(&log), vec![cmd::EXEC_DIRECT, cmd::STMT_CLOSE]);
    }

    #[test]
    fn password_errors_name_the_charset_and_not_the_character() {
        let error = encode_password("secret😀", ServerEncoding::EucKr).unwrap_err();
        assert!(error.message.contains("EUC-KR"));
        assert!(!error.message.contains('😀') && !error.message.contains("1F600"));
        assert!(encode_password("secret", ServerEncoding::EucKr).is_ok());
    }

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (socket, peer)
    }

    #[test]
    fn a_spent_connect_budget_sends_nothing_more() {
        let (socket, mut peer) = socket_pair();
        let mut io = Io::new(Box::new(socket.try_clone().unwrap()));
        let error = exchange(
            &mut io,
            &socket,
            &exec::allocate_statement(),
            Instant::now(),
        )
        .unwrap_err();
        assert!(error.connection_lost && io.is_lost());
        assert_eq!(peer.read(&mut [0u8; 64]).unwrap(), 0);
    }

    #[test]
    fn a_short_connect_budget_bounds_the_socket_timeouts() {
        let (socket, mut peer) = socket_pair();
        peer.write_all(&ok_reply(cmd::STMT_ALLOCATE)).unwrap();
        let mut io = Io::new(Box::new(socket.try_clone().unwrap()));
        let budget = Duration::from_millis(50);
        let deadline = Instant::now() + budget;
        exchange(&mut io, &socket, &exec::allocate_statement(), deadline).unwrap();
        assert!(socket.read_timeout().unwrap().is_some_and(|t| t <= budget));
        assert!(socket.write_timeout().unwrap().is_some_and(|t| t <= budget));
        let mut header = [0u8; 64];
        peer.read_exact(&mut header).unwrap();
        assert_eq!(
            u16::from_le_bytes([header[4], header[5]]),
            cmd::STMT_ALLOCATE
        );
    }
}
