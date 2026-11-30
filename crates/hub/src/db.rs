//! The hub's database, on SQLite (a file next to the hub: `lanely up`, one PC) or on PostgreSQL (a
//! hosted hub whose data lives outside its container). The rest of the hub writes one kind of SQL, the
//! SQLite kind, and reads loosely typed values; for PostgreSQL the statements are translated here.
//!
//! The interface mirrors the small part of rusqlite the hub uses (`execute`, `query_row`, `prepare` +
//! `query_map`, `params!`, `.optional()`), so the code that uses it reads the same on both.
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Debug)]
pub enum Error {
    /// `query_row` found nothing (see `.optional()`).
    NoRows,
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoRows => f.write_str("no rows"),
            Error::Other(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::QueryReturnedNoRows => Error::NoRows,
            e => Error::Other(e.to_string()),
        }
    }
}
impl From<postgres::Error> for Error {
    fn from(e: postgres::Error) -> Self {
        // the server's own words ("duplicate key ...") rather than "db error"
        Error::Other(e.as_db_error().map(|d| d.message().to_string()).unwrap_or_else(|| e.to_string()))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub trait OptionalExtension<T> {
    fn optional(self) -> Result<Option<T>>;
}
impl<T> OptionalExtension<T> for Result<T> {
    fn optional(self) -> Result<Option<T>> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(Error::NoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

// ====================================================================== values

/// A value going into or coming out of the database, typed loosely the way SQLite does it.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

pub trait ToVal {
    fn to_val(&self) -> Val;
}
macro_rules! int_val { ($($t:ty),*) => { $(impl ToVal for $t { fn to_val(&self) -> Val { Val::Int(*self as i64) } })* } }
int_val!(i64, i32, u32, u64, usize, u16, i16, u8);
impl ToVal for bool { fn to_val(&self) -> Val { Val::Int(*self as i64) } }
impl ToVal for f64 { fn to_val(&self) -> Val { Val::Real(*self) } }
impl ToVal for str { fn to_val(&self) -> Val { Val::Text(self.to_string()) } }
impl ToVal for String { fn to_val(&self) -> Val { Val::Text(self.clone()) } }
impl ToVal for Vec<u8> { fn to_val(&self) -> Val { Val::Blob(self.clone()) } }
impl ToVal for [u8] { fn to_val(&self) -> Val { Val::Blob(self.to_vec()) } }
impl ToVal for Val { fn to_val(&self) -> Val { self.clone() } }
impl<T: ToVal> ToVal for Option<T> {
    fn to_val(&self) -> Val { self.as_ref().map(|v| v.to_val()).unwrap_or(Val::Null) }
}
impl<T: ToVal + ?Sized> ToVal for &T {
    fn to_val(&self) -> Val { (**self).to_val() }
}

/// Like rusqlite's: `params![a, b, c]`. The values are only read.
#[macro_export]
macro_rules! params {
    () => { Vec::<$crate::db::Val>::new() };
    ($($x:expr),+ $(,)?) => { vec![$($crate::db::ToVal::to_val(&$x)),+] };
}
pub use crate::params;

pub trait IntoParams {
    fn into_params(self) -> Vec<Val>;
}
impl IntoParams for () { fn into_params(self) -> Vec<Val> { vec![] } }
impl IntoParams for Vec<Val> { fn into_params(self) -> Vec<Val> { self } }
impl<T: ToVal, const N: usize> IntoParams for [T; N] {
    fn into_params(self) -> Vec<Val> { self.iter().map(|v| v.to_val()).collect() }
}
impl IntoParams for &[&dyn ToVal] {
    fn into_params(self) -> Vec<Val> { self.iter().map(|v| v.to_val()).collect() }
}

pub trait FromVal: Sized {
    fn from_val(v: &Val) -> Result<Self>;
}
fn wrong<T>(want: &str, v: &Val) -> Result<T> {
    Err(Error::Other(format!("expected {want}, the database has {v:?}")))
}
impl FromVal for i64 {
    fn from_val(v: &Val) -> Result<Self> {
        match v { Val::Int(i) => Ok(*i), Val::Real(f) => Ok(*f as i64), Val::Text(s) => s.trim().parse().or_else(|_| wrong("a whole number", v)), _ => wrong("a whole number", v) }
    }
}
impl FromVal for f64 {
    fn from_val(v: &Val) -> Result<Self> {
        match v { Val::Real(f) => Ok(*f), Val::Int(i) => Ok(*i as f64), Val::Text(s) => s.trim().parse().or_else(|_| wrong("a number", v)), _ => wrong("a number", v) }
    }
}
impl FromVal for i32 { fn from_val(v: &Val) -> Result<Self> { i64::from_val(v).map(|i| i as i32) } }
impl FromVal for u32 { fn from_val(v: &Val) -> Result<Self> { i64::from_val(v).map(|i| i as u32) } }
impl FromVal for u64 { fn from_val(v: &Val) -> Result<Self> { i64::from_val(v).map(|i| i as u64) } }
impl FromVal for usize { fn from_val(v: &Val) -> Result<Self> { i64::from_val(v).map(|i| i as usize) } }
impl FromVal for bool { fn from_val(v: &Val) -> Result<Self> { i64::from_val(v).map(|i| i != 0) } }
impl FromVal for String {
    fn from_val(v: &Val) -> Result<Self> {
        match v { Val::Text(s) => Ok(s.clone()), Val::Int(i) => Ok(i.to_string()), Val::Real(f) => Ok(f.to_string()), _ => wrong("text", v) }
    }
}
impl FromVal for Vec<u8> {
    fn from_val(v: &Val) -> Result<Self> {
        match v { Val::Blob(b) => Ok(b.clone()), Val::Text(s) => Ok(s.clone().into_bytes()), _ => wrong("bytes", v) }
    }
}
impl<T: FromVal> FromVal for Option<T> {
    fn from_val(v: &Val) -> Result<Self> {
        if matches!(v, Val::Null) { Ok(None) } else { T::from_val(v).map(Some) }
    }
}

pub struct Row {
    vals: Vec<Val>,
}

impl Row {
    pub fn get<I: RowIdx, T: FromVal>(&self, i: I) -> Result<T> {
        let i = i.idx();
        T::from_val(self.vals.get(i).ok_or_else(|| Error::Other(format!("no column {i}")))?)
            .map_err(|e| Error::Other(format!("column {i}: {e}")))
    }
}

/// Column numbers are written as plain numbers (`r.get(0)`), which Rust reads as i32.
pub trait RowIdx { fn idx(self) -> usize; }
impl RowIdx for i32 { fn idx(self) -> usize { self as usize } }
impl RowIdx for usize { fn idx(self) -> usize { self } }

// ====================================================================== the connection

pub enum Db {
    Sqlite(rusqlite::Connection),
    Pg(RefCell<Pg>),
}

pub struct Pg {
    url: String,
    client: postgres::Client,
    /// Prepared statements by their text: one round trip per query instead of two.
    prepared: HashMap<String, postgres::Statement>,
}

impl Db {
    pub fn sqlite(path: &std::path::Path) -> Result<Db> {
        Ok(Db::Sqlite(rusqlite::Connection::open(path)?))
    }

    /// `postgres://user:password@host:5432/database`. TLS with a checked certificate unless the address
    /// says `sslmode=disable` (no TLS: only for a database on the same machine or a private network) or
    /// `sslmode=no-verify` (TLS without checking who answers).
    pub fn postgres(url: &str) -> Result<Db> {
        let client = pg_connect(url)?;
        Ok(Db::Pg(RefCell::new(Pg { url: url.to_string(), client, prepared: HashMap::new() })))
    }

    pub fn is_postgres(&self) -> bool {
        matches!(self, Db::Pg(_))
    }

    /// Run a statement that returns rows; all of them are read at once.
    fn rows(&self, sql: &str, params: Vec<Val>) -> Result<Vec<Row>> {
        match self {
            Db::Sqlite(c) => {
                let mut st = c.prepare_cached(sql)?;
                let n = st.column_count();
                let mut rows = st.query(rusqlite::params_from_iter(params.iter().map(sqlite_value)))?;
                let mut out = vec![];
                while let Some(r) = rows.next()? {
                    out.push(Row { vals: (0..n).map(|i| r.get_ref(i).map(from_sqlite)).collect::<std::result::Result<_, _>>()? });
                }
                Ok(out)
            }
            Db::Pg(pg) => {
                let mut pg = pg.borrow_mut();
                let st = pg.statement(sql)?;
                let args: Vec<&(dyn postgres::types::ToSql + Sync)> = params.iter().map(|v| v as &(dyn postgres::types::ToSql + Sync)).collect();
                let rows = pg.client.query(&st, &args)?;
                rows.iter().map(|r| Ok(Row { vals: (0..r.len()).map(|i| from_pg(r, i)).collect::<Result<_>>()? })).collect()
            }
        }
    }

    /// Run a statement that changes rows. Returns how many.
    pub fn execute<P: IntoParams>(&self, sql: &str, params: P) -> Result<usize> {
        let params = params.into_params();
        match self {
            Db::Sqlite(c) => Ok(c.prepare_cached(sql)?.execute(rusqlite::params_from_iter(params.iter().map(sqlite_value)))?),
            Db::Pg(pg) => {
                let mut pg = pg.borrow_mut();
                let st = pg.statement(sql)?;
                let args: Vec<&(dyn postgres::types::ToSql + Sync)> = params.iter().map(|v| v as &(dyn postgres::types::ToSql + Sync)).collect();
                Ok(pg.client.execute(&st, &args)? as usize)
            }
        }
    }

    /// Add a row to a table with an `id` column, and say which id it got.
    pub fn insert<P: IntoParams>(&self, sql: &str, params: P) -> Result<i64> {
        self.query_row(&format!("{sql} RETURNING id"), params, |r| r.get(0))
    }

    /// The first row of a query, or `Error::NoRows`.
    pub fn query_row<P: IntoParams, T>(&self, sql: &str, params: P, f: impl FnOnce(&Row) -> Result<T>) -> Result<T> {
        match self.rows(sql, params.into_params())?.first() {
            Some(r) => f(r),
            None => Err(Error::NoRows),
        }
    }

    pub fn prepare<'a>(&'a self, sql: &str) -> Result<Statement<'a>> {
        Ok(Statement { db: self, sql: sql.to_string() })
    }

    /// Several statements separated by `;`, without parameters (the schema).
    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        match self {
            Db::Sqlite(c) => Ok(c.execute_batch(sql)?),
            Db::Pg(pg) => {
                let text = pg_schema(sql);
                Ok(pg.borrow_mut().client.batch_execute(&text)?)
            }
        }
    }

    /// Statements that belong together: all of them happen at `commit`, or none.
    pub fn unchecked_transaction(&self) -> Result<Tx<'_>> {
        match self {
            Db::Sqlite(c) => c.execute_batch("BEGIN")?,
            Db::Pg(pg) => pg.borrow_mut().client.batch_execute("BEGIN")?,
        }
        Ok(Tx { db: self, done: false })
    }

    fn raw(&self, sql: &str) {
        let _ = match self {
            Db::Sqlite(c) => c.execute_batch(sql).map_err(Error::from),
            Db::Pg(pg) => pg.borrow_mut().client.batch_execute(sql).map_err(Error::from),
        };
    }

    /// Is the connection still good? A PostgreSQL connection that was dropped is opened again.
    pub fn check(&self) {
        if let Db::Pg(pg) = self {
            let mut pg = pg.borrow_mut();
            if pg.client.is_closed() {
                match pg_connect(&pg.url) {
                    Ok(c) => { pg.client = c; pg.prepared.clear(); tracing::warn!("reconnected to the database"); }
                    Err(e) => tracing::error!("the database connection is down: {e}"),
                }
            }
        }
    }

    pub fn has_column(&self, table: &str, col: &str) -> bool {
        match self {
            Db::Sqlite(_) => self.query_row(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name=?"), [col], |_| Ok(())).is_ok(),
            Db::Pg(_) => self.query_row("SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?",
                                        [table, col], |_| Ok(())).is_ok(),
        }
    }
}

pub struct Statement<'a> {
    db: &'a Db,
    sql: String,
}

impl Statement<'_> {
    pub fn query_map<P: IntoParams, T>(&mut self, params: P, mut f: impl FnMut(&Row) -> Result<T>) -> Result<std::vec::IntoIter<Result<T>>> {
        Ok(self.db.rows(&self.sql, params.into_params())?.iter().map(|r| f(r)).collect::<Vec<_>>().into_iter())
    }

    pub fn exists<P: IntoParams>(&mut self, params: P) -> Result<bool> {
        Ok(!self.db.rows(&self.sql, params.into_params())?.is_empty())
    }
}

pub struct Tx<'a> {
    db: &'a Db,
    done: bool,
}

impl Tx<'_> {
    pub fn commit(mut self) -> Result<()> {
        self.done = true;
        match self.db {
            Db::Sqlite(c) => Ok(c.execute_batch("COMMIT")?),
            Db::Pg(pg) => Ok(pg.borrow_mut().client.batch_execute("COMMIT")?),
        }
    }
}
impl std::ops::Deref for Tx<'_> {
    type Target = Db;
    fn deref(&self) -> &Db { self.db }
}
impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.db.raw("ROLLBACK");
        }
    }
}

// ====================================================================== SQLite

fn sqlite_value(v: &Val) -> rusqlite::types::Value {
    use rusqlite::types::Value as V;
    match v {
        Val::Null => V::Null,
        Val::Int(i) => V::Integer(*i),
        Val::Real(f) => V::Real(*f),
        Val::Text(s) => V::Text(s.clone()),
        Val::Blob(b) => V::Blob(b.clone()),
    }
}

fn from_sqlite(v: rusqlite::types::ValueRef<'_>) -> Val {
    use rusqlite::types::ValueRef as R;
    match v {
        R::Null => Val::Null,
        R::Integer(i) => Val::Int(i),
        R::Real(f) => Val::Real(f),
        R::Text(t) => Val::Text(String::from_utf8_lossy(t).into_owned()),
        R::Blob(b) => Val::Blob(b.to_vec()),
    }
}

// ====================================================================== PostgreSQL

impl Pg {
    fn statement(&mut self, sql: &str) -> Result<postgres::Statement> {
        if let Some(st) = self.prepared.get(sql) {
            return Ok(st.clone());
        }
        let st = self.client.prepare(&pg_sql(sql))?;
        self.prepared.insert(sql.to_string(), st.clone());
        Ok(st)
    }
}

fn pg_connect(url: &str) -> Result<postgres::Client> {
    // sslmode is handled here: the driver doesn't know "no-verify", and "require" should check the certificate
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let mut mode = "verify";
    let kept: Vec<&str> = query.split('&').filter(|kv| !kv.is_empty()).filter(|kv| {
        match kv.strip_prefix("sslmode=") {
            Some("disable") => { mode = "disable"; false }
            Some("no-verify") => { mode = "no-verify"; false }
            Some(_) => false,
            None => true,
        }
    }).collect();
    let clean = if kept.is_empty() { base.to_string() } else { format!("{base}?{}", kept.join("&")) };
    let mut cfg: postgres::Config = clean.parse().map_err(|e: postgres::Error| Error::Other(format!("the database address isn't valid: {e}")))?;
    cfg.connect_timeout(std::time::Duration::from_secs(15));
    cfg.application_name("lanely");
    // "relation already exists, skipping" for every table at each start is not news
    cfg.options("-c client_min_messages=warning");
    let fail = |e: postgres::Error| Error::Other(format!("couldn't connect to the database: {}", Error::from(e)));
    if mode == "disable" {
        return cfg.connect(postgres::NoTls).map_err(fail);
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions()
        .map_err(|e| Error::Other(e.to_string()))?;
    let tls = if mode == "no-verify" {
        builder.dangerous().with_custom_certificate_verifier(std::sync::Arc::new(AnyCert(provider))).with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    cfg.connect(tokio_postgres_rustls::MakeRustlsConnect::new(tls)).map_err(fail)
}

/// `sslmode=no-verify`: the connection is encrypted, but whoever answers is believed.
#[derive(Debug)]
struct AnyCert(std::sync::Arc<rustls::crypto::CryptoProvider>);
impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>,
                          _: &[u8], _: rustls::pki_types::UnixTime) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct)
                              -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct)
                              -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Walk a statement outside its quoted strings, giving each piece of plain SQL to `f`.
fn outside_strings(sql: &str, mut f: impl FnMut(&str) -> String) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut rest = sql;
    while let Some(q) = rest.find('\'') {
        out.push_str(&f(&rest[..q]));
        // the string runs to the next single quote that isn't doubled
        let body = &rest[q + 1..];
        let mut end = 0;
        loop {
            match body[end..].find('\'') {
                Some(i) if body[end + i + 1..].starts_with('\'') => end += i + 2,
                Some(i) => { end += i; break }
                None => { end = body.len(); break }
            }
        }
        out.push('\'');
        out.push_str(&body[..end]);
        if end < body.len() { out.push('\''); }
        rest = if end < body.len() { &body[end + 1..] } else { "" };
    }
    out.push_str(&f(rest));
    out
}

fn replace_word(text: &str, word: &str, with: &str) -> String {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let (mut out, mut i) = (String::with_capacity(text.len()), 0);
    while let Some(p) = text[i..].find(word) {
        let (at, end) = (i + p, i + p + word.len());
        let before = text[..at].chars().next_back();
        let after = text[end..].chars().next();
        out.push_str(&text[i..at]);
        // not part of a longer name, and not a column of something else (`excluded.user` still needs quoting, `x.user` too)
        if before.map(is_id).unwrap_or(false) || after.map(is_id).unwrap_or(false) { out.push_str(word) } else { out.push_str(with) }
        i = end;
    }
    out.push_str(&text[i..]);
    out
}

/// One statement, from the SQLite the hub writes to PostgreSQL.
pub fn pg_sql(sql: &str) -> String {
    let trimmed = sql.trim_start();
    let ignore = trimmed.len() >= 16 && trimmed[..16].eq_ignore_ascii_case("INSERT OR IGNORE");
    let mut n = 0;
    let mut out = outside_strings(sql, |part| {
        // `?` and `?3` -> `$1`, `$3`
        let mut s = String::with_capacity(part.len() + 8);
        let mut chars = part.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '?' {
                let mut num = String::new();
                while let Some(d) = chars.peek().filter(|d| d.is_ascii_digit()) { num.push(*d); chars.next(); }
                if num.is_empty() { n += 1; s.push_str(&format!("${n}")); } else { s.push('$'); s.push_str(&num); }
            } else {
                s.push(c);
            }
        }
        // `user` is a word of its own in PostgreSQL; LIKE ignores case in SQLite
        let s = replace_word(&s, "user", "\"user\"");
        let s = replace_word(&s, "LIKE", "ILIKE");
        replace_word(&s, "INSERT OR IGNORE", "INSERT")
    });
    if ignore && !out.to_ascii_uppercase().contains("ON CONFLICT") {
        out.push_str(" ON CONFLICT DO NOTHING");
    }
    out
}

/// The schema: SQLite's types to PostgreSQL's, and no PRAGMA.
pub fn pg_schema(sql: &str) -> String {
    sql.split(';').map(str::trim).filter(|s| !s.is_empty() && !s.to_ascii_uppercase().starts_with("PRAGMA")).map(|stmt| {
        outside_strings(stmt, |part| {
            let s = replace_word(part, "INTEGER PRIMARY KEY", "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY");
            let s = replace_word(&s, "INTEGER", "BIGINT");
            let s = replace_word(&s, "REAL", "DOUBLE PRECISION");
            let s = replace_word(&s, "BLOB", "BYTEA");
            let s = replace_word(&s, "ADD COLUMN", "ADD COLUMN IF NOT EXISTS");
            replace_word(&s, "user", "\"user\"")
        })
    }).collect::<Vec<_>>().join(";\n")
}

fn from_pg(r: &postgres::Row, i: usize) -> Result<Val> {
    use postgres::types::Type;
    let ty = r.columns()[i].type_().clone();
    let v = if ty == Type::INT8 { r.try_get::<_, Option<i64>>(i)?.map(Val::Int) }
        else if ty == Type::INT4 { r.try_get::<_, Option<i32>>(i)?.map(|x| Val::Int(x as i64)) }
        else if ty == Type::INT2 { r.try_get::<_, Option<i16>>(i)?.map(|x| Val::Int(x as i64)) }
        else if ty == Type::FLOAT8 { r.try_get::<_, Option<f64>>(i)?.map(Val::Real) }
        else if ty == Type::FLOAT4 { r.try_get::<_, Option<f32>>(i)?.map(|x| Val::Real(x as f64)) }
        else if ty == Type::BOOL { r.try_get::<_, Option<bool>>(i)?.map(|x| Val::Int(x as i64)) }
        else if ty == Type::BYTEA { r.try_get::<_, Option<Vec<u8>>>(i)?.map(Val::Blob) }
        else if matches!(ty, Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN) { r.try_get::<_, Option<String>>(i)?.map(Val::Text) }
        else { return Err(Error::Other(format!("column {i} has a type the hub doesn't read ({ty})"))) };
    Ok(v.unwrap_or(Val::Null))
}

/// A loose value becomes whatever the statement expects in that place.
impl postgres::types::ToSql for Val {
    fn to_sql(&self, ty: &postgres::types::Type, out: &mut bytes::BytesMut) -> std::result::Result<postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
        use postgres::types::{IsNull, Type};
        let text = |s: &str, out: &mut bytes::BytesMut| -> std::result::Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
            if *ty == Type::INT8 || *ty == Type::INT4 || *ty == Type::INT2 { return Val::Int(s.trim().parse::<i64>()?).to_sql(ty, out); }
            if *ty == Type::FLOAT8 || *ty == Type::FLOAT4 { return Val::Real(s.trim().parse::<f64>()?).to_sql(ty, out); }
            if *ty == Type::BYTEA { return s.as_bytes().to_sql(ty, out); }
            s.to_sql(if matches!(*ty, Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN) { ty } else { &Type::TEXT }, out)
        };
        match self {
            Val::Null => Ok(IsNull::Yes),
            Val::Int(i) => {
                if *ty == Type::INT8 { i.to_sql(ty, out) }
                else if *ty == Type::INT4 { (*i as i32).to_sql(ty, out) }
                else if *ty == Type::INT2 { (*i as i16).to_sql(ty, out) }
                else if *ty == Type::FLOAT8 { (*i as f64).to_sql(ty, out) }
                else if *ty == Type::FLOAT4 { (*i as f32).to_sql(ty, out) }
                else if *ty == Type::BOOL { (*i != 0).to_sql(ty, out) }
                else { text(&i.to_string(), out) }
            }
            Val::Real(f) => {
                if *ty == Type::FLOAT8 { f.to_sql(ty, out) }
                else if *ty == Type::FLOAT4 { (*f as f32).to_sql(ty, out) }
                else if *ty == Type::INT8 { (f.round() as i64).to_sql(ty, out) }
                else if *ty == Type::INT4 { (f.round() as i32).to_sql(ty, out) }
                else { text(&f.to_string(), out) }
            }
            Val::Text(s) => text(s, out),
            Val::Blob(b) => b.as_slice().to_sql(if *ty == Type::BYTEA { ty } else { &Type::BYTEA }, out),
        }
    }
    fn accepts(_: &postgres::types::Type) -> bool { true }
    postgres::types::to_sql_checked!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_for_postgres() {
        assert_eq!(pg_sql("SELECT a FROM t WHERE x=? AND y=?"), "SELECT a FROM t WHERE x=$1 AND y=$2");
        assert_eq!(pg_sql("SELECT a FROM t WHERE (?1 IS NULL OR b=?1) AND c=?2"), "SELECT a FROM t WHERE ($1 IS NULL OR b=$1) AND c=$2");
        assert_eq!(pg_sql("UPDATE t SET note='why? it''s fine' WHERE id=?"), "UPDATE t SET note='why? it''s fine' WHERE id=$1");
        assert_eq!(pg_sql("SELECT account_id, user FROM oauth_tokens WHERE hash=?"), "SELECT account_id, \"user\" FROM oauth_tokens WHERE hash=$1");
        assert_eq!(pg_sql("SELECT user_id, 'user' FROM t"), "SELECT user_id, 'user' FROM t");
        assert_eq!(pg_sql("SELECT id FROM tokens WHERE name LIKE ?"), "SELECT id FROM tokens WHERE name ILIKE $1");
        assert_eq!(pg_sql("INSERT OR IGNORE INTO backlogs(account_id, name) VALUES(?,?)"), "INSERT INTO backlogs(account_id, name) VALUES($1,$2) ON CONFLICT DO NOTHING");
        assert_eq!(pg_sql("INSERT INTO t(a) VALUES(?) ON CONFLICT(a) DO UPDATE SET b=excluded.b"), "INSERT INTO t(a) VALUES($1) ON CONFLICT(a) DO UPDATE SET b=excluded.b");
    }

    #[test]
    fn schema_for_postgres() {
        let s = pg_schema("PRAGMA journal_mode=WAL;\nCREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, n INTEGER NOT NULL DEFAULT 1, at REAL, k BLOB, user TEXT DEFAULT 'INTEGER');");
        assert_eq!(s, "CREATE TABLE IF NOT EXISTS t(id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, n BIGINT NOT NULL DEFAULT 1, at DOUBLE PRECISION, k BYTEA, \"user\" TEXT DEFAULT 'INTEGER')");
        assert_eq!(pg_schema("ALTER TABLE tasks ADD COLUMN lane TEXT NOT NULL DEFAULT ''"), "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lane TEXT NOT NULL DEFAULT ''");
    }

    #[test]
    fn loose_values_on_sqlite() {
        let db = Db::Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        db.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, at REAL, raw BLOB)").unwrap();
        let id: i64 = db.query_row("INSERT INTO t(name, at, raw) VALUES(?,?,?) RETURNING id", params!["a", 1.5, vec![1u8, 2]], |r| r.get(0)).unwrap();
        assert_eq!(id, 1);
        assert_eq!(db.execute("UPDATE t SET name=? WHERE id=?", params![Option::<String>::None, id]).unwrap(), 1);
        let (name, at, raw): (Option<String>, f64, Vec<u8>) = db.query_row("SELECT name, at, raw FROM t WHERE id=?", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        assert_eq!((name, at, raw), (None, 1.5, vec![1, 2]));
        assert!(db.query_row("SELECT 1 FROM t WHERE id=?", [99], |_| Ok(())).optional().unwrap().is_none());
        let mut st = db.prepare("SELECT id FROM t ORDER BY id").unwrap();
        let ids: Vec<i64> = st.query_map((), |r| r.get(0)).unwrap().collect::<Result<_>>().unwrap();
        assert_eq!(ids, vec![1]);
        {
            let tx = db.unchecked_transaction().unwrap();
            tx.execute("DELETE FROM t", ()).unwrap();
        } // dropped without commit: nothing happened
        assert!(db.has_column("t", "raw") && !db.has_column("t", "nope"));
        assert_eq!(db.query_row("SELECT COUNT(*) FROM t", (), |r| r.get::<_, i64>(0)).unwrap(), 1);
    }
}
