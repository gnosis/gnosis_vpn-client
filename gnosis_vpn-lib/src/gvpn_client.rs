use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;

use std::fmt::{self, Display};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use gnosis_vpn_ipc::{ApiVersion, ExitVersions, Health, RegistrationFailure};

use crate::remote_data;

#[derive(Clone, Serialize, Deserialize)]
pub struct Registration {
    public_key: String,
    ip: Ipv4Addr,
    newly_registered: bool,
    server_public_key: String,
    preshared_key: String,
}

/// The preshared key is a secret and `Up` is debug-logged with its registration.
impl fmt::Debug for Registration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registration")
            .field("public_key", &self.public_key)
            .field("ip", &self.ip)
            .field("newly_registered", &self.newly_registered)
            .field("server_public_key", &self.server_public_key)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct Input {
    public_key: String,
    socket_addr: SocketAddr,
    timeout: Duration,
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("Error parsing url: {0}")]
    Url(#[from] url::ParseError),
    #[error("Error making http request")]
    Request(#[from] reqwest::Error),
    #[error("Error connecting on specified port")]
    SocketConnect(#[source] reqwest::Error),
    #[error("Connection reset by peer")]
    ConnectionReset(#[source] reqwest::Error),
    #[error("Request timed out")]
    Timeout(#[source] reqwest::Error),
    #[error("Registration not found")]
    RegistrationNotFound,
}

impl Error {
    pub fn failure(&self) -> RegistrationFailure {
        match self {
            Error::Url(_) => RegistrationFailure::InvalidUrl,
            Error::Request(_) => RegistrationFailure::Request,
            Error::SocketConnect(_) => RegistrationFailure::LocalListenerUnreachable,
            Error::ConnectionReset(_) => RegistrationFailure::ConnectionReset,
            Error::Timeout(_) => RegistrationFailure::Timeout,
            Error::RegistrationNotFound => RegistrationFailure::NotFound,
        }
    }

    /// The request never reached the exit: the host could not connect to its own session listener.
    pub fn is_local_connect(&self) -> bool {
        matches!(self, Error::SocketConnect(_))
    }

    /// `AddrNotAvailable` is a host fault a new session cannot fix.
    pub fn is_listener_gone(&self) -> bool {
        let Error::SocketConnect(err) = self else {
            return false;
        };
        let addr_unavailable = io_error_of(err).is_some_and(|e| e.kind() == std::io::ErrorKind::AddrNotAvailable);
        !addr_unavailable
    }
}

/// reqwest's `Display` hides the source chain, so the io error has to be dug out.
fn io_error_of(err: &reqwest::Error) -> Option<&std::io::Error> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(current) = source {
        if let Some(io_error) = current.downcast_ref::<std::io::Error>() {
            return Some(io_error);
        }
        source = current.source();
    }
    None
}

impl Input {
    pub fn new(public_key: String, socket_addr: SocketAddr, timeout: Duration) -> Self {
        Input {
            public_key,
            socket_addr,
            timeout,
        }
    }
}

impl Registration {
    pub fn ip(&self) -> Ipv4Addr {
        self.ip
    }

    pub fn address(&self) -> String {
        format!("{}/32", self.ip)
    }

    pub fn server_public_key(&self) -> String {
        self.server_public_key.clone()
    }

    pub fn preshared_key(&self) -> String {
        self.preshared_key.clone()
    }
}

/// The only exit API this client speaks; every route below lives under it.
pub const API: ApiVersion = ApiVersion::new(1);

/// What `/versions` publishes; `latest` is ignored, as no decision depends on it.
#[derive(Deserialize)]
struct PublishedVersions {
    versions: Vec<String>,
    server: Option<semver::Version>,
}

pub async fn versions(client: &Client, socket_addr: SocketAddr, timeout: Duration) -> Result<ExitVersions, Error> {
    let headers = remote_data::json_headers();
    let url = Url::parse(
        format!(
            "http://{host}:{port}/versions",
            host = socket_addr.ip(),
            port = socket_addr.port()
        )
        .as_str(),
    )?;
    tracing::debug!(?headers, ?url, "get server versions");
    let resp = client
        .get(url)
        .timeout(timeout)
        .headers(headers)
        .send()
        .await
        .map_err(connect_errors)?
        .error_for_status()?
        .json::<PublishedVersions>()
        .await
        .map_err(body_errors)?;

    // Labels this client cannot parse are versions it does not speak, so they must not fail the check.
    let api = resp.versions.iter().filter_map(|label| label.parse().ok()).collect();
    Ok(ExitVersions {
        api,
        server: resp.server,
    })
}

pub async fn ping(client: &Client, socket_addr: SocketAddr, timeout: Duration) -> Result<(), Error> {
    let url = Url::parse(
        format!(
            "http://{host}:{port}{api}/ping",
            host = socket_addr.ip(),
            port = socket_addr.port(),
            api = API.path()
        )
        .as_str(),
    )?;
    tracing::debug!(?url, "ping exit server");
    client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(connect_errors)?
        .error_for_status()?;

    Ok(())
}

pub async fn health(client: &Client, socket_addr: SocketAddr, timeout: Duration) -> Result<Health, Error> {
    let headers = remote_data::json_headers();
    let url = Url::parse(
        format!(
            "http://{host}:{port}{api}/status",
            host = socket_addr.ip(),
            port = socket_addr.port(),
            api = API.path()
        )
        .as_str(),
    )?;
    tracing::debug!(?headers, ?url, "get server health");
    let resp = client
        .get(url)
        .timeout(timeout)
        .headers(headers)
        .send()
        .await
        // connection error checks happen before response
        .map_err(connect_errors)?
        .error_for_status()?
        .json::<Health>()
        .await
        .map_err(body_errors)?;

    Ok(resp)
}

pub async fn register(client: &Client, input: &Input) -> Result<Registration, Error> {
    let headers = remote_data::json_headers();
    let url = Url::parse(
        format!(
            "http://{host}:{port}{api}/clients/register",
            host = input.socket_addr.ip(),
            port = input.socket_addr.port(),
            api = API.path()
        )
        .as_str(),
    )?;
    let json = json!({
        "public_key": input.public_key,
    });
    tracing::debug!(?headers, body = ?json, ?url, "post register client");
    let resp = client
        .post(url)
        .json(&json)
        .timeout(input.timeout)
        .headers(headers)
        .send()
        .await
        // connection error checks happen before response
        .map_err(connect_errors)?
        .error_for_status()?
        .json::<Registration>()
        .await
        .map_err(body_errors)?;

    Ok(resp)
}

pub async fn unregister(client: &Client, input: &Input) -> Result<(), Error> {
    let headers = remote_data::json_headers();
    let url = Url::parse(
        format!(
            "http://{host}:{port}{api}/clients/unregister",
            host = input.socket_addr.ip(),
            port = input.socket_addr.port(),
            api = API.path()
        )
        .as_str(),
    )?;
    let mut json = serde_json::Map::new();
    json.insert("public_key".to_string(), json!(input.public_key));
    tracing::debug!(?headers, body = ?json, ?url, "post unregister client");
    client
        .post(url)
        .json(&json)
        .timeout(input.timeout)
        .headers(headers)
        .send()
        .await
        // connection error checks happen before response
        .map_err(connect_errors)?
        .error_for_status()
        // response error checks happen after response
        .map_err(response_errors)?;

    Ok(())
}

fn connect_errors(err: reqwest::Error) -> Error {
    if err.is_connect() {
        Error::SocketConnect(err)
    } else if err.is_timeout() {
        // Before `is_request`, which also covers timeouts and would call them resets.
        Error::Timeout(err)
    } else if err.is_request() {
        Error::ConnectionReset(err)
    } else {
        err.into()
    }
}

/// Body-read failures keep their timeout/reset meaning even after the headers arrived.
fn body_errors(err: reqwest::Error) -> Error {
    let reset = io_error_of(&err).is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset);
    if err.is_timeout() {
        Error::Timeout(err)
    } else if reset {
        Error::ConnectionReset(err)
    } else {
        err.into()
    }
}

fn response_errors(err: reqwest::Error) -> Error {
    if err.status() == Some(reqwest::StatusCode::NOT_FOUND) {
        Error::RegistrationNotFound
    } else {
        err.into()
    }
}

impl Display for Registration {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "WgRegistration {{ ip: {} }}", self.ip)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn registration_debug_hides_the_preshared_key() {
        let registration: Registration = serde_json::from_value(json!({
            "public_key": "pub",
            "ip": "10.128.0.5",
            "newly_registered": false,
            "server_public_key": "srv",
            "preshared_key": "secret-psk",
        }))
        .expect("valid registration");
        let printed = format!("{registration:?}");
        assert!(printed.contains("pub"));
        assert!(!printed.contains("secret-psk"), "{printed}");
    }

    #[tokio::test]
    async fn a_closed_listener_is_gone() {
        let err = closed_listener_error().await;

        assert!(err.is_local_connect(), "{err:?}");
        assert!(err.is_listener_gone(), "{err:?}");
        assert_eq!(err.failure(), RegistrationFailure::LocalListenerUnreachable);
    }

    /// A listener that accepts but never answers is a request failure, not a local connect one.
    #[tokio::test]
    async fn a_silent_listener_is_not_a_local_connect_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        // Hold the accepted connection open; the response never comes. The request times out after
        // 300 ms; a full second leaves headroom on a loaded machine without slowing the suite much.
        let held = std::thread::spawn(move || {
            let _accepted = listener.accept().map(|(stream, _)| stream);
            std::thread::sleep(Duration::from_secs(1));
        });
        let input = Input::new("pub".to_string(), addr, Duration::from_millis(300));

        let err = register(&Client::new(), &input)
            .await
            .expect_err("silent listener times out");

        assert!(!err.is_local_connect(), "{err:?}");
        assert!(!err.is_listener_gone(), "{err:?}");
        assert!(matches!(err, Error::Timeout(_)), "{err:?}");
        assert_eq!(err.failure(), RegistrationFailure::Timeout);
        assert_eq!(crate::connection::up::root_cause(&err), "operation timed out");
        let _ = held.join();
    }

    /// An exit that sends headers and then stalls the body still times out.
    #[tokio::test]
    async fn a_stalled_body_is_a_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let held = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = [0u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut request);
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{";
            let _ = std::io::Write::write_all(&mut stream, headers.as_bytes());
            std::thread::sleep(Duration::from_secs(1));
        });
        let input = Input::new("pub".to_string(), addr, Duration::from_millis(300));

        let err = register(&Client::new(), &input)
            .await
            .expect_err("stalled body times out");

        assert_eq!(err.failure(), RegistrationFailure::Timeout, "{err:?}");
        let _ = held.join();
    }

    /// An exit that resets the connection mid-body is a reset, not a generic request error.
    #[tokio::test]
    async fn a_reset_body_is_a_connection_reset() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = [0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut request).await;
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, headers.as_bytes()).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            stream.set_zero_linger().expect("zero linger");
        });
        let input = Input::new("pub".to_string(), addr, Duration::from_secs(5));

        let err = register(&Client::new(), &input).await.expect_err("reset body fails");

        assert_eq!(err.failure(), RegistrationFailure::ConnectionReset, "{err:?}");
        let _ = server.await;
    }

    /// The freed port can be taken again by a parallel test, so retry until the connect is refused.
    pub(crate) async fn closed_listener_error() -> Error {
        for _ in 0..16 {
            let port = {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
                listener.local_addr().expect("local addr").port()
            };
            let input = Input::new(
                "pub".to_string(),
                format!("127.0.0.1:{port}").parse().unwrap(),
                Duration::from_secs(5),
            );
            let err = register(&Client::new(), &input)
                .await
                .expect_err("closed listener fails");
            if err.is_listener_gone() {
                return err;
            }
        }
        panic!("no loopback connect was refused in 16 attempts");
    }
}
