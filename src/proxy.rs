//! Outbound HTTP CONNECT and SOCKS5 proxy tunnels for the hub WebSocket session.

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Socks5,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyConfig {
    pub raw: String,
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub auth: Option<(String, String)>,
}

impl ProxyConfig {
    /// Parses `http://[user:pass@]host:port`, `socks5://[user:pass@]host:port`,
    /// or `socks5h://[user:pass@]host:port`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("proxy URL cannot be empty");
        }
        if trimmed.chars().any(char::is_control) {
            bail!("proxy URL must not contain control characters");
        }

        let (scheme_str, rest) = trimmed
            .split_once("://")
            .context("proxy URL must start with http://, socks5://, or socks5h://")?;
        let scheme = match scheme_str.to_ascii_lowercase().as_str() {
            "http" => ProxyScheme::Http,
            "socks5" | "socks5h" => ProxyScheme::Socks5,
            other => bail!("unsupported proxy scheme '{other}': use http://, socks5://, or socks5h://"),
        };

        let (authority, path) = match rest.split_once('/') {
            Some((auth, p)) => (auth, p),
            None => (rest, ""),
        };
        if !path.is_empty() {
            bail!("proxy URL must not contain a path");
        }
        if authority.is_empty() {
            bail!("proxy URL is missing host:port");
        }

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((user, hp)) => (Some(user), hp),
            None => (None, authority),
        };

        let auth = match userinfo {
            Some(info) => {
                let (user, pass) = match info.split_once(':') {
                    Some((u, p)) => (percent_decode(u), percent_decode(p)),
                    None => (percent_decode(info), String::new()),
                };
                (!user.is_empty() || !pass.is_empty()).then_some((user, pass))
            }
            None => None,
        };

        let (host, port) = parse_host_port(hostport)?;
        Ok(Self { raw: trimmed.to_owned(), scheme, host, port, auth })
    }

    /// Formats the proxy endpoint for logs with credentials redacted.
    pub fn display_safe(&self) -> String {
        let scheme = match self.scheme {
            ProxyScheme::Http => "http",
            ProxyScheme::Socks5 => "socks5h",
        };
        let auth = if self.auth.is_some() { "***@" } else { "" };
        if self.host.contains(':') {
            format!("{scheme}://{auth}[{}]:{}", self.host, self.port)
        } else {
            format!("{scheme}://{auth}{}:{}", self.host, self.port)
        }
    }
}

fn parse_host_port(hostport: &str) -> Result<(String, u16)> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:").context("IPv6 proxy address must be [addr]:port")?;
        if host.is_empty() {
            bail!("proxy IPv6 host is empty");
        }
        let port: u16 = port_part.parse().context("invalid proxy port")?;
        if port == 0 {
            bail!("proxy port must be 1-65535");
        }
        return Ok((host.to_owned(), port));
    }

    let (host, port_str) = hostport.rsplit_once(':').context("proxy address must include :port")?;
    if host.is_empty() || host.contains(':') {
        bail!("invalid proxy host '{host}'");
    }
    let port: u16 = port_str.parse().context("invalid proxy port")?;
    if port == 0 {
        bail!("proxy port must be 1-65535");
    }
    Ok((host.to_owned(), port))
}

/// Connects to `target_host:target_port` through the configured HTTP or SOCKS5 proxy.
pub async fn dial_via_proxy(proxy: &ProxyConfig, target_host: &str, target_port: u16) -> Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .with_context(|| format!("connect proxy {}", proxy.display_safe()))?;
    let _ = stream.set_nodelay(true);

    match proxy.scheme {
        ProxyScheme::Http => {
            http_connect(&mut stream, target_host, target_port, proxy.auth.as_ref())
                .await
                .with_context(|| format!("HTTP CONNECT via {}", proxy.display_safe()))?;
        }
        ProxyScheme::Socks5 => {
            socks5_connect(&mut stream, target_host, target_port, proxy.auth.as_ref())
                .await
                .with_context(|| format!("SOCKS5 CONNECT via {}", proxy.display_safe()))?;
        }
    }
    Ok(stream)
}

async fn http_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    auth: Option<&(String, String)>,
) -> Result<()> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };

    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some((user, pass)) = auth {
        let token = base64_encode(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.context("write CONNECT request")?;
    stream.flush().await.context("flush CONNECT request")?;

    // Read one byte at a time until \r\n\r\n so no buffered bytes from the
    // subsequent TLS ServerHello are ever consumed and discarded.
    let mut header = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.context("read CONNECT response")?;
        if n == 0 {
            bail!("proxy closed connection before completing HTTP CONNECT");
        }
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
        if header.len() > 16 * 1024 {
            bail!("proxy HTTP response header exceeded 16 KiB");
        }
    }

    let text = String::from_utf8_lossy(&header);
    let status_line = text.lines().next().unwrap_or_default().trim();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !(version.starts_with("HTTP/1.") && code == "200") {
        bail!("proxy refused tunnel: {status_line}");
    }
    Ok(())
}

async fn socks5_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    auth: Option<&(String, String)>,
) -> Result<()> {
    // 1. Greeting / method negotiation (RFC 1928)
    let greeting: &[u8] = if auth.is_some() { &[0x05, 0x02, 0x00, 0x02] } else { &[0x05, 0x01, 0x00] };
    stream.write_all(greeting).await.context("write SOCKS5 greeting")?;
    stream.flush().await.context("flush SOCKS5 greeting")?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await.context("read SOCKS5 method reply")?;
    if method_reply[0] != 0x05 {
        bail!("unexpected SOCKS version: {}", method_reply[0]);
    }
    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let (user, pass) = auth.context("SOCKS5 proxy requires username/password authentication")?;
            let ubytes = user.as_bytes();
            let pbytes = pass.as_bytes();
            if ubytes.len() > 255 || pbytes.len() > 255 {
                bail!("SOCKS5 username or password exceeds 255 bytes");
            }
            let mut sub = Vec::with_capacity(3 + ubytes.len() + pbytes.len());
            sub.push(0x01);
            sub.push(ubytes.len() as u8);
            sub.extend_from_slice(ubytes);
            sub.push(pbytes.len() as u8);
            sub.extend_from_slice(pbytes);
            stream.write_all(&sub).await.context("write SOCKS5 auth")?;
            stream.flush().await.context("flush SOCKS5 auth")?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await.context("read SOCKS5 auth reply")?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                bail!("SOCKS5 authentication failed (status {})", auth_reply[1]);
            }
        }
        0xFF => bail!("SOCKS5 proxy rejected all authentication methods"),
        other => bail!("SOCKS5 proxy selected unsupported auth method {other:#04x}"),
    }

    // 2. CONNECT request (send domain name as ATYP 0x03 for remote DNS resolution)
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(v4) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            bail!("target hostname exceeds 255 bytes");
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.context("write SOCKS5 CONNECT")?;
    stream.flush().await.context("flush SOCKS5 CONNECT")?;

    // 3. CONNECT response and consume variable-length BND.ADDR + BND.PORT
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.context("read SOCKS5 CONNECT reply")?;
    if head[0] != 0x05 {
        bail!("unexpected SOCKS version in reply: {}", head[0]);
    }
    if head[1] != 0x00 {
        bail!("SOCKS5 CONNECT failed: {} (code {:#04x})", socks5_error_text(head[1]), head[1]);
    }
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.context("read SOCKS5 IPv4 bind address")?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.context("read SOCKS5 IPv6 bind address")?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.context("read SOCKS5 domain length")?;
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest).await.context("read SOCKS5 domain bind address")?;
        }
        other => bail!("SOCKS5 reply returned unknown address type {other:#04x}"),
    }

    Ok(())
}

fn socks5_error_text(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(val) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, usize::from);
        let b2 = chunk.get(2).copied().map_or(0, usize::from);
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        out.push(if chunk.len() > 1 { TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[b2 & 0x3f] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_http_and_socks5_proxy_urls() {
        let http = ProxyConfig::parse("http://127.0.0.1:7890").unwrap();
        assert_eq!(http.scheme, ProxyScheme::Http);
        assert_eq!(http.host, "127.0.0.1");
        assert_eq!(http.port, 7890);
        assert_eq!(http.auth, None);
        assert_eq!(http.display_safe(), "http://127.0.0.1:7890");

        let socks = ProxyConfig::parse("socks5h://alice:p%40ss@127.0.0.1:1080/").unwrap();
        assert_eq!(socks.scheme, ProxyScheme::Socks5);
        assert_eq!(socks.auth, Some(("alice".into(), "p@ss".into())));
        assert_eq!(socks.display_safe(), "socks5h://***@127.0.0.1:1080");

        let v6 = ProxyConfig::parse("http://[::1]:8080").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8080);

        for invalid in [
            "",
            "127.0.0.1:7890",
            "https://127.0.0.1:7890",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:7890/path",
            "http://127.0.0.1:7890\nMONITOR_TOKEN=x",
        ] {
            assert!(ProxyConfig::parse(invalid).is_err(), "{invalid:?}");
        }
    }

    #[tokio::test]
    async fn establishes_http_connect_tunnel_with_basic_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).await.unwrap();
                buf.push(b[0]);
            }
            let req = String::from_utf8(buf).unwrap();
            assert!(req.starts_with("CONNECT hub.example.com:443 HTTP/1.1\r\n"));
            assert!(req.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nHELLO").await.unwrap();
        });

        let cfg = ProxyConfig::parse(&format!("http://user:pass@{addr}")).unwrap();
        let mut tunnel = dial_via_proxy(&cfg, "hub.example.com", 443).await.unwrap();
        let mut payload = [0u8; 5];
        tunnel.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"HELLO");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn establishes_socks5_tunnel_with_auth_and_domain_atyp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 4];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
            sock.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_head = [0u8; 2];
            sock.read_exact(&mut auth_head).await.unwrap();
            assert_eq!(auth_head, [0x01, 0x04]);
            let mut cred = [0u8; 9];
            sock.read_exact(&mut cred).await.unwrap();
            assert_eq!(&cred[..4], b"user");
            assert_eq!(cred[4], 4);
            assert_eq!(&cred[5..], b"pass");
            sock.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_head = [0u8; 4];
            sock.read_exact(&mut req_head).await.unwrap();
            assert_eq!(req_head, [0x05, 0x01, 0x00, 0x03]);
            let mut dlen = [0u8; 1];
            sock.read_exact(&mut dlen).await.unwrap();
            let mut target = vec![0u8; usize::from(dlen[0]) + 2];
            sock.read_exact(&mut target).await.unwrap();
            assert_eq!(&target[..dlen[0] as usize], b"hub.example.com");
            assert_eq!(&target[dlen[0] as usize..], &443u16.to_be_bytes());

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x10, 0x00]).await.unwrap();
            sock.write_all(b"OK").await.unwrap();
        });

        let cfg = ProxyConfig::parse(&format!("socks5h://user:pass@{addr}")).unwrap();
        let mut tunnel = dial_via_proxy(&cfg, "hub.example.com", 443).await.unwrap();
        let mut payload = [0u8; 2];
        tunnel.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"OK");
        server.await.unwrap();
    }
}
