use crate::{auth::Principal, error::AppError, storage, AppState};
use axum::{extract::State, http::header, response::IntoResponse, Extension, Json};
use serde::Deserialize;
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs},
    time::Duration,
};

#[derive(Deserialize)]
pub struct FetchRequest {
    pub url: String,
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_this_network = o[0] == 0;
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_reserved = o[0] >= 240;
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_doc = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);

    !is_this_network
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_cgnat
        && !is_benchmark
        && !is_reserved
        && !is_ietf_protocol
        && !is_doc
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let seg = ip.segments();
    // Strict allow-list: only global unicast `2000::/3`, excluding reserved/tunneling/doc prefixes.
    // This automatically blocks loopback (`::1`), unspecified (`::`), IPv4-compatible (`::/96`),
    // NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), SIIT, unique-local (`fc00::/7`), link-local
    // (`fe80::/10`), site-local (`fec0::/10`), discard (`100::/64`), and multicast (`ff00::/8`).
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    let is_benchmark = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000;
    let is_6to4 = seg[0] == 0x2002;
    !is_doc && !is_teredo && !is_benchmark && !is_6to4
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

pub async fn handler(
    State(state): State<std::sync::Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(request): Json<FetchRequest>,
) -> Result<impl IntoResponse, AppError> {
    principal.require_perm("books:write_public")?;
    if !state.enable_ftp {
        return Err(AppError::BadRequest(
            "FTP is disabled; enable OMNI_ENABLE_FTP on a trusted server".into(),
        ));
    }
    let url = url::Url::parse(&request.url)
        .map_err(|_| AppError::BadRequest("Invalid FTP URL".into()))?;
    if url.scheme() != "ftp"
        || url.host_str().is_none()
        || url.query().is_some()
        || !storage::supported(url.path())
    {
        return Err(AppError::BadRequest(
            "Expected an FTP book URL (TXT, MD, EPUB, PDF)".into(),
        ));
    }

    let allow_private = state.allow_private_ftp;
    let content = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
        let resolved: Vec<std::net::SocketAddr> = (url.host_str().unwrap(), url.port().unwrap_or(21))
            .to_socket_addrs()?
            .collect();
        if resolved.is_empty() {
            return Err(AppError::BadRequest("FTP host did not resolve".into()));
        }
        if !allow_private && resolved.iter().any(|addr| !is_public_ip(addr.ip())) {
            return Err(AppError::BadRequest(
                "FTP host resolves to a private or reserved address; enable OMNI_ALLOW_PRIVATE_FTP for LAN NAS access".into(),
            ));
        }
        let addr = resolved[0];
        let timeout = Duration::from_secs(20);
        let socket = TcpStream::connect_timeout(&addr, timeout)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        let ftp_error = |error: suppaftp::FtpError| AppError::BadRequest(format!("FTP: {error}"));
        let mut ftp = suppaftp::FtpStream::connect_with_stream(socket)
            .map_err(ftp_error)?
            .passive_stream_builder(move |address| {
                if !allow_private && !is_public_ip(address.ip()) {
                    return Err(suppaftp::FtpError::ConnectionError(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Blocked private passive FTP address",
                    )));
                }
                let stream = TcpStream::connect_timeout(&address, timeout)
                    .map_err(suppaftp::FtpError::ConnectionError)?;
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(suppaftp::FtpError::ConnectionError)?;
                Ok(stream)
            });
        ftp.set_passive_nat_workaround(true);
        let username = if url.username().is_empty() {
            "anonymous"
        } else {
            url.username()
        };
        let username = percent_decode(username)?;
        let password = percent_decode(url.password().unwrap_or("omnireader@localhost"))?;
        ftp.login(&username, &password).map_err(ftp_error)?;
        ftp.transfer_type(suppaftp::types::FileType::Binary)
            .map_err(ftp_error)?;
        let path = percent_decode(url.path())?;
        let mut stream = ftp.retr_as_stream(&path).map_err(ftp_error)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        let mut bytes = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            if std::time::Instant::now() > deadline {
                return Err(AppError::BadRequest("FTP transfer timed out".into()));
            }
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if bytes.len() + n > 100 * 1024 * 1024 {
                return Err(AppError::BadRequest("Book exceeds 100 MiB".into()));
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        ftp.finalize_retr_stream(stream).map_err(ftp_error)?;
        let _ = ftp.quit();
        Ok(bytes)
    })
    .await
    .map_err(|error| AppError::Internal(error.to_string()))??;

    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        content,
    ))
}

fn percent_decode(value: &str) -> Result<String, AppError> {
    let mut bytes = Vec::new();
    let source = value.as_bytes();
    let mut i = 0;
    while i < source.len() {
        if source[i] == b'%' && i + 2 < source.len() {
            let hex = std::str::from_utf8(&source[i + 1..i + 3])
                .map_err(|_| AppError::BadRequest("Invalid FTP path".into()))?;
            bytes.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| AppError::BadRequest("Invalid FTP path".into()))?,
            );
            i += 3;
        } else {
            bytes.push(source[i]);
            i += 1;
        }
    }
    if bytes.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
        return Err(AppError::BadRequest(
            "Invalid FTP URL control character".into(),
        ));
    }
    String::from_utf8(bytes).map_err(|_| AppError::BadRequest("Invalid FTP path".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_loopback_metadata_and_allows_public_ips() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.1.10",
            "192.168.1.20",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "expected blocked: {blocked}");
        }
        for allowed in [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_ip(ip), "expected allowed: {allowed}");
        }
    }
}
