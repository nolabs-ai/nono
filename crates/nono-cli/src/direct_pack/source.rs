use super::{BUNDLE, MANIFEST, Pack, invalid, safe_path};
use nono::{NonoError, Result, trust};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

const FILE_LIMIT: u64 = 16 * 1024 * 1024;
const PACK_LIMIT: u64 = 64 * 1024 * 1024;
const FILE_COUNT: usize = trust::MAX_MULTI_SUBJECT_FILES;

pub(super) enum Source {
    Directory(PathBuf),
    Https(Url),
}

impl Source {
    pub(super) fn parse(text: &str) -> Result<Self> {
        if text.contains("://") {
            let url = https(text)?;
            if url.query().is_some() {
                return Err(invalid("pack source URLs cannot have query parameters"));
            }
            return Ok(Self::Https(url));
        }
        let root = Path::new(text).canonicalize().map_err(NonoError::Io)?;
        if !root.is_dir() {
            return Err(invalid("local pack source must be a directory"));
        }
        Ok(Self::Directory(root))
    }

    pub(super) fn location(&self) -> Result<String> {
        match self {
            Self::Https(url) => Ok(url.to_string()),
            Self::Directory(path) => path
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid("local pack path must be UTF-8")),
        }
    }

    pub(super) fn load(&self) -> Result<Pack> {
        match self {
            Self::Directory(root) => load_files(|path| read_local(root, path)),
            Self::Https(url) => load_https(&Client::new(), url),
        }
    }
}

fn load_https(client: &Client, url: &Url) -> Result<Pack> {
    if url.path().ends_with(".tar.gz") {
        let bytes = client
            .get(url.clone(), PACK_LIMIT)?
            .ok_or_else(|| invalid("pack archive was not found"))?;
        return load_archive(&bytes);
    }
    if let Some((directory, revision)) = github_directory(url, |api| client.get(api, 1024 * 1024))?
    {
        let mut pack = load_files(|path| client.get(append(&directory, path)?, FILE_LIMIT))?;
        pack.revision = Some(revision);
        return Ok(pack);
    }
    load_files(|path| client.get(append(url, path)?, FILE_LIMIT))
}

pub(super) fn read_local(root: &Path, relative: &str) -> Result<Option<Vec<u8>>> {
    read_local_bounded(root, relative, FILE_LIMIT)
}

pub(super) fn read_local_bounded(
    root: &Path,
    relative: &str,
    limit: u64,
) -> Result<Option<Vec<u8>>> {
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::Mode;

    safe_path(relative)?;
    let directory = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut parent = match open(root, directory, Mode::empty()) {
        Ok(fd) => fd,
        Err(nix::errno::Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(NonoError::Io(error.into())),
    };
    let mut parts = relative.split('/').peekable();
    while let Some(part) = parts.next() {
        let leaf = parts.peek().is_none();
        let flags = if leaf {
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK
        } else {
            directory
        };
        let fd = match openat(&parent, part, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ENOENT) => return Ok(None),
            Err(error) => {
                return Err(invalid(format!(
                    "cannot open pack file {relative:?}: {error}"
                )));
            }
        };
        if leaf {
            let file = std::fs::File::from(fd);
            if !file.metadata().map_err(NonoError::Io)?.is_file() {
                return Err(invalid(format!(
                    "pack entry {relative:?} must be a regular file"
                )));
            }
            return read_bounded(file, limit).map(Some);
        }
        parent = fd;
    }
    Err(invalid("empty pack file path"))
}

fn load_files(read: impl FnMut(&str) -> Result<Option<Vec<u8>>>) -> Result<Pack> {
    collect(read, |entry| Ok(entry.path.clone()))
}

pub(super) fn collect(
    mut read: impl FnMut(&str) -> Result<Option<Vec<u8>>>,
    path_for: impl Fn(&crate::package::ArtifactEntry) -> Result<String>,
) -> Result<Pack> {
    let manifest = read(MANIFEST)?.ok_or_else(|| invalid("pack is missing package.json"))?;
    let parsed = super::manifest(&manifest)?;
    let bundle = read(BUNDLE)?;
    let mut total = manifest.len() as u64 + bundle.as_ref().map_or(0, |bytes| bytes.len() as u64);
    let mut files = BTreeMap::new();
    for entry in &parsed.artifacts {
        let path = path_for(entry)?;
        let bytes =
            read(&path)?.ok_or_else(|| invalid(format!("missing pack artifact {path:?}")))?;
        total += bytes.len() as u64;
        if total > PACK_LIMIT {
            return Err(invalid("pack exceeds 64 MiB"));
        }
        files.insert(entry.path.clone(), bytes);
    }
    Ok(Pack {
        manifest,
        parsed,
        files,
        bundle,
        revision: None,
    })
}

fn load_archive(bytes: &[u8]) -> Result<Pack> {
    let mut decoded = flate2::bufread::GzDecoder::new(bytes);
    let data = read_bounded(&mut decoded, PACK_LIMIT)?;
    if !decoded.into_inner().is_empty() {
        return Err(invalid("unexpected data after the gzip stream"));
    }
    let mut archive = tar::Archive::new(data.as_slice());
    let mut files = BTreeMap::new();
    let mut directories = std::collections::BTreeSet::new();
    for (index, entry) in archive.entries().map_err(NonoError::Io)?.enumerate() {
        if index >= FILE_COUNT * 2 {
            return Err(invalid("too many archive entries"));
        }
        let entry = entry.map_err(NonoError::Io)?;
        let path = entry.path().map_err(NonoError::Io)?;
        let path = path
            .to_str()
            .ok_or_else(|| invalid("archive path must be UTF-8"))?;
        let path = path.strip_prefix("./").unwrap_or(path);
        if entry.header().entry_type().is_dir() {
            let path = path.strip_suffix('/').unwrap_or(path);
            if !path.is_empty() && path != "." {
                safe_path(path)?;
                if !directories.insert(path.to_owned()) {
                    return Err(invalid(format!("duplicate archive directory {path:?}")));
                }
            }
            continue;
        }
        safe_path(path)?;
        if !entry.header().entry_type().is_file() {
            return Err(invalid(format!(
                "archive entry {path:?} must be a regular file"
            )));
        }
        let path = path.to_owned();
        if files
            .insert(path.clone(), read_bounded(entry, FILE_LIMIT)?)
            .is_some()
        {
            return Err(invalid(format!("duplicate archive path {path:?}")));
        }
    }
    if archive.into_inner().iter().any(|byte| *byte != 0) {
        return Err(invalid("unexpected data after the tar archive"));
    }
    if directories.iter().any(|directory| {
        files.contains_key(directory)
            || directory
                .match_indices('/')
                .any(|(index, _)| files.contains_key(&directory[..index]))
    }) {
        return Err(invalid("archive paths use a file as a directory"));
    }
    let prefix = if files.contains_key(MANIFEST) {
        String::new()
    } else {
        let mut roots = files.keys().filter_map(|path| {
            let (root, name) = path.split_once('/')?;
            (name == MANIFEST).then_some(root)
        });
        let root = roots
            .next()
            .ok_or_else(|| invalid("archive is missing package.json"))?;
        if roots.next().is_some() {
            return Err(invalid("archive has more than one pack root"));
        }
        format!("{root}/")
    };
    let pack = load_files(|path| Ok(files.remove(&format!("{prefix}{path}"))))?;
    if !files.is_empty() {
        return Err(invalid(
            "archive contains files outside the declared pack inventory",
        ));
    }
    Ok(pack)
}

fn read_bounded(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(NonoError::Io)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("pack input exceeds the size limit"));
    }
    Ok(bytes)
}

fn https(text: &str) -> Result<Url> {
    let url = Url::parse(text).map_err(|error| invalid(format!("invalid pack URL: {error}")))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            "pack URLs require HTTPS and cannot embed credentials or fragments",
        ));
    }
    Ok(url)
}

fn append(base: &Url, relative: &str) -> Result<Url> {
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|()| invalid("invalid pack URL base"))?
        .pop_if_empty()
        .extend(relative.split('/'));
    Ok(url)
}

fn github_directory(
    url: &Url,
    resolve: impl FnOnce(Url) -> Result<Option<Vec<u8>>>,
) -> Result<Option<(Url, String)>> {
    if url.host_str() != Some("github.com") || url.port().is_some() {
        return Ok(None);
    }
    let segments: Vec<_> = url.path().trim_matches('/').split('/').collect();
    let [owner, repo, "tree", reference, folder @ ..] = segments.as_slice() else {
        return Err(invalid(
            "use a GitHub /tree/<ref>/<folder> link or a release archive URL",
        ));
    };
    let reference = urlencoding::decode(reference).map_err(|error| invalid(error.to_string()))?;
    let mut api = https("https://api.github.com")?;
    api.path_segments_mut()
        .map_err(|()| invalid("invalid GitHub API URL"))?
        .extend(["repos", owner, repo, "commits", reference.as_ref()]);
    let bytes = resolve(api)?.ok_or_else(|| invalid("GitHub ref was not found"))?;
    #[derive(serde::Deserialize)]
    struct Commit {
        sha: String,
    }
    let commit: Commit =
        serde_json::from_slice(&bytes).map_err(|error| invalid(error.to_string()))?;
    if commit.sha.len() != 40 || !commit.sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("GitHub returned an invalid commit ID"));
    }
    let mut raw = https("https://raw.githubusercontent.com")?;
    let mut path = raw
        .path_segments_mut()
        .map_err(|()| invalid("invalid GitHub raw URL"))?;
    path.extend([*owner, *repo, &commit.sha]);
    for segment in folder {
        let decoded = urlencoding::decode(segment).map_err(|error| invalid(error.to_string()))?;
        safe_path(&decoded)?;
        if decoded.contains('/') {
            return Err(invalid("invalid GitHub folder component"));
        }
        path.push(&decoded);
    }
    drop(path);
    Ok(Some((raw, commit.sha)))
}

struct Client {
    agent: ureq::Agent,
    deadline: std::time::Instant,
}

impl Client {
    fn new() -> Self {
        Self::with_tls(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
    }

    fn with_tls(tls: ureq::tls::TlsConfig) -> Self {
        Self {
            agent: ureq::Agent::new_with_config(
                ureq::Agent::config_builder()
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .timeout_global(Some(Duration::from_secs(30)))
                    .tls_config(tls)
                    .build(),
            ),
            deadline: std::time::Instant::now() + Duration::from_secs(120),
        }
    }

    fn get(&self, mut url: Url, limit: u64) -> Result<Option<Vec<u8>>> {
        for _ in 0..5 {
            if std::time::Instant::now() >= self.deadline {
                return Err(invalid("pack download exceeded its time budget"));
            }
            let mut response = self
                .agent
                .get(url.as_str())
                .call()
                .map_err(|_| invalid("HTTPS request for a pack file failed"))?;
            match response.status().as_u16() {
                200 => return read_bounded(response.body_mut().as_reader(), limit).map(Some),
                404 => return Ok(None),
                301 | 302 | 303 | 307 | 308 => {
                    let location = response
                        .headers()
                        .get("location")
                        .and_then(|value| value.to_str().ok())
                        .ok_or_else(|| invalid("pack redirect has no valid location"))?;
                    let target = url
                        .join(location)
                        .map_err(|_| invalid("invalid pack redirect"))?;
                    url = https(target.as_str())?;
                }
                status => return Err(invalid(format!("pack download returned HTTP {status}"))),
            }
        }
        Err(invalid("too many pack redirects"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(writer);
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, path, *data)
                .expect("append fixture");
        }
        let mut gzip = tar.into_inner().expect("finish tar");
        gzip.flush().expect("flush compression");
        gzip.finish().expect("finish compression")
    }

    #[test]
    fn release_archive_uses_exact_manifest_inventory() {
        let manifest = br#"{"schema_version":1,"name":"demo","artifacts":[
            {"type":"profile","path":"policy.json","install_as":"demo"}]}"#;
        let entries: &[(&str, &[u8])] = &[
            ("demo/package.json", manifest),
            ("demo/policy.json", b"{}"),
            ("demo/.nono-pack.bundle", b"test bundle bytes"),
        ];
        let pack = load_archive(&archive(entries)).expect("load release archive");
        assert_eq!(pack.inventory().len(), 2);
        assert!(pack.bundle.is_some());

        let mut extra = entries.to_vec();
        extra.push(("demo/unlisted.sh", b"ignored"));
        assert!(load_archive(&archive(&extra)).is_err());

        let mut duplicate = entries.to_vec();
        duplicate.push(("demo/policy.json", b"{}"));
        assert!(load_archive(&archive(&duplicate)).is_err());

        let mut concatenated = archive(entries);
        concatenated.extend(archive(entries));
        assert!(load_archive(&concatenated).is_err());
    }

    #[test]
    fn url_join_keeps_artifact_names_inside_the_directory() {
        let base = https("https://example.test/pack").expect("HTTPS pack URL");
        let file = append(&base, "subdir/policy #1.json").expect("encoded artifact");
        assert_eq!(
            file.as_str(),
            "https://example.test/pack/subdir/policy%20%231.json"
        );
        assert!(Source::parse("http://example.test/pack").is_err());
        assert!(Source::parse("https://example.test/pack?token=secret").is_err());
    }
    #[test]
    fn github_folder_fetches_from_the_resolved_commit() {
        let url = https("https://github.com/acme/packs/tree/main/agent%20packs/demo")
            .expect("folder URL");
        let (raw, revision) = github_directory(&url, |api| {
            assert_eq!(
                api.as_str(),
                "https://api.github.com/repos/acme/packs/commits/main"
            );
            Ok(Some(
                br#"{"sha":"abcdeabcdeabcdeabcdeabcdeabcdeabcdeabcde"}"#.to_vec(),
            ))
        })
        .expect("resolve GitHub URL")
        .expect("raw directory");
        assert_eq!(revision, "abcdeabcdeabcdeabcdeabcdeabcdeabcdeabcde");
        assert_eq!(
            raw.as_str(),
            "https://raw.githubusercontent.com/acme/packs/abcdeabcdeabcdeabcdeabcdeabcdeabcdeabcde/agent%20packs/demo"
        );
    }

    #[test]
    fn fetches_folder_files_and_release_archive_over_verified_https() {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use std::{io::BufRead, net::TcpListener, sync::Arc};

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("test TLS key");
        let config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .expect("server configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("local HTTPS listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("local address").port();
        let manifest = br#"{"schema_version":1,"name":"demo","artifacts":[
            {"type":"profile","path":"policy.json","install_as":"demo"}]}"#;
        let entries: &[(&str, &[u8])] = &[
            ("package.json", manifest),
            ("policy.json", b"{}"),
            (".nono-pack.bundle", b"fixture"),
        ];
        let bytes = archive(entries);
        let routes: &[(&str, &[u8])] = &[
            ("/folder/package.json", manifest),
            ("/folder/.nono-pack.bundle", b"fixture"),
            ("/folder/policy.json", b"{}"),
            ("/release.tar.gz", &bytes),
        ];
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(provider)
            .root_certs(ureq::tls::RootCerts::new_with_certs(&[
                ureq::tls::Certificate::from_der(cert.der().as_ref()).to_owned(),
            ]))
            .build();
        std::thread::scope(|scope| {
            let handler = scope.spawn(|| {
                let config = Arc::new(config);
                for (route, content) in routes {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    let (socket, _) = loop {
                        match listener.accept() {
                            Ok(socket) => break socket,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::WouldBlock
                                    && std::time::Instant::now() < deadline =>
                            {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => panic!("connect to test host: {error}"),
                        }
                    };
                    socket.set_nonblocking(false).expect("blocking TLS socket");
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .expect("socket timeout");
                    let conn =
                        rustls::ServerConnection::new(config.clone()).expect("server connection");
                    let stream = rustls::StreamOwned::new(conn, socket);
                    let mut stream = std::io::BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).expect("HTTP request");
                    assert_eq!(line.split_whitespace().nth(1), Some(*route));
                    while !line.is_empty() && line != "\r\n" {
                        line.clear();
                        stream.read_line(&mut line).expect("HTTP headers");
                    }
                    let mut stream = stream.into_inner();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        content.len()
                    )
                    .expect("HTTP response");
                    stream.write_all(content).expect("HTTP body");
                    stream.flush().expect("flush TLS");
                }
            });
            let client = Client::with_tls(tls);
            let folder = https(&format!("https://localhost:{port}/folder/")).expect("folder URL");
            let release =
                https(&format!("https://localhost:{port}/release.tar.gz")).expect("release URL");
            let folder = load_https(&client, &folder).expect("pull folder");
            let release = load_https(&client, &release).expect("pull archive");
            assert_eq!(folder.inventory(), release.inventory());
            assert_eq!(folder.bundle, release.bundle);
            handler.join().expect("HTTPS server");
        });
    }
}
