//! The guest end of a credential proxy the host runs (NEP-0007 part 4).
//!
//! When the host offers a proxy, `nono run --host` starts no proxy of its own
//! and loads no proxy credentials. It listens on a loopback port instead and
//! forwards each connection over vsock to the host, which runs nono's proxy
//! with the real credentials. The sandboxed process gets the host's proxy
//! environment, pointed at this bridge, and only placeholder credentials.

use crate::host_client::HostSession;
use crate::launch_runtime::ProxyLaunchOptions;
use crate::proxy_runtime::ActiveProxyRuntime;
use nono::supervisor::remote::RemoteEgress;
use nono::{AccessMode, CapabilitySet, NonoError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Start the bridge to the host's proxy and confine the sandboxed process to
/// it, as the session proxy would be.
pub(crate) fn start(
    host: &HostSession,
    egress: &RemoteEgress,
    proxy: &ProxyLaunchOptions,
    caps: &mut CapabilitySet,
) -> Result<ActiveProxyRuntime> {
    if !proxy.tool_sandbox_proxy_credentials.is_empty() {
        return Err(NonoError::ConfigParse(
            "the host's policy gives commands their own proxy credentials, which a host \
             credential proxy does not support yet"
                .to_string(),
        ));
    }
    let proxy_config = crate::proxy_runtime::build_proxy_config_from_flags(proxy)?;
    let scrub_env_vars = nono_proxy::config::env_credential_source_vars(&proxy_config.routes);
    let port = bridge::listen(host, egress)?;
    let mut env = rewrite_proxy_address(&egress.env, egress.proxy_port, port);
    let mut trust_bundle_paths = Vec::new();
    if let Some(ca_pem) = &egress.ca_pem {
        let bundle = write_trust_bundle(ca_pem)?;
        caps.allow_file_mut(&bundle, AccessMode::Read)
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "cannot grant read access to the host proxy's trust bundle {}: {e}",
                    bundle.display()
                ))
            })?;
        let path = bundle.display().to_string();
        for name in nono_proxy::config::default_intercept_ca_env_vars()
            .into_iter()
            .chain(egress.ca_env.iter().cloned())
        {
            env.insert(name, path.clone());
        }
        trust_bundle_paths.push(bundle);
    }
    caps.set_network_mode_mut(nono::NetworkMode::ProxyOnly {
        port,
        bind_ports: proxy.allow_bind_ports.clone(),
    });
    tracing::info!(
        bridge_port = port,
        host_port = egress.port,
        "Bridging network traffic to the host's credential proxy"
    );
    Ok(ActiveProxyRuntime {
        env_vars: env.into_iter().collect(),
        tool_sandbox_proxy_credentials: BTreeSet::new(),
        scoped_proxy_env_vars: BTreeMap::new(),
        tool_sandbox_trust_bundle_paths: trust_bundle_paths,
        handle: None,
        scoped_handles: Vec::new(),
        scrub_env_vars,
        provider_network_effect: None,
    })
}

/// Point every reference to the host's proxy at the local bridge.
fn rewrite_proxy_address(
    env: &BTreeMap<String, String>,
    proxy_port: u16,
    bridge_port: u16,
) -> BTreeMap<String, String> {
    let host = format!("127.0.0.1:{proxy_port}");
    let local = format!("127.0.0.1:{bridge_port}");
    env.iter()
        .map(|(name, value)| (name.clone(), value.replace(&host, &local)))
        .collect()
}

/// Write the host proxy's CA, with the guest's own roots, as the sandboxed
/// process's trust bundle.
/// Write the host proxy's CA where nono's own proxy keeps its trust bundle:
/// an owner-only directory in the supervisor's session registry, outside
/// anything the sandboxed process may write.
fn write_trust_bundle(ca_pem: &str) -> Result<PathBuf> {
    let dir = crate::proxy_runtime::prepare_intercept_ca_dir()?.ok_or_else(|| {
        NonoError::SandboxInit(
            "cannot create a private directory for the host proxy's trust bundle".to_string(),
        )
    })?;
    let parent = std::env::var_os("SSL_CERT_FILE").and_then(|path| std::fs::read(path).ok());
    nono_proxy::tls_intercept::bundle::write_bundle(
        nono_proxy::tls_intercept::bundle::BundleInputs {
            dir: &dir,
            filename: "intercept-ca.pem",
            parent_ssl_cert_file: parent.as_deref(),
            ephemeral_ca_pem: ca_pem,
        },
    )
    .map_err(|e| NonoError::SandboxInit(format!("cannot write the host proxy's trust bundle: {e}")))
}

#[cfg(target_os = "linux")]
mod bridge {
    use crate::host_client::{HostAddress, HostSession, connect};
    use nono::supervisor::remote::{
        MAX_DECISION_MESSAGE_SIZE, REMOTE_PROTOCOL_VERSION, RemoteEgress, RemoteEgressHello,
        write_message,
    };
    use nono::{NonoError, Result};
    use std::net::{Shutdown, TcpListener, TcpStream};

    /// Listen on an ephemeral loopback port and forward each connection to
    /// the host until the supervisor exits. Returns the port.
    pub(super) fn listen(host: &HostSession, egress: &RemoteEgress) -> Result<u16> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| NonoError::SandboxInit(format!("cannot start egress bridge: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| NonoError::SandboxInit(format!("egress bridge address: {e}")))?
            .port();
        let address = HostAddress {
            cid: host.address.cid,
            port: egress.port,
        };
        let session = host.session.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { continue };
                let session = session.clone();
                std::thread::spawn(move || {
                    if let Err(e) = forward(client, address, session) {
                        tracing::debug!("egress bridge connection ended: {e}");
                    }
                });
            }
        });
        Ok(port)
    }

    fn forward(client: TcpStream, address: HostAddress, session: Option<String>) -> Result<()> {
        let mut host = connect(address)?;
        write_message(
            &mut host,
            &RemoteEgressHello {
                version: REMOTE_PROTOCOL_VERSION,
                session,
            },
            MAX_DECISION_MESSAGE_SIZE,
        )?;
        let mut client_reader = client
            .try_clone()
            .map_err(|e| NonoError::SandboxInit(format!("egress bridge: {e}")))?;
        let mut host_writer = host
            .try_clone()
            .map_err(|e| NonoError::SandboxInit(format!("egress bridge: {e}")))?;
        let upstream = std::thread::spawn(move || {
            let _ = std::io::copy(&mut client_reader, &mut host_writer);
            let _ = nix::sys::socket::shutdown(
                std::os::fd::AsRawFd::as_raw_fd(&host_writer),
                nix::sys::socket::Shutdown::Write,
            );
        });
        let (mut host_reader, mut client_writer) = (host, client);
        let _ = std::io::copy(&mut host_reader, &mut client_writer);
        let _ = client_writer.shutdown(Shutdown::Write);
        let _ = upstream.join();
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
mod bridge {
    use crate::host_client::HostSession;
    use nono::supervisor::remote::RemoteEgress;
    use nono::{NonoError, Result};

    pub(super) fn listen(_host: &HostSession, _egress: &RemoteEgress) -> Result<u16> {
        Err(NonoError::UnsupportedPlatform(
            "a host credential proxy is only supported on Linux".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_references_point_at_the_bridge() {
        let env = BTreeMap::from([
            (
                "HTTPS_PROXY".to_string(),
                "http://nono:t@127.0.0.1:41000".to_string(),
            ),
            (
                "OPENAI_BASE_URL".to_string(),
                "http://127.0.0.1:41000/openai".to_string(),
            ),
            ("OPENAI_API_KEY".to_string(), "nono_phantom".to_string()),
            ("NO_PROXY".to_string(), "localhost,127.0.0.1".to_string()),
        ]);
        let rewritten = rewrite_proxy_address(&env, 41000, 3128);
        assert_eq!(rewritten["HTTPS_PROXY"], "http://nono:t@127.0.0.1:3128");
        assert_eq!(rewritten["OPENAI_BASE_URL"], "http://127.0.0.1:3128/openai");
        assert_eq!(rewritten["OPENAI_API_KEY"], "nono_phantom");
        assert_eq!(rewritten["NO_PROXY"], "localhost,127.0.0.1");
    }
}
