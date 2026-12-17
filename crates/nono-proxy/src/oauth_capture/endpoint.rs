use crate::config::{
    OAuthTokenEndpointConfig, OAuthTokenRequestBodyFormat, OAuthTokenResponseFieldKind,
};
use crate::error::{ProxyError, Result};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct LoadedOAuthEndpoint {
    pub(super) provider: String,
    pub(super) host_port: String,
    pub(super) path: String,
    pub(super) response_fields: Vec<ResponseField>,
    pub(super) request_body: OAuthTokenRequestBodyFormat,
    pub(super) response_body: OAuthTokenRequestBodyFormat,
    pub(super) request_nonce_fields: Vec<String>,
    pub(super) passthrough_paths: Vec<String>,
    pub(super) admitted_consumers: HashSet<String>,
}

impl LoadedOAuthEndpoint {
    /// Token endpoint authority used by the credential provider request.
    pub fn host_port(&self) -> &str {
        &self.host_port
    }

    /// Configured token endpoint path, without caller-supplied query data.
    pub fn path(&self) -> &str {
        &self.path
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ResponseFieldFormat {
    Opaque,
    Jwt,
}

use crate::token::PhantomTemplate;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResponseField {
    pub(super) path: String,
    pub(super) format: ResponseFieldFormat,
    pub(super) template: Option<PhantomTemplate>,
}

pub(super) fn load_endpoint(
    provider: &str,
    endpoint: &OAuthTokenEndpointConfig,
    admitted_consumers: HashSet<String>,
) -> Result<LoadedOAuthEndpoint> {
    let url = url::Url::parse(&endpoint.host)
        .map_err(|err| ProxyError::Config(format!("invalid OAuth token host: {err}")))?;
    let scheme = url.scheme();
    if scheme != "https" {
        return Err(ProxyError::Config(
            "OAuth token host must use https".to_string(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| ProxyError::Config("OAuth token host missing hostname".to_string()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ProxyError::Config("OAuth token host missing port".to_string()))?;
    Ok(LoadedOAuthEndpoint {
        provider: provider.to_string(),
        host_port: format!("{}:{}", host.to_lowercase(), port),
        path: endpoint.path.clone(),
        response_fields: endpoint_response_fields(endpoint)?,
        request_body: endpoint.request_body,
        response_body: endpoint.response_body,
        request_nonce_fields: endpoint.request_nonce_fields.clone(),
        passthrough_paths: endpoint.passthrough_paths.clone(),
        admitted_consumers,
    })
}

fn endpoint_response_fields(endpoint: &OAuthTokenEndpointConfig) -> Result<Vec<ResponseField>> {
    let mut fields = Vec::with_capacity(endpoint.response_fields.len());
    for field in &endpoint.response_fields {
        let format = match field.kind {
            OAuthTokenResponseFieldKind::Opaque => ResponseFieldFormat::Opaque,
            OAuthTokenResponseFieldKind::Jwt => ResponseFieldFormat::Jwt,
        };
        let template = match &field.format {
            None => None,
            Some(template) => {
                if format != ResponseFieldFormat::Opaque {
                    return Err(ProxyError::Config(
                        "OAuth capture 'format' is only valid with kind 'opaque'".to_string(),
                    ));
                }
                Some(
                    PhantomTemplate::parse(template)
                        .map_err(|err| ProxyError::Config(format!("OAuth capture {err}")))?,
                )
            }
        };
        push_response_field(&mut fields, field.path.clone(), format, template);
    }
    Ok(fields)
}

fn push_response_field(
    fields: &mut Vec<ResponseField>,
    path: String,
    format: ResponseFieldFormat,
    template: Option<PhantomTemplate>,
) {
    if fields.iter().any(|existing| existing.path == path) {
        return;
    }
    fields.push(ResponseField {
        path,
        format,
        template,
    });
}

impl LoadedOAuthEndpoint {
    /// Whether request bodies to this endpoint are scanned for phantoms to
    /// redeem. A body the proxy cannot read would bypass that redemption.
    pub fn redeems_request_body_phantoms(&self) -> bool {
        !self.request_nonce_fields.is_empty()
    }

    /// Distinct phantom templates declared by this endpoint's response fields.
    pub(super) fn templates(&self) -> impl Iterator<Item = &PhantomTemplate> {
        self.response_fields
            .iter()
            .filter_map(|field| field.template.as_ref())
    }
}

pub(super) fn provider_consumer(provider: &str) -> String {
    format!("oauth.{provider}")
}
