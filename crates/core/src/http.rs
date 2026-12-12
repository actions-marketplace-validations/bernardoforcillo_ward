//! Shared HTTP client defaults: User-Agent, explicit timeouts, OS trust store (`PlatformVerifier`),
//! and proxy env support (`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`).

use std::sync::Once;
use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig};

/// Default timeout for API requests (10 seconds).
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

static CRYPTO_PROVIDER_INIT: Once = Once::new();

#[allow(deprecated)]
fn ensure_crypto_provider() {
    // Use `ring` to keep pure-Cargo builds free of external `cmake`/`aws-lc-sys` toolchains.
    CRYPTO_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Return the User-Agent string sent on outbound HTTP requests.
pub fn user_agent() -> String {
    format!("ward/{}", env!("CARGO_PKG_VERSION"))
}

/// Resolve a proxy from standard environment variables (`ALL_PROXY`, `HTTPS_PROXY`,
/// `HTTP_PROXY` and lowercase variants) while honoring `NO_PROXY` / `no_proxy`.
pub fn proxy_from_env() -> Option<ureq::Proxy> {
    ureq::Proxy::try_from_env()
}

/// Build a configured synchronous HTTP agent (`ureq` 3.x) with explicit timeouts,
/// native OS certificate verification (`RootCerts::PlatformVerifier`, respecting
/// `SSL_CERT_FILE` / `SSL_CERT_DIR`), and proxy auto-detection from environment variables.
pub fn build_agent(timeout: Duration) -> ureq::Agent {
    ensure_crypto_provider();
    let tls_config = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .timeout_connect(Some(HTTP_TIMEOUT))
        .timeout_recv_body(Some(timeout))
        .timeout_send_body(Some(HTTP_TIMEOUT))
        .user_agent(user_agent())
        .tls_config(tls_config)
        .proxy(proxy_from_env())
        .build()
        .into()
}
