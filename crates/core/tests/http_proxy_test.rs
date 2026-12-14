use std::time::Duration;

use ward_core::http::{build_agent, proxy_from_env};
use ward_core::kev::{KEV_FALLBACK_URL, KEV_SOURCES, KEV_URL};

const PROXY_ENV_KEYS: [&str; 8] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

fn clear_proxy_env() {
    for key in PROXY_ENV_KEYS {
        // FIXME: Audit that the environment access only happens in single-threaded code.
        unsafe { std::env::remove_var(key) };
    }
}

#[test]
fn kev_fallback_points_to_official_cisa_mirror() {
    assert_eq!(
        KEV_FALLBACK_URL,
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
    );
    assert_eq!(KEV_SOURCES, [KEV_URL, KEV_FALLBACK_URL]);
}

#[test]
fn http_proxy_env_resolution_honors_https_proxy_and_no_proxy() {
    clear_proxy_env();
    assert!(proxy_from_env().is_none());

    // FIXME: Audit that the environment access only happens in single-threaded code.
    unsafe { std::env::set_var("HTTPS_PROXY", "http://corp-proxy.local:8443") };
    // FIXME: Audit that the environment access only happens in single-threaded code.
    unsafe { std::env::set_var("NO_PROXY", "registry.internal.corp,localhost") };

    let proxy = proxy_from_env().expect("proxy should be loaded from HTTPS_PROXY");
    assert_eq!(proxy.uri().host(), Some("corp-proxy.local"));
    assert_eq!(proxy.uri().port_u16(), Some(8443));

    // Verify NO_PROXY is preserved on the resolved ureq::Proxy (not dropped by Proxy::new).
    let internal_uri: ureq::http::Uri = "https://registry.internal.corp/v2/".parse().unwrap();
    let external_uri: ureq::http::Uri = "https://api.osv.dev/v1/querybatch".parse().unwrap();
    assert!(
        proxy.is_no_proxy(&internal_uri),
        "host listed in NO_PROXY must bypass proxy"
    );
    assert!(
        !proxy.is_no_proxy(&external_uri),
        "external host must still route through HTTPS_PROXY"
    );

    // Ensure AgentBuilder initializes cleanly with PlatformVerifier + proxy configured.
    let _agent = build_agent(Duration::from_secs(2));

    clear_proxy_env();
}
