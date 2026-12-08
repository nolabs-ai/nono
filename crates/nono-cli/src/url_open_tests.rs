use super::validate_url;

#[test]
fn ipv6_loopback_gated_on_flag() {
    validate_url("http://[::1]:8080/callback", &[], true)
        .expect("IPv6 loopback allowed when allow_localhost is set");
    assert!(validate_url("http://[::1]:8080/callback", &[], false).is_err());
}
