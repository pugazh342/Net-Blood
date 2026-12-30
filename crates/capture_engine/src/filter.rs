/// Protocol guard for the parser. BPF expressions are applied by libpcap before
/// packets reach this module; this function is useful for offline replay too.
pub fn is_supported_protocol(protocol: u8) -> bool {
    matches!(protocol, 1 | 6 | 17)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_tcp_udp_and_icmp() {
        assert!(is_supported_protocol(6));
        assert!(is_supported_protocol(17));
        assert!(is_supported_protocol(1));
        assert!(!is_supported_protocol(41));
    }
}
