use smoltcp::wire::{IpCidr, Ipv4Address, Ipv4Cidr};

pub fn tun_address_prefix_len() -> u8 {
    let cidr = Ipv4Cidr::new(Ipv4Address::new(172, 19, 0, 1), 30);
    let ip: IpCidr = cidr.into();
    ip.prefix_len()
}

#[cfg(test)]
mod tests {
    use super::tun_address_prefix_len;

    #[test]
    fn tun_prefix_is_30() {
        assert_eq!(tun_address_prefix_len(), 30);
    }
}
