"""Unit tests for ARP packet parsing and validation."""


from core.parser import is_gratuitous_arp, is_valid_ipv4, is_valid_mac, parse_arp_packet


def test_is_valid_ipv4():
    assert is_valid_ipv4("192.168.1.1") is True
    assert is_valid_ipv4("10.0.0.254") is True
    assert is_valid_ipv4("256.0.0.1") is False
    assert is_valid_ipv4("invalid") is False
    assert is_valid_ipv4("") is False
    assert is_valid_ipv4("fe80::1") is False  # IPv6 should return False


def test_is_valid_mac():
    assert is_valid_mac("00:11:22:33:44:55") is True
    assert is_valid_mac("00-11-22-33-44-55") is True
    assert is_valid_mac("AA:BB:CC:DD:EE:FF") is True
    assert is_valid_mac("00:11:22:33:44") is False
    assert is_valid_mac("zz:11:22:33:44:55") is False
    assert is_valid_mac("") is False


def test_is_gratuitous_arp():
    # psrc == pdst is gratuitous
    assert is_gratuitous_arp(1, "192.168.1.10", "192.168.1.10", "00:11:22:33:44:55", "00:00:00:00:00:00") is True
    assert is_gratuitous_arp(2, "192.168.1.10", "192.168.1.10", "00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff") is True

    # Broadcast target MAC on reply is gratuitous
    assert is_gratuitous_arp(2, "192.168.1.1", "192.168.1.10", "00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff") is True

    # Standard unicast reply is NOT gratuitous
    assert is_gratuitous_arp(2, "192.168.1.1", "192.168.1.10", "00:11:22:33:44:55", "00:aa:bb:cc:dd:ee") is False


def test_parse_arp_packet_dict():
    pkt_dict = {
        "op": 1,
        "src_ip": "192.168.1.50",
        "src_mac": "00:1A:2B:3C:4D:5E",
        "dst_ip": "192.168.1.1",
        "dst_mac": "00:00:00:00:00:00",
        "time": 1700000000.0,
    }
    event = parse_arp_packet(pkt_dict)
    assert event is not None
    assert event.src_ip == "192.168.1.50"
    assert event.src_mac == "00:1a:2b:3c:4d:5e"  # normalized to lowercase
    assert event.opcode == 1
    assert event.is_gratuitous is False


def test_parse_arp_packet_malformed():
    # Invalid IP
    assert parse_arp_packet({"op": 1, "src_ip": "999.999.999.999", "src_mac": "00:11:22:33:44:55"}) is None
    # Invalid MAC
    assert parse_arp_packet({"op": 1, "src_ip": "192.168.1.1", "src_mac": "not-a-mac"}) is None
    # Unsupported opcode
    assert parse_arp_packet({"op": 99, "src_ip": "192.168.1.1", "src_mac": "00:11:22:33:44:55"}) is None
    # None or non-dict/non-packet
    assert parse_arp_packet(None) is None
    assert parse_arp_packet("random string") is None
