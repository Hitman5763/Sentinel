from scapy.all import IP, TCP, sr1

from fingerprint import FingerprintResult, estimate_initial_ttl


def collect_tcp_fingerprint(ip, port):
    # Construct TCP SYN probe
    packet = IP(dst=ip) / TCP(
        dport=port,
        flags="S"
    )

    # Send the probe and wait for the first response
    response = sr1(
        packet,
        timeout=2,
        verbose=0
    )

    # No response
    if response is None:
        return None

    # Make sure the response contains both IP and TCP layers
    if not response.haslayer(IP) or not response.haslayer(TCP):
        return None

    ip_layer = response[IP]
    tcp_layer = response[TCP]

    # Extract target-side TTL
    observed_ttl = ip_layer.ttl

    # Build structured fingerprint evidence
    return FingerprintResult(
        ip=ip,
        observed_ttl=observed_ttl,
        estimated_initial_ttl=estimate_initial_ttl(observed_ttl),
        ip_flags=str(ip_layer.flags),
        tcp_flags=str(tcp_layer.flags),
        tcp_window=tcp_layer.window,
        tcp_options=tcp_layer.options
    )


# Test
result = collect_tcp_fingerprint(
    "127.0.0.1",
    9000
)


if result is None:
    print("No fingerprint response received")
else:
    print(result)