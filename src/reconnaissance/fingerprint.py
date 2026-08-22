import subprocess
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from scapy.all import IP, TCP, sr1

@dataclass
class HostResult:
    ip: str
    status: str
    method: str | None = None
    response_time: float | None = None

@dataclass
class FingerprintResult:
    ip: str
    observed_ttl: int | None = None
    estimated_initial_ttl: int | None = None
    ip_flags: str | None = None
    tcp_flags: str | None = None
    tcp_window: int | None = None
    tcp_options: list[Any] = field(default_factory=list)


KNOWN_FINGERPRINTS = {
    "Windows": FingerprintResult(
        ip="reference",
        observed_ttl=128,
        estimated_initial_ttl=128,
        ip_flags="DF",
        tcp_flags="SA",
        tcp_window=65535,
        tcp_options=[("MSS", 65495)]
    ),

    "Linux": FingerprintResult(
        ip="reference",
        observed_ttl=64,
        estimated_initial_ttl=64,
        ip_flags="DF",
        tcp_flags="SA",
        tcp_window=64240,
        tcp_options=[("MSS", 1460)]
    )
}


def discover_host(ip, port=80, timeout=1):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)

    start = time.perf_counter()

    try:
        s.connect((ip, port))

        elapsed = time.perf_counter() - start

        return HostResult(
            ip=ip,
            status="alive",
            method="TCP",
            response_time=elapsed
        )

    except ConnectionRefusedError:
        elapsed = time.perf_counter() - start

        return HostResult(
            ip=ip,
            status="alive",
            method="TCP",
            response_time=elapsed
        )

    except socket.timeout:
        return HostResult(
            ip=ip,
            status="unknown",
            method="TCP"
        )

    except OSError:
        return HostResult(
            ip=ip,
            status="unknown",
            method="TCP"
        )

    finally:
        s.close()

def get_ttl(ip):
    try:
        result = subprocess.run(
            ["ping", "-n", "1", ip],
            capture_output=True,
            text=True,
            timeout=5
        )

        if result.returncode != 0:
            return None

        match = re.search(
            r"TTL[=\s](\d+)",
            result.stdout,
            re.IGNORECASE
        )

        if match:
            return int(match.group(1))

        return None

    except subprocess.TimeoutExpired:
        return None

    except OSError:
        return None


def estimate_initial_ttl(observed_ttl):
    common_ttls = [32, 64, 128, 255]

    for ttl in common_ttls:
        if observed_ttl <= ttl:
            return ttl

    return None


def get_ttl_info(ip):
    observed_ttl = get_ttl(ip)

    if observed_ttl is None:
        return None

    return {
        "observed_ttl": observed_ttl,
        "estimated_initial_ttl": estimate_initial_ttl(observed_ttl)
    }

def compare_fingerprints(first, second):
    ttl_similarity = compare_ttl(first, second)
    window_similarity = compare_window(first, second)
    option_similarity = compare_tcp_options(first, second)

    return {
        "ttl": {
            "first": first.estimated_initial_ttl,
            "second": second.estimated_initial_ttl,
            "similarity": float(ttl_similarity)
        },

        "ip_flags": {
            "first": first.ip_flags,
            "second": second.ip_flags,
            "similarity": (
                1.0 if first.ip_flags == second.ip_flags else 0.0
            )
        },

        "tcp_flags": {
            "first": first.tcp_flags,
            "second": second.tcp_flags,
            "similarity": (
                1.0 if first.tcp_flags == second.tcp_flags else 0.0
            )
        },

        "tcp_window": {
            "first": first.tcp_window,
            "second": second.tcp_window,
            "similarity": float(window_similarity)
        },

        "tcp_options": {
            "first": first.tcp_options,
            "second": second.tcp_options,
            "similarity": float(option_similarity)
        }
    }

def compare_ttl(first, second):
    if first.estimated_initial_ttl is None or second.estimated_initial_ttl is None:
        return 0

    return 1 if first.estimated_initial_ttl == second.estimated_initial_ttl else 0


def compare_window(first, second, tolerance=0.10):
    if first.tcp_window is None or second.tcp_window is None:
        return 0

    difference = abs(first.tcp_window - second.tcp_window)

    allowed_difference = second.tcp_window * tolerance

    if difference <= allowed_difference:
        return 1

    return 0


def calculate_similarity_score(target, reference):
    weights = {
        "ttl": 4,
        "ip_flags": 1,
        "tcp_flags": 1,
        "tcp_window": 2,
        "tcp_options": 3
    }

    score = 0
    max_score = sum(weights.values())

    score += compare_ttl(target, reference) * weights["ttl"]

    if target.ip_flags == reference.ip_flags:
        score += weights["ip_flags"]

    if target.tcp_flags == reference.tcp_flags:
        score += weights["tcp_flags"]

    score += compare_window(target, reference) * weights["tcp_window"]

    score += compare_tcp_options(target, reference) * weights["tcp_options"]

    return score / max_score


def identify_os(target):
    scores = {}
    evidence = {}

    for os_name, reference in KNOWN_FINGERPRINTS.items():
        scores[os_name] = calculate_similarity_score(
            target,
            reference
        )

        evidence[os_name] = compare_fingerprints(
            target,
            reference
        )

    best_match = max(scores, key=scores.get)

    return {
        "os_guess": best_match,
        "confidence": scores[best_match],
        "scores": scores,
        "evidence": evidence
    }

def compare_tcp_options(first, second):
    if not first.tcp_options or not second.tcp_options:
        return 0.0

    first_options = dict(first.tcp_options)
    second_options = dict(second.tcp_options)

    all_option_names = set(first_options) | set(second_options)

    if not all_option_names:
        return 0.0

    score = 0.0

    for option in all_option_names:
        if option not in first_options or option not in second_options:
            continue

        # Option exists in both fingerprints
        if option == "MSS":
            first_mss = first_options[option]
            second_mss = second_options[option]

            difference = abs(first_mss - second_mss)
            max_value = max(first_mss, second_mss)

            if max_value == 0:
                score += 1.0
            else:
                similarity = 1 - (difference / max_value)

                # Prevent negative similarity
                score += max(0.0, similarity)

        else:
            # For options without a numerical value, presence is enough
            score += 1.0

    return score / len(all_option_names)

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

def analyze_host(ip, port=80, timeout=1):
    host_result = discover_host(ip, port, timeout)


    if host_result.status != "alive":
        return {
            "host": host_result,
            "fingerprint": None,
            "os": None
        }


    fingerprint = collect_tcp_fingerprint(ip, port)


    if fingerprint is None:
        return {
            "host": host_result,
            "fingerprint": None,
            "os": None
        }


    os_result = identify_os(fingerprint)

    return {
        "host": host_result,
        "fingerprint": fingerprint,
        "os": os_result
    }

