import subprocess
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class FingerprintResult:
    ip: str
    observed_ttl: int | None = None
    estimated_initial_ttl: int | None = None
    ip_flags: str | None = None
    tcp_flags: str | None = None
    tcp_window: int | None = None
    tcp_options: list[Any] = field(default_factory=list)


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