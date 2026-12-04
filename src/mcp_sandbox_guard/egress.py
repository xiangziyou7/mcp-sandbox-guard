"""Offline destination admission for outbound tool calls."""

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass, field, fields
from typing import ClassVar, Literal
from urllib.parse import urlsplit

from pydantic import ConfigDict

from ._core import sha256_canonical
from .policy_firewall import _HOST, _NUMERIC

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class EgressPolicy:
    __pydantic_config__: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    default_action: Literal["deny", "allow"] = "deny"
    allowed_schemes: tuple[str, ...] = ("https",)
    allowed_domains: tuple[str, ...] = ()
    denied_domains: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = (443,)
    block_private_ips: bool = True
    block_link_local: bool = True
    block_userinfo_in_url: bool = True
    block_non_ascii_host: bool = True
    max_url_length: int = 2048

    def __post_init__(self) -> None:
        if self.default_action not in ("deny", "allow"):
            raise ValueError("Unknown default action")
        if type(self.max_url_length) is not int or self.max_url_length < 1:
            raise ValueError("Expected a positive URL length")
        for entries in (self.allowed_schemes, self.allowed_domains, self.denied_domains):
            if not isinstance(entries, tuple) or not all(isinstance(v, str) and v for v in entries):
                raise ValueError("Expected a tuple of nonempty strings")
        if not isinstance(self.allowed_ports, tuple) or any(
            type(port) is not int or not 1 <= port <= 65535 for port in self.allowed_ports
        ):
            raise ValueError("Invalid policy port")
        if not all(
            type(v) is bool
            for v in (
                self.block_private_ips,
                self.block_link_local,
                self.block_userinfo_in_url,
                self.block_non_ascii_host,
            )
        ):
            raise ValueError("Expected boolean egress flags")


@dataclass(frozen=True)
class EgressDecision:
    url: str
    allowed: bool
    normalized_host: str
    scheme: str
    port: int | None
    reason_codes: tuple[str, ...]
    schema_version: Literal["1.2.0"] = field(default="1.2.0", init=False)
    decision_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        payload = {
            f.name: getattr(self, f.name) for f in fields(self) if f.name != "decision_sha256"
        }
        object.__setattr__(self, "decision_sha256", sha256_canonical(payload))


def _ip_reason(address: _Address, policy: EgressPolicy) -> str | None:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return "ipv4_mapped"
    if address.is_link_local:
        return "link_local" if policy.block_link_local else None
    if policy.block_link_local and str(address) == "fd00:ec2::254":
        return "link_local"
    if policy.block_private_ips:
        if address.is_loopback:
            return "loopback"
        if not address.is_global or address.is_multicast:
            return "private_ip"
    return None


def _normalized_host(host: str) -> str:
    # Apply IDNA only when needed. ASCII IPv6 literals can exceed one DNS label.
    if not host.isascii():
        host = host.encode("idna").decode("ascii")
    return host.lower().removesuffix(".")


def _domain_matches(host: str, domains: tuple[str, ...], *, literal: bool) -> bool:
    for entry in domains:
        domain = _normalized_host(entry)
        if literal and ":" in domain:
            domain = str(ipaddress.IPv6Address(domain))
        if host == domain or (
            not literal and _HOST.fullmatch(domain) and host.endswith("." + domain)
        ):
            return True
    return False


def evaluate_egress_url(
    url: str, policy: EgressPolicy, *, resolved_ips: Sequence[str] = ()
) -> EgressDecision:
    """Check an exact URL and every caller-supplied address without resolving a name."""
    reasons: set[str] = set()
    scheme = host = ""
    port = None
    try:
        if len(url) > policy.max_url_length:
            return EgressDecision(url, False, "", "", None, ("url_too_long",))
        if any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
            raise ValueError("Whitespace or control in URL")
        parts = urlsplit(url)
        scheme = parts.scheme
        authority = parts.netloc
        if not parts.hostname or "\\" in authority:
            raise ValueError("Malformed authority")
        raw_host = authority.rsplit("@", 1)[-1]
        if "@" in authority and policy.block_userinfo_in_url:
            reasons.add("userinfo")
        if not raw_host.isascii() and policy.block_non_ascii_host:
            reasons.add("non_ascii_host")
        if "%" in raw_host or raw_host.endswith(":"):
            raise ValueError("Encoded host, scope identifier or empty port")
        host = _normalized_host(parts.hostname)
        port = parts.port
        if port is None:
            port = {"https": 443, "http": 80}.get(scheme)
        if scheme not in policy.allowed_schemes:
            reasons.add("scheme_denied")
        if port not in policy.allowed_ports:
            reasons.add("port_denied")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if ("[" in raw_host or "]" in raw_host) and (
            not isinstance(address, ipaddress.IPv6Address)
            or not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", raw_host)
        ):
            raise ValueError("Malformed IP literal")
        if address is not None:
            host = str(address)
            reason = _ip_reason(address, policy)
            if reason:
                reasons.add(reason)
        elif _NUMERIC.fullmatch(host):
            reasons.add("noncanonical_ipv4")
        elif not _HOST.fullmatch(host):
            reasons.add("invalid_host")
        elif policy.block_private_ips and (host == "localhost" or host.endswith(".localhost")):
            reasons.add("loopback")
        if _domain_matches(host, policy.denied_domains, literal=address is not None):
            reasons.add("domain_denied")
        elif policy.default_action == "deny" and not _domain_matches(
            host, policy.allowed_domains, literal=address is not None
        ):
            reasons.add("domain_not_allowed")
        for supplied in resolved_ips:
            try:
                if "%" in supplied:
                    raise ValueError("Scoped address")
                reason = _ip_reason(ipaddress.ip_address(supplied), policy)
            except ValueError:
                reasons.add("invalid_resolved_ip")
            else:
                if reason:
                    reasons.add(reason)
    except ValueError:
        reasons.add("invalid_url")
    return EgressDecision(
        url, not reasons, host, scheme, port, tuple(sorted(reasons)) or ("allowed",)
    )
