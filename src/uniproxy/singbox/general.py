from __future__ import annotations

from collections.abc import Sequence

from attrs import define, field

from uniproxy.versions import version_info

from .base import AbstractSingBox
from .certificate import Certificate
from .certificate_providers import CertificateProvider
from .dns import DNS
from .endpoints import Endpoint
from .experimental import Experimental
from .http_clients import HttpClient
from .inbounds import Inbound
from .outbounds import Outbound
from .route import Route
from .services import Service
from .shared import DialFieldsMixin, NetworkNamespace
from .typing import LogLevel


@define
class SingBoxConfig(AbstractSingBox):
    """
    `sing-box` uses JSON for configuration files.

    References:

    1. https://sing-box.sagernet.org/configuration/
    """

    inbounds: Sequence[Inbound] | None = None
    """Inbound listeners that accept connections."""

    outbounds: Sequence[Outbound] | None = None
    """Outbound destinations and proxy groups."""

    route: Route | None = None
    """Traffic routing rules and defaults."""

    dns: DNS | None = None
    """DNS servers, rules, and cache settings."""

    http_clients: Sequence[HttpClient] | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """Named HTTP clients that other options can reference by tag."""

    certificate: Certificate | None = field(
        default=None, metadata=version_info(since=(1, 12, 0))
    )
    """Trust stores and additional CA certificates."""

    certificate_providers: Sequence[CertificateProvider] | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """Named providers that supply TLS certificates."""

    endpoints: Sequence[Endpoint] | None = field(
        default=None, metadata=version_info(since=(1, 11, 0))
    )
    """Network endpoints that can act as both inbounds and outbounds."""

    services: Sequence[Service] | None = field(
        default=None, metadata=version_info(since=(1, 12, 0))
    )
    """Auxiliary services provided by sing-box."""

    log: Log | None = None
    """Logging settings."""

    ntp: NTP | None = None
    """Built-in NTP client settings."""

    experimental: Experimental | None = None
    """Optional APIs, persistent cache, and runtime debugging settings."""

    network_namespaces: Sequence[NetworkNamespace] | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """Named Linux network namespaces for listeners and dialers."""

    schema: str | None = field(default=None, metadata={"name": "$schema"})
    """JSON Schema URL for editor validation and completion."""


@define
class Log(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/log/
    """

    disabled: bool | None = None
    """Disable logging, no output after start."""

    level: LogLevel | None = None
    """Log level."""

    output: str | None = None
    """Output file path. Will not write log to console after enable."""

    timestamp: bool | None = None
    """Add time to each line."""


@define
class NTP(DialFieldsMixin, AbstractSingBox):
    """
    Built-in NTP client service.

    If enabled, it will provide time for protocols like TLS/Shadowsocks/VMess,
    which is useful for environments where time synchronization is not possible.

    References:

    1. https://sing-box.sagernet.org/configuration/ntp/
    """

    enabled: bool | None = None
    """Enable NTP service."""

    server: str | None = None
    """NTP server address."""

    server_port: int | None = None
    """NTP server port."""

    interval: str | None = None
    """Time synchronization interval."""

    write_to_system: bool | None = None
    """Set the system clock from NTP responses."""
