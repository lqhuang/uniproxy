from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Literal, NewType, assert_never

from attrs import define

from .base import BaseHttpClient
from .shared import DialFieldsMixin

if TYPE_CHECKING:
    from .shared import OutboundTLS

HttpClientTag = NewType("HttpClientTag", str)


def maybe_from_http_client_or_tagstr(
    x: HttpClient | str | None,
) -> HttpClientTag | None:
    match x:
        case None:
            return None
        case BaseHttpClient() as hc:
            return HttpClientTag(hc.tag)
        case str():
            return HttpClientTag(x)
        case _:
            assert_never(x)


@define(slots=False)
class _HttpClientMixin:
    engine: Literal["go", "apple"] | None = None
    """
    HTTP engine to use.

    Values:

    - `go` (default)
    - `apple`
    """

    disable_version_fallback: bool | None = None
    """
    Disable automatic fallback to lower HTTP version.
    """

    tls: OutboundTLS | None = None
    """Outbound TLS settings for HTTPS requests."""

    headers: Mapping[str, str] | None = None
    """Additional headers to add to each request."""


@define
class Http1Client(DialFieldsMixin, _HttpClientMixin, BaseHttpClient):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/http-client/#version
    """

    version: Literal[1] = 1
    """HTTP version 1."""


@define(slots=False)
class Http2FieldsMixin:
    idle_timeout: str | None = None
    """
    Idle connection timeout, in golang's Duration format.
    """

    keep_alive_period: str | None = None
    """
    Keep alive period, in golang's Duration format.
    """

    stream_receive_window: str | None = None
    """
    HTTP2 stream-level flow-control receive window size.

    Accepts memory size format, e.g. "64 MB".
    """

    connection_receive_window: str | None = None
    """
    HTTP2 connection-level flow-control receive window size.

    Accepts memory size format, e.g. "64 MB".
    """

    max_concurrent_streams: int | None = None
    """The maximum number of concurrent streams the client can open."""


@define
class Http2Client(DialFieldsMixin, _HttpClientMixin, Http2FieldsMixin, BaseHttpClient):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/http-client/#http2-fields
    """

    version: Literal[2] = 2
    """HTTP version."""


@define(slots=False)
class QuicFieldsMixin:
    initial_packet_size: int | None = None
    """Initial QUIC packet size."""

    disable_path_mtu_discovery: bool | None = None
    """Disable QUIC path MTU discovery."""


@define
class Http3Client(
    DialFieldsMixin, _HttpClientMixin, Http2FieldsMixin, QuicFieldsMixin, BaseHttpClient
):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/http-client/#quic-fields
    """

    version: Literal[3] = 3
    """HTTP version."""


type HttpClient = Http1Client | Http2Client | Http3Client
