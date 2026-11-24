from __future__ import annotations

from typing import ClassVar, override

from abc import ABC

from attrs import define

from uniproxy.abc import BaseTaggable
from uniproxy.versions import VersionInfo


class AbstractSingBox(ABC):
    """
    Abstract SingBox Class

    All sing-box classes should inherit from this class.
    """

    __uniproxy_impl__: ClassVar[str] = "sing-box"
    """Library marker identifying the sing-box implementation; not a configuration key."""

    __version_info__: ClassVar[VersionInfo] = {}


@define(slots=False)
class BaseOutbound(BaseTaggable, AbstractSingBox):
    tag: str
    """Outbound tag used to reference this outbound."""

    @property
    @override
    def to_tag(self) -> str:
        return self.tag


@define(slots=False)
class BaseInbound(BaseTaggable, AbstractSingBox):
    tag: str
    """Inbound tag used to reference this inbound."""

    @property
    @override
    def to_tag(self) -> str:
        return self.tag


@define(slots=False)
class BaseEndpoint(BaseTaggable, AbstractSingBox):
    tag: str
    """Endpoint tag used to reference this endpoint."""

    @property
    @override
    def to_tag(self) -> str:
        return self.tag


@define(slots=False)
class BaseDnsServer(BaseTaggable, AbstractSingBox):
    tag: str
    """DNS server tag used to reference this server."""

    @property
    @override
    def to_tag(self) -> str:
        return self.tag


@define(slots=False)
class BaseDnsAction(AbstractSingBox):
    __version_info__: ClassVar[VersionInfo] = {"since": (1, 11, 0)}


@define(slots=False)
class BaseRouteAction(AbstractSingBox):
    __version_info__: ClassVar[VersionInfo] = {"since": (1, 11, 0)}


@define(slots=False)
class BaseRuleSet(BaseTaggable, AbstractSingBox):
    __version_info__: ClassVar[VersionInfo] = {"since": (1, 8, 0)}

    tag: str
    """Rule-set tag used to reference this rule set."""

    @property
    @override
    def to_tag(self) -> str:
        return self.tag


@define(slots=False)
class BaseService(BaseTaggable, AbstractSingBox):
    __version_info__: ClassVar[VersionInfo] = {"since": (1, 12, 0)}

    tag: str
    """Service tag used to reference this service."""

    @property
    @override
    def to_tag(self) -> str:
        return self.tag


@define(slots=False)
class BaseCertificateProvider(BaseTaggable, AbstractSingBox):
    __version_info__: ClassVar[VersionInfo] = {"since": (1, 14, 0)}

    tag: str
    """Certificate provider tag used to reference this provider."""

    @property
    @override
    def to_tag(self) -> str:
        return self.tag
