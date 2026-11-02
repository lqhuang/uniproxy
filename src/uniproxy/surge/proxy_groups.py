from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from itertools import chain

from attrs import define

from uniproxy.uniproxy.proxy_groups import FallBackGroup as UniproxyFallBackGroup
from uniproxy.uniproxy.proxy_groups import LoadBalanceGroup as UniproxyLoadBalanceGroup
from uniproxy.uniproxy.proxy_groups import SelectGroup as UniproxySelectGroup
from uniproxy.uniproxy.proxy_groups import UniproxyProxyGroup
from uniproxy.uniproxy.proxy_groups import UrlTestGroup as UniproxyUrlTestGroup
from uniproxy.uniproxy.typing import GroupType as UniproxyGroupType

from .base import BaseProxyGroup

__all__ = [
    "FallBackGroup",
    "LoadBalanceGroup",
    "SelectGroup",
    "UrlTestGroup",
    "make_proxy_group_from_uniproxy",
]


@define
class SelectGroup(BaseProxyGroup):
    type: Literal["select"] = "select"

    @classmethod
    def from_uniproxy(cls, proxy_group: UniproxySelectGroup, **kwargs) -> SelectGroup:
        proxies = tuple(chain(proxy_group.proxies or [], proxy_group.providers or []))
        return cls(
            name=proxy_group.name,
            # FIXME: convert from UniproxyProtocol into SurgeProtocol
            proxies=tuple(str(i) for i in proxies),
            type=proxy_group.type,
        )

    def __attrs_asdict__(self):
        return {self.name: f"{self.type}, {self.proxies_opts}"}


@define
class UrlTestGroup(BaseProxyGroup):
    interval: float | None = None  # 60  # seconds
    tolerance: float | None = None  # 300  # milliseconds
    timeout: float | None = None  # 5  # seconds
    evaluate_before_use: bool | None = None
    """
    By default, when the Automatic Testing policy group is used for the first
    time, in order not to affect the request, it will first access using the
    first policy in the policy group while triggering a test of the policy group.

    If this option is enabled, then when using the Automatic Testing policy
    group for the first time, it will trigger a test of the policy group and
    wait until testing is finished before making requests with selected results.
    """

    type: Literal["url-test"] = "url-test"

    def __attrs_asdict__(self):
        opts = ", ".join(
            f"{k}={v}"
            for k, v in {
                "interval": self.interval,
                "tolerance": self.tolerance,
                "timeout": self.timeout,
            }.items()
            if v
        )

        return {
            self.name: ", ".join(v for v in (self.type, self.proxies_opts, opts) if v)
        }

    @classmethod
    def from_uniproxy(cls, proxy_group: UniproxyUrlTestGroup, **kwargs) -> UrlTestGroup:
        proxies = chain(proxy_group.proxies or [], proxy_group.providers or [])
        return cls(
            name=proxy_group.name,
            # FIXME: convert from UniproxyProtocol into SurgeProtocol
            proxies=tuple(str(i) for i in proxies),
            interval=proxy_group.interval,
            timeout=None if proxy_group.timeout is None else proxy_group.timeout / 1000,
            tolerance=proxy_group.tolerance,
        )


@define
class FallBackGroup(BaseProxyGroup):
    interval: float | None = None  # 120  # milliseconds
    timeout: float | None = None  # 5  # seconds

    type: Literal["fallback"] = "fallback"

    def __attrs_asdict__(self):
        opts = ", ".join(
            f"{k}={v}"
            for k, v in {"interval": self.interval, "timeout": self.timeout}.items()
            if v
        )
        return {
            self.name: ", ".join(v for v in (self.type, self.proxies_opts, opts) if v)
        }

    @classmethod
    def from_uniproxy(
        cls, proxy_group: UniproxyFallBackGroup, **kwargs
    ) -> FallBackGroup:
        proxies = chain(proxy_group.proxies or [], proxy_group.providers or [])
        return cls(
            name=proxy_group.name,
            # FIXME: convert from UniproxyProtocol into SurgeProtocol
            proxies=tuple(str(i) for i in proxies),
            interval=proxy_group.interval,
            timeout=proxy_group.timeout / 1000 if proxy_group.timeout else None,
        )


@define
class LoadBalanceGroup(BaseProxyGroup):
    persistent: bool = False

    type: Literal["load-balance"] = "load-balance"

    def __attrs_asdict__(self):
        opts = f"persistent={str(self.persistent).lower()}"
        return {
            self.name: ", ".join(v for v in (self.type, self.proxies_opts, opts) if v)
        }

    @classmethod
    def from_uniproxy(
        cls, proxy_group: UniproxyLoadBalanceGroup, **kwargs
    ) -> LoadBalanceGroup:
        proxies = chain(proxy_group.proxies or [], proxy_group.providers or [])
        return cls(
            name=proxy_group.name,
            # FIXME: convert from UniproxyProtocol into SurgeProtocol
            proxies=tuple(str(i) for i in proxies),
            persistent=proxy_group.strategy == "consistent-hashing",
        )


type SurgeProxyGroup = SelectGroup | UrlTestGroup | FallBackGroup | LoadBalanceGroup

_SURGE_MAPPER: Mapping[UniproxyGroupType, type[SurgeProxyGroup]] = {
    "select": SelectGroup,
    "url-test": UrlTestGroup,
    "load-balance": LoadBalanceGroup,
    "fallback": FallBackGroup,
}


def make_proxy_group_from_uniproxy(
    proxy_group: UniproxyProxyGroup, **kwargs
) -> SurgeProxyGroup:
    try:
        return _SURGE_MAPPER[proxy_group.type].from_uniproxy(proxy_group, **kwargs)
    except KeyError:
        raise NotImplementedError(
            f"Unknown protocol type: '{proxy_group.type}' when transforming uniproxy proxy group to surge proxy group."
        )
