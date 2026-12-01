from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, NamedTuple, assert_never
from uniproxy.typing import Backend

from itertools import chain

from uniproxy.routing import ClashRouting, SingBoxRouting, SurgeRouting
from uniproxy.singbox.dns import DnsServer, DnsServerTag, from_dns_server_or_tagstr
from uniproxy.singbox.dns_rules import DnsAction, DnsRouteAction
from uniproxy.singbox.route import RuleSet
from uniproxy.singbox.route_rules import RouteAction, RouteRouteAction
from uniproxy.uniproxy.rules import UniproxyRule

from .rules.mihomo import mihomo_rules_from_uniproxy
from .rules.singbox import singbox_route_rule_from_uniproxy
from .rules.surge import surge_rules_from_uniproxy

if TYPE_CHECKING:
    from uniproxy.routing import PolicyRouting


def surge_routing_from_uniproxy(rules: Sequence[UniproxyRule]) -> SurgeRouting:
    return SurgeRouting(
        rules=tuple(
            chain.from_iterable(surge_rules_from_uniproxy(rule) for rule in rules)
        )
    )


def mihomo_routing_from_uniproxy(rules: Sequence[UniproxyRule]) -> ClashRouting:
    return ClashRouting(
        rules=tuple(
            chain.from_iterable(mihomo_rules_from_uniproxy(rule) for rule in rules)
        )
    )


def make_routing_from_uniproxy_rules(
    backend: Backend,
    rules: Sequence[UniproxyRule],
    *,
    dns_server: DnsServer | DnsServerTag | None = None,
) -> PolicyRouting:
    if backend == "surge":
        return surge_routing_from_uniproxy(rules)
    elif backend == "mihomo":
        return mihomo_routing_from_uniproxy(rules)
    elif backend == "sing-box":
        assert dns_server is not None
        return singbox_routing_from_uniproxy(rules, dns_server=dns_server)
    else:
        assert_never(backend)


def singbox_routing_from_uniproxy(
    rules: Sequence[UniproxyRule],
    *,
    dns_server: DnsServer | DnsServerTag,
    # merge_same_policy: bool = True,  # TODO
) -> SingBoxRouting:
    route_rules: list[RouteAction] = []
    dns_rules: list[DnsRouteAction] = []

    for rule in rules:
        route_rule = singbox_route_rule_from_uniproxy(rule)
        route_rules.append(route_rule)
        if isinstance(route_rule, RouteRouteAction) and (
            route_rule.domain
            or route_rule.domain_suffix
            or route_rule.domain_keyword
            or route_rule.domain_regex
        ):
            dns_rules.append(
                DnsRouteAction(
                    server=from_dns_server_or_tagstr(dns_server),
                    domain=route_rule.domain,
                    domain_suffix=route_rule.domain_suffix,
                    domain_keyword=route_rule.domain_keyword,
                    domain_regex=route_rule.domain_regex,
                )
            )

    return SingBoxRouting(route_rules=tuple(route_rules), dns_rules=tuple(dns_rules))


class SingBoxRoutingExport(NamedTuple):
    route_rules: Sequence[RouteAction]
    dns_rules: Sequence[DnsAction]
    rule_sets: Sequence[RuleSet]
