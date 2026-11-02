from __future__ import annotations

from collections.abc import Sequence
from typing import assert_never

from warnings import deprecated

from uniproxy.singbox.route_rules import (
    BaseRouteAction,
    RouteAction,
    RouteRejectAction,
    RouteRouteAction,
)
from uniproxy.uniproxy.base import BaseRule as UniproxyBaseRule
from uniproxy.uniproxy.rules import (
    DomainGroupRule,
    DomainKeywordGroupRule,
    DomainKeywordRule,
    DomainRule,
    DomainSuffixGroupRule,
    DomainSuffixRule,
    GeoIPRule,
    IPCidr6GroupRule,
    IPCidr6Rule,
    IPCidrGroupRule,
    IPCidrRule,
    ProcessNameRule,
    UniproxyRule,
    UserAgentRule,
)
from uniproxy.uniproxy.rules import FinalRule as UniproxyFinalRule
from uniproxy.utils import maybe_flatmap_to_str


def unify_mixed_route_rules(
    rules: Sequence[RouteAction | UniproxyRule],
) -> Sequence[RouteAction]:
    out_rules: list[RouteAction] = []
    for r in rules:
        if isinstance(r, BaseRouteAction):
            out_rules.append(r)
        elif isinstance(r, UniproxyFinalRule):
            pass
        elif isinstance(r, UniproxyBaseRule):
            # pyrefly: ignore [deprecated]
            out_rules.append(singbox_route_rule_from_uniproxy(r))
        else:
            assert_never(r)
            raise TypeError(f"Unexpected rule type: {type(r)} ({r!r})")
    return out_rules


@deprecated(
    "`singbox_route_rule_from_uniproxy` is deprecated and will be removed in future versions."
)
def singbox_route_rule_from_uniproxy(rule: UniproxyRule) -> RouteAction:
    if not isinstance(rule, UniproxyBaseRule):
        raise TypeError(f"Expected type of Uniproxy Rules, got {type(rule)}")
    if isinstance(rule, UniproxyFinalRule):
        raise TypeError(f"Final rule is not expected here, got {type(rule)}")

    if str(rule.policy).upper() == "REJECT":
        return RouteRejectAction(domain_suffix=maybe_flatmap_to_str(rule.matcher))
    elif str(rule.policy).upper() == "REJECT-DROP":
        return RouteRejectAction(
            domain_suffix=maybe_flatmap_to_str(rule.matcher), method="drop"
        )
    else:
        ...  # continue to pattern matching

    match rule:
        case (
            DomainRule(matcher=matcher, policy=policy)
            | DomainGroupRule(matcher=matcher, policy=policy)
        ):
            return RouteRouteAction(outbound=str(policy), domain=matcher)
        case (
            DomainSuffixRule(matcher=matcher, policy=policy)
            | DomainSuffixGroupRule(matcher=matcher, policy=policy)
        ):
            return RouteRouteAction(outbound=str(policy), domain_suffix=matcher)
        case (
            DomainKeywordRule(matcher=matcher, policy=policy)
            | DomainKeywordGroupRule(matcher=matcher, policy=policy)
        ):
            return RouteRouteAction(outbound=str(policy), domain_keyword=matcher)
        case (
            IPCidrRule(matcher=matcher, policy=policy)
            | IPCidrGroupRule(matcher=matcher, policy=policy)
            | IPCidr6Rule(matcher=matcher, policy=policy)
            | IPCidr6GroupRule(matcher=matcher, policy=policy)
        ):
            return RouteRouteAction(outbound=str(policy), ip_cidr=matcher)
        case GeoIPRule(matcher=matcher, policy=policy):
            # TODO: add extra opts to give a prefix or suffix
            return RouteRouteAction(
                outbound=str(policy), rule_set=f"rs-geoip-{matcher}".lower()
            )
        case ProcessNameRule(matcher=matcher, policy=policy):
            return RouteRouteAction(outbound=str(policy), process_name=matcher)
        case UserAgentRule(matcher=matcher, policy=policy):
            return RouteRouteAction(
                outbound=str(policy), rule_set=f"rs-useragent-{matcher}"
            )
        # case (
        #     RuleSetRule(matcher, policy) | DomainSetRule(matcher=matcher, policy=policy)
        # ):
        #     matcher = str(matcher)
        #     if matcher.startswith("http") and "://" in matcher:
        #         raise ValueError(
        #             f"Direct URL ({matcher}) is not supported currently while transforming from uniproxy external rule to sing-box rule"
        #         )
        #     return RouteAction(outbound=str(policy), rule_set=matcher)
        case _:
            print(rule)
            raise ValueError(f"Unsupported rule type yet: {type(rule)}")
