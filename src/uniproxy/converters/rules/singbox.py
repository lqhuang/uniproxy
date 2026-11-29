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

    policy = str(rule.policy)
    match policy.upper():
        case "REJECT":
            action = RouteRejectAction()
        case "REJECT-DROP":
            action = RouteRejectAction(method="drop")
        case _:
            action = RouteRouteAction(outbound=policy)

    match rule:
        case DomainRule() | DomainGroupRule():
            action.domain = rule.matcher
        case DomainSuffixRule() | DomainSuffixGroupRule():
            action.domain_suffix = rule.matcher
        case DomainKeywordRule() | DomainKeywordGroupRule():
            action.domain_keyword = rule.matcher
        case IPCidrRule() | IPCidrGroupRule() | IPCidr6Rule() | IPCidr6GroupRule():
            action.ip_cidr = rule.matcher
        case GeoIPRule():
            # TODO: add extra opts to give a prefix or suffix
            action.rule_set = f"rs-geoip-{rule.matcher}".lower()
        case ProcessNameRule():
            action.process_name = rule.matcher
        case UserAgentRule():
            action.rule_set = f"rs-useragent-{rule.matcher}"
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
    return action
