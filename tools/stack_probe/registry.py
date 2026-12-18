# ruff: noqa: UP006, UP031, UP035, UP045
"""Public probe names and selection independent of Docker."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Set

from tools.stack_probe import amounts, hooks, listeners, network, pages, signer, topology
from tools.stack_probe.access import StackAccess
from tools.stack_probe.core import Result, StackProbeOptions, outcome

ProbeFunction = Callable[[StackAccess, Dict, Optional[StackProbeOptions]], Result]


@dataclass(frozen=True)
class Probe:
    rule: int
    name: str
    description: str
    function: ProbeFunction


PROBES = (
    Probe(7, "topology.running-set", "Running project containers are declared", topology.running_set),
    Probe(7, "topology.memberships", "Container networks equal service declarations", topology.memberships),
    Probe(7, "topology.networks", "Attached networks are declared and internal except edge", topology.networks),
    Probe(7, "topology.volumes", "Volume holders and access match; bind and socket mounts absent", topology.volumes),
    Probe(7, "topology.publication", "Only edge-proxy publishes the declared loopback ports", topology.publication),
    Probe(7, "topology.hardening", "Users, rootfs, capabilities, privileges and limits match", topology.hardening),
    Probe(
        8, "reachability.matrix",
        "DNS on any shared network; TCP only at the address Docker resolves",
        network.matrix,
    ),
    Probe(8, "reachability.no-default-routes", "Only edge-proxy may have a default route", network.no_default_routes),
    Probe(8, "reachability.egress-connect", "Optional documentation-range Internet connect must fail", network.egress_connect),
    Probe(9, "listeners.separation", "Mesh cannot reach API and apps cannot reach border listeners", listeners.separation),
    Probe(9, "listeners.tokens", "Own token works; missing, wrong and foreign tokens fail", listeners.tokens),
    Probe(
        9, "listeners.runner-isolation",
        "Scenario runner holds no token and reaches no node API or border",
        listeners.runner_isolation,
    ),
    Probe(9, "listeners.capabilities", "API snapshot exposes only read, draft, ingest and sealed.open", listeners.capabilities),
    Probe(10, "signer.allow-join", "Envelope audits and ALLOW decisions join one-to-one by intent digest", signer.allow_join),
    Probe(10, "signer.socket-operations", "Audit operations stay within each signer socket allow-list", signer.socket_operations),
    Probe(
        11, "pages.trusted-content",
        "Trusted pages: no foreign script; same-origin sha384 matches; htmx indicator styles off",
        pages.trusted_content,
    ),
    Probe(
        11, "pages.same-origin",
        "Own origin only; same-origin scripts match sha384; htmx pages disable indicator styles",
        pages.same_origin,
    ),
    Probe(11, "pages.security-headers", "Trusted responses forbid script and framing", pages.security_headers),
    Probe(11, "pages.inspector-get-only", "Every non-GET method on inspector snapshot routes returns 405", pages.inspector_methods),
    Probe(11, "pages.inspector-read-only", "Inspector GET crawl leaves the latest checkpoint identical", pages.inspector_read_only),
    Probe(11, "pages.console-write-guards", "Console refuses bad Origin, missing CSRF and missing approval code", pages.console_write_guards),
    Probe(14, "hooks.disabled", "Hooks listeners are closed and inspector has no banner when off", hooks.disabled),
    Probe(14, "hooks.enabled-network", "Enabled hooks listeners are reachable only on the harness network", hooks.enabled_network),
    Probe(14, "hooks.enabled-auth", "Enabled hooks require their token and unknown names return 404", hooks.enabled_auth),
    Probe(14, "hooks.clock-backward", "Backwards clock move is refused without a journal event", hooks.clock_backward),
    Probe(14, "hooks.clock-journal", "One forward clock move appends exactly one journal event", hooks.clock_journal),
    Probe(14, "hooks.banner-enabled", "Inspector shows the demo banner when hooks are enabled", hooks.banner_enabled),
    Probe(15, "amounts.node-values", "Marked on-screen amounts equal node display strings exactly", amounts.node_amounts),
)


def selected_probes(rules: Set[int], name_filter: str, egress_connect: bool) -> List[Probe]:
    selected = []
    for probe in PROBES:
        if rules and probe.rule not in rules:
            continue
        if name_filter and name_filter not in probe.name:
            continue
        if probe.name == "reachability.egress-connect" and not egress_connect and not name_filter:
            continue
        selected.append(probe)
    return selected


def run_probes(
    access: StackAccess,
    manifest: Dict,
    options: StackProbeOptions,
    probes: Sequence[Probe],
) -> List[Result]:
    results = []
    for probe in probes:
        try:
            result = probe.function(access, manifest, options)
        except Exception as exc:
            result = outcome(
                probe.rule,
                probe.name,
                "FAIL",
                "probe exception %s: %s" % (type(exc).__name__, exc),
                options,
            )
        results.append(result)
    return results
