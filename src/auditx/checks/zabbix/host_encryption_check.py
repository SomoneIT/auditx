from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Set, Tuple

from auditx.core.base import BaseCheck
from auditx.core.models import CheckMeta, CheckResult, RunContext, Severity, Status

# tls_accept is a bitmask: 1 = no encryption, 2 = PSK, 4 = certificate.
_TLS_ACCEPT_UNENCRYPTED = 1

# Item types that use each direction; the other TLS setting has no effect on them.
_PASSIVE_ITEM_TYPES = {"0"}  # Zabbix agent: server connects to the host (tls_connect)
_ACTIVE_ITEM_TYPES = {"2", "7"}  # trapper and active agent: host connects to the server (tls_accept)


@dataclass(frozen=True)
class HostRecord:
    """Minimal representation of a host encryption state."""

    id: str
    name: str
    tls_connect: int | None
    tls_accept: int | None
    monitored_by: str | None
    source: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> "HostRecord":
        identifier = str(payload.get("id") or payload.get("hostid") or payload.get("name") or "")
        name = str(payload.get("name") or payload.get("host") or identifier)
        monitored_by = str(payload.get("monitored_by") or "") or None
        return cls(
            id=identifier,
            name=name,
            tls_connect=_tls_value(payload.get("tls_connect")),
            tls_accept=_tls_value(payload.get("tls_accept")),
            monitored_by=monitored_by,
            source=payload,
        )


class ZabbixHostEncryptionCheck(BaseCheck):
    """Highlight Zabbix hosts that do not enforce encrypted connections."""

    meta = CheckMeta(
        id="zabbix.hosts.encryption",
        name="Host encryption coverage",
        version="1.0.0",
        tech="zabbix",
        severity=Severity.HIGH,
        tags={"security", "configuration"},
        description=(
            "Ensure hosts require encryption (PSK or certificate) in each direction their items use: "
            "passive agent checks, active agent checks and trapper items."
        ),
        explanation="Plain-text agent traffic allows attackers to spoof metrics or inject commands into Zabbix.",
        remediation=(
            "Use PSK or certificate for connections to hosts with passive checks and for connections from hosts "
            "with active checks or trapper items."
        ),
        required_facts=("zabbix.hosts",),
        inputs=(
            {
                "key": "zabbix.host_encryption_ignore_hosts",
                "required": False,
                "secret": False,
                "description": "Comma-separated list (or array) of host names to ignore when evaluating encryption.",
            },
        ),
    )

    def run(self, ctx: RunContext) -> CheckResult:
        hosts_fact = ctx.facts.get("zabbix.hosts", tech="zabbix")
        if not hosts_fact:
            return CheckResult(
                meta=self.meta,
                status=Status.SKIP,
                summary="No host facts available; ensure the Zabbix provider collected data.",
                explanation="Without host inventory data the check cannot verify TLS enforcement.",
                remediation="Collect zabbix.hosts facts by enabling host.get permissions for the audit account and rerun the check.",
            )

        if not isinstance(hosts_fact, Sequence):
            return CheckResult(
                meta=self.meta,
                status=Status.ERROR,
                summary="Unexpected format for zabbix.hosts fact (expected sequence).",
                details={"type": type(hosts_fact).__name__},
                explanation="Malformed host data hides nodes that still allow plaintext agents.",
                remediation="Update provider output or API permissions to return a list of host records before rerunning.",
            )

        config_section = _section(ctx.config, "zabbix")
        ignored_hosts = _normalise_host_set(config_section.get("host_encryption_ignore_hosts"))

        unencrypted: List[Dict[str, Any]] = []
        accepts_unencrypted: List[Dict[str, Any]] = []
        unknown: List[Dict[str, Any]] = []
        not_applicable: List[str] = []
        evaluated = 0
        items_fact = ctx.facts.get("zabbix.items", tech="zabbix")
        passive_hosts = _host_ids_using(items_fact, _PASSIVE_ITEM_TYPES)
        active_hosts = _host_ids_using(items_fact, _ACTIVE_ITEM_TYPES)

        for raw_host in hosts_fact:
            if not isinstance(raw_host, Mapping):
                continue
            record = HostRecord.from_mapping(raw_host)
            name_key = record.name.strip().lower()
            if name_key and name_key in ignored_hosts:
                continue
            # Without item types the direction is unknown, so both settings are checked.
            uses_passive = passive_hosts is None or record.id in passive_hosts
            uses_active = active_hosts is None or record.id in active_hosts
            if not uses_passive and not uses_active:
                not_applicable.append(record.name)
                continue
            evaluated += 1
            if uses_passive:
                mode, description = _tls_mode(record.tls_connect)
                if mode == "unencrypted":
                    unencrypted.append(_build_host_detail(record, description))
                elif mode == "unknown":
                    unknown.append(_build_host_detail(record, description))
            if uses_active and record.tls_accept is not None and record.tls_accept & _TLS_ACCEPT_UNENCRYPTED:
                accepts_unencrypted.append(
                    _build_host_detail(record, f"TLS_accept={record.tls_accept} (allows unencrypted)")
                )

        details: Dict[str, Any] = {
            "evaluated_hosts": evaluated,
            "ignored_hosts": sorted(ignored_hosts),
            "unencrypted_hosts": unencrypted,
            "accepts_unencrypted_hosts": accepts_unencrypted,
            "not_applicable_hosts": not_applicable,
        }
        if unknown:
            details["unknown_hosts"] = unknown

        if evaluated == 0:
            return CheckResult(
                meta=self.meta,
                status=Status.SKIP,
                summary="No hosts evaluated: all are ignored or have no enabled agent or trapper items.",
                details=details,
                explanation="Encryption settings only matter for hosts that exchange data with a Zabbix agent or sender.",
                remediation="Review zabbix.host_encryption_ignore_hosts to ensure only intentional exceptions remain.",
            )

        if unencrypted or accepts_unencrypted:
            findings = []
            if unencrypted:
                findings.append(
                    f"{len(unencrypted)} host(s) with passive checks are configured without encryption: "
                    f"{_format_host_names(unencrypted)}."
                )
            if accepts_unencrypted:
                findings.append(
                    f"{len(accepts_unencrypted)} host(s) with active checks or trapper items "
                    "accept unencrypted connections: "
                    f"{_format_host_names(accepts_unencrypted)}."
                )
            return CheckResult(
                meta=self.meta,
                status=Status.FAIL,
                summary=" ".join(findings),
                details=details,
                remediation=(
                    "In the host's Encryption settings, use PSK or certificate for connections to the host (passive "
                    "checks) and untick 'No encryption' for connections from the host (active checks and trapper "
                    "items), then update the agents to match."
                ),
                explanation="Unencrypted agents allow on-path attackers to spoof metrics and commands.",
            )

        if unknown:
            host_list = _format_host_names(unknown)
            return CheckResult(
                meta=self.meta,
                status=Status.WARN,
                summary=(
                    "Some hosts have unknown TLS settings; verify their encryption configuration: "
                    f"{host_list}."
                ),
                details=details,
                remediation="Review agent TLS parameters on the listed hosts or refresh facts if recently updated.",
                explanation="Unknown TLS modes may hide legacy agents communicating in clear text.",
            )

        return CheckResult(
            meta=self.meta,
            status=Status.PASS,
            summary="All evaluated hosts require encrypted connections (PSK or certificate).",
            details=details,
        )


def _section(config: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = config.get(key)
    if isinstance(value, dict):
        return value
    return {}


def _normalise_host_set(raw: Any) -> Set[str]:
    if raw is None:
        return set()
    items: Iterable[str]
    if isinstance(raw, str):
        items = (segment.strip() for segment in raw.split(","))
    elif isinstance(raw, (list, tuple, set)):
        items = (str(entry).strip() for entry in raw)
    else:
        return set()
    return {item.lower() for item in items if item}


def _host_ids_using(items: Any, item_types: Set[str]) -> Set[str] | None:
    """Return the hosts with enabled items of the given types, or None if item types are unknown."""
    if not isinstance(items, Sequence) or any("type" not in item for item in items):
        return None
    return {
        host_id
        for item in items
        if isinstance(item, Mapping) and item.get("type") in item_types and item.get("status") == "0"
        for host_id in item.get("host_ids") or []
    }


def _tls_value(raw: Any) -> int | None:
    try:
        return int(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None


def _tls_mode(value: int | None) -> Tuple[str, str]:
    if value is None:
        return "unknown", "TLS mode not reported"
    mapping = {
        1: ("unencrypted", "TLS_connect=1 (unencrypted)"),
        2: ("encrypted", "TLS_connect=2 (PSK)"),
        4: ("encrypted", "TLS_connect=4 (certificate)"),
    }
    result = mapping.get(value)
    if result is None:
        return "unknown", f"Unrecognised TLS_connect value {value}"
    return result


def _build_host_detail(record: HostRecord, reason: str) -> Dict[str, Any]:
    detail = {
        "id": record.id,
        "name": record.name,
        "tls_connect": record.tls_connect,
        "tls_accept": record.tls_accept,
        "monitored_by": record.monitored_by,
        "reason": reason,
    }
    templates = record.source.get("template_ids")
    if isinstance(templates, list):
        detail["template_ids"] = list(templates)
    return detail


def _format_host_names(entries: Sequence[Mapping[str, Any]]) -> str:
    names: List[str] = []
    for entry in entries:
        name = str(entry.get("name") or entry.get("id") or "").strip()
        if name:
            names.append(name)
    if not names:
        return "<unknown>"
    return ", ".join(names)


__all__ = ["ZabbixHostEncryptionCheck"]
