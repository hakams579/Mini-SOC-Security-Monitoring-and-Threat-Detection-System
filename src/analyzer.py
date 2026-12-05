"""Rule-based threat detection and correlation engine for the Mini SOC."""

from __future__ import annotations

import ipaddress
import json
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from typing import Any

from src.models import Alert, AnalysisResult, AuthEvent, NetworkEvent, Severity

DEFAULT_CONFIG: dict[str, Any] = {
    "thresholds": {
        "brute_force_failures": 5,
        "brute_force_window_minutes": 10,
        "password_spray_users": 4,
        "password_spray_window_minutes": 15,
        "impossible_travel_minutes": 120,
        "port_scan_ports": 5,
        "port_scan_window_minutes": 5,
        "large_outbound_bytes": 1_048_576,
    },
    "business_hours": {
        "start_hour": 6,
        "end_hour": 22,
    },
    "privileged_accounts": [
        "admin",
        "root",
        "secops_admin",
        "svc_backup",
        "svc_deploy",
        "administrator",
    ],
    "high_risk_ports": [23, 445, 3389, 4444, 5900, 6667, 31337],
    "malicious_ip_watchlist": {},
}


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load SOC detection thresholds and watchlists, merged over defaults."""
    config = deepcopy(DEFAULT_CONFIG)
    if config_path is None or not config_path.exists():
        return config

    with config_path.open("r", encoding="utf-8") as handle:
        user_cfg = json.load(handle)

    for section in ("thresholds", "business_hours"):
        if isinstance(user_cfg.get(section), dict):
            config[section].update(user_cfg[section])

    for key in ("privileged_accounts", "high_risk_ports", "malicious_ip_watchlist"):
        if key in user_cfg:
            config[key] = user_cfg[key]

    return config


_INTERNAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_external_ip(ip_str: str) -> bool:
    """Return True when an IP address is outside RFC 1918/loopback internal ranges."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return not any(ip_obj in net for net in _INTERNAL_NETWORKS)


class MiniSOCAnalyzer:
    """Correlates authentication and network logs to emit prioritized alerts."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or deepcopy(DEFAULT_CONFIG)
        self._thresholds = self.config["thresholds"]
        self._privileged = {u.lower() for u in self.config["privileged_accounts"]}
        self._high_risk_ports = set(self.config["high_risk_ports"])
        self._watchlist: dict[str, str] = self.config["malicious_ip_watchlist"]
        self._alert_seq = 0

    def _next_alert_id(self) -> str:
        self._alert_seq += 1
        return f"ALT-{self._alert_seq:04d}"

    def analyze(
        self,
        auth_events: list[AuthEvent],
        network_events: list[NetworkEvent] | None = None,
        warnings: list[str] | None = None,
    ) -> AnalysisResult:
        """Run all detection rules and return sorted alerts and summary metrics."""
        self._alert_seq = 0
        net_events = sorted(network_events or [], key=lambda e: e.timestamp)
        sorted_auth = sorted(auth_events, key=lambda e: e.timestamp)

        alerts: list[Alert] = []
        alerts.extend(self._detect_brute_force(sorted_auth))
        alerts.extend(self._detect_password_spraying(sorted_auth))
        alerts.extend(self._detect_off_hours_privileged(sorted_auth))
        alerts.extend(self._detect_impossible_travel(sorted_auth))
        alerts.extend(self._detect_port_scan(net_events))
        alerts.extend(self._detect_suspicious_outbound(net_events))
        alerts.extend(self._detect_watchlist_hits(sorted_auth, net_events))

        alerts.sort(
            key=lambda a: (-a.severity.rank, -a.risk_score, a.timestamp),
        )
        # Re-number alerts after final priority sorting for clean triage IDs.
        for idx, alert in enumerate(alerts, start=1):
            alert.alert_id = f"ALT-{idx:04d}"

        stats = self._compute_stats(sorted_auth, net_events, alerts)
        return AnalysisResult(
            alerts=alerts,
            auth_events_count=len(sorted_auth),
            network_events_count=len(net_events),
            warnings=list(warnings or []),
            stats=stats,
        )

    def _detect_brute_force(self, auth_events: list[AuthEvent]) -> list[Alert]:
        """Detect rapid failed logins targeting an account from one IP, escalating on success."""
        threshold = int(self._thresholds["brute_force_failures"])
        window = timedelta(minutes=int(self._thresholds["brute_force_window_minutes"]))
        compromise_window = timedelta(minutes=30)

        failures_by_pair: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
        successes_by_pair: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
        for event in auth_events:
            key = (event.source_ip, event.username)
            if event.status == "FAILED":
                failures_by_pair[key].append(event)
            elif event.status == "SUCCESS":
                successes_by_pair[key].append(event)

        alerts: list[Alert] = []
        for (ip, username), failures in failures_by_pair.items():
            idx = 0
            while idx < len(failures):
                start = failures[idx].timestamp
                burst = [e for e in failures[idx:] if e.timestamp - start <= window]
                if len(burst) < threshold:
                    idx += 1
                    continue

                end = burst[-1].timestamp
                follow_up_success = [
                    s
                    for s in successes_by_pair.get((ip, username), [])
                    if start <= s.timestamp <= end + compromise_window
                ]

                evidence = [
                    f"{len(burst)} failed attempts between {start.isoformat()} and {end.isoformat()}",
                    f"Targeted account: {username}",
                ]

                if follow_up_success:
                    compromise = follow_up_success[0]
                    severity = Severity.CRITICAL
                    risk_score = 95
                    title = "Brute-Force Attack Followed by Successful Login"
                    desc = (
                        f"Source IP {ip} generated {len(burst)} failed logins against '{username}' "
                        f"within {int(window.total_seconds() // 60)}m and then succeeded."
                    )
                    action = (
                        f"Immediately revoke active sessions for '{username}', "
                        f"force password/MFA reset, and block {ip} at the perimeter."
                    )
                    evidence.append(
                        f"Successful login as '{username}' at {compromise.timestamp.isoformat()}"
                    )
                else:
                    severity = Severity.HIGH
                    risk_score = 75
                    title = "Brute-Force Login Attempt Detected"
                    desc = (
                        f"Source IP {ip} failed {len(burst)} authentication attempts against "
                        f"'{username}' within {int(window.total_seconds() // 60)}m."
                    )
                    action = f"Block or rate-limit {ip} and verify account lockout policies."

                alerts.append(
                    Alert(
                        alert_id=self._next_alert_id(),
                        rule_id="SOC-AUTH-001",
                        title=title,
                        severity=severity,
                        risk_score=risk_score,
                        timestamp=end,
                        source_ip=ip,
                        username=username,
                        mitre_tactic="Credential Access",
                        mitre_technique="T1110.001 (Brute Force: Password Guessing)",
                        description=desc,
                        recommended_action=action,
                        evidence=evidence,
                    )
                )
                idx += len(burst)

        return alerts

    def _detect_password_spraying(self, auth_events: list[AuthEvent]) -> list[Alert]:
        """Detect a single IP failing logins across many distinct usernames."""
        user_threshold = int(self._thresholds["password_spray_users"])
        window = timedelta(minutes=int(self._thresholds["password_spray_window_minutes"]))

        failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
        for event in auth_events:
            if event.status == "FAILED":
                failures_by_ip[event.source_ip].append(event)

        alerts: list[Alert] = []
        for ip, failures in failures_by_ip.items():
            idx = 0
            while idx < len(failures):
                start = failures[idx].timestamp
                burst = [e for e in failures[idx:] if e.timestamp - start <= window]
                distinct_users = sorted({e.username for e in burst})
                if len(distinct_users) < user_threshold:
                    idx += 1
                    continue

                alerts.append(
                    Alert(
                        alert_id=self._next_alert_id(),
                        rule_id="SOC-AUTH-002",
                        title="Password Spraying Activity Detected",
                        severity=Severity.HIGH,
                        risk_score=80,
                        timestamp=burst[-1].timestamp,
                        source_ip=ip,
                        username=f"{len(distinct_users)} accounts",
                        mitre_tactic="Credential Access",
                        mitre_technique="T1110.003 (Brute Force: Password Spraying)",
                        description=(
                            f"Source IP {ip} attempted logins against {len(distinct_users)} distinct "
                            f"accounts within {int(window.total_seconds() // 60)}m."
                        ),
                        recommended_action=(
                            f"Block {ip}, enforce MFA across targeted accounts, and audit for weak passwords."
                        ),
                        evidence=[
                            f"Targeted accounts: {', '.join(distinct_users)}",
                            f"Window: {start.isoformat()} -> {burst[-1].timestamp.isoformat()}",
                        ],
                    )
                )
                idx += len(burst)

        return alerts

    def _detect_off_hours_privileged(self, auth_events: list[AuthEvent]) -> list[Alert]:
        """Flag successful logins to privileged accounts outside business hours."""
        start_hour = int(self.config["business_hours"]["start_hour"])
        end_hour = int(self.config["business_hours"]["end_hour"])

        alerts: list[Alert] = []
        for event in auth_events:
            if event.status != "SUCCESS":
                continue
            if event.username.lower() not in self._privileged:
                continue
            hour = event.timestamp.hour
            if start_hour <= hour < end_hour:
                continue

            external = _is_external_ip(event.source_ip)
            severity = Severity.HIGH if external else Severity.MEDIUM
            risk_score = 75 if external else 55
            alerts.append(
                Alert(
                    alert_id=self._next_alert_id(),
                    rule_id="SOC-AUTH-003",
                    title="Off-Hours Privileged Account Login",
                    severity=severity,
                    risk_score=risk_score,
                    timestamp=event.timestamp,
                    source_ip=event.source_ip,
                    username=event.username,
                    mitre_tactic="Initial Access / Persistence",
                    mitre_technique="T1078 (Valid Accounts)",
                    description=(
                        f"Privileged account '{event.username}' logged in at "
                        f"{event.timestamp.strftime('%H:%M:%S')} (outside {start_hour:02d}:00-{end_hour:02d}:00)."
                    ),
                    recommended_action=(
                        f"Verify change ticket or on-call activity with '{event.username}' "
                        f"and review commands executed on '{event.device}'."
                    ),
                    evidence=[
                        f"Method: {event.auth_method or 'N/A'} | Location: {event.location}",
                        f"Source IP classification: {'External' if external else 'Internal'} ({event.source_ip})",
                    ],
                )
            )
        return alerts

    def _detect_impossible_travel(self, auth_events: list[AuthEvent]) -> list[Alert]:
        """Flag same-user successful logins from different locations within short intervals."""
        max_gap = timedelta(minutes=int(self._thresholds["impossible_travel_minutes"]))
        success_by_user: dict[str, list[AuthEvent]] = defaultdict(list)

        for event in auth_events:
            if event.status == "SUCCESS" and event.location.lower() != "unknown":
                success_by_user[event.username].append(event)

        alerts: list[Alert] = []
        for username, events in success_by_user.items():
            for prev, curr in zip(events, events[1:]):
                if prev.location == curr.location:
                    continue
                gap = curr.timestamp - prev.timestamp
                if gap > max_gap:
                    continue

                minutes = int(gap.total_seconds() // 60)
                alerts.append(
                    Alert(
                        alert_id=self._next_alert_id(),
                        rule_id="SOC-AUTH-004",
                        title="Impossible Travel / Anomalous Geolocation Login",
                        severity=Severity.HIGH,
                        risk_score=85,
                        timestamp=curr.timestamp,
                        source_ip=f"{prev.source_ip} -> {curr.source_ip}",
                        username=username,
                        mitre_tactic="Defense Evasion / Initial Access",
                        mitre_technique="T1078 (Valid Accounts)",
                        description=(
                            f"User '{username}' succeeded from {prev.location} and {curr.location} "
                            f"within {minutes} minutes."
                        ),
                        recommended_action=(
                            f"Contact '{username}' to verify travel or VPN usage; revoke tokens if unconfirmed."
                        ),
                        evidence=[
                            f"Login 1: {prev.timestamp.isoformat()} from {prev.location} ({prev.source_ip})",
                            f"Login 2: {curr.timestamp.isoformat()} from {curr.location} ({curr.source_ip})",
                        ],
                    )
                )
        return alerts

    def _detect_port_scan(self, net_events: list[NetworkEvent]) -> list[Alert]:
        """Detect horizontal/vertical port probing from a single source IP."""
        port_threshold = int(self._thresholds["port_scan_ports"])
        window = timedelta(minutes=int(self._thresholds["port_scan_window_minutes"]))

        by_src: dict[str, list[NetworkEvent]] = defaultdict(list)
        for event in net_events:
            by_src[event.source_ip].append(event)

        alerts: list[Alert] = []
        for ip, events in by_src.items():
            idx = 0
            while idx < len(events):
                start = events[idx].timestamp
                burst = [e for e in events[idx:] if e.timestamp - start <= window]
                ports = sorted({e.dest_port for e in burst})
                if len(ports) < port_threshold:
                    idx += 1
                    continue

                targets = sorted({e.dest_ip for e in burst})
                alerts.append(
                    Alert(
                        alert_id=self._next_alert_id(),
                        rule_id="SOC-NET-001",
                        title="Network Port Scan Detected",
                        severity=Severity.HIGH,
                        risk_score=78,
                        timestamp=burst[-1].timestamp,
                        source_ip=ip,
                        username="N/A",
                        mitre_tactic="Discovery",
                        mitre_technique="T1046 (Network Service Discovery)",
                        description=(
                            f"Source IP {ip} probed {len(ports)} distinct ports across "
                            f"{len(targets)} host(s) within {int(window.total_seconds() // 60)}m."
                        ),
                        recommended_action=(
                            f"Block {ip} on firewall/IPS and inspect target host(s) {', '.join(targets)}."
                        ),
                        evidence=[
                            f"Scanned ports: {', '.join(str(p) for p in ports)}",
                            f"Target IP(s): {', '.join(targets)}",
                        ],
                    )
                )
                idx += len(burst)

        return alerts

    def _detect_suspicious_outbound(self, net_events: list[NetworkEvent]) -> list[Alert]:
        """Detect allowed connections to high-risk ports or with large outbound transfers."""
        large_bytes = int(self._thresholds["large_outbound_bytes"])
        alerts: list[Alert] = []

        for event in net_events:
            if event.action != "ALLOW":
                continue

            is_risky_port = event.dest_port in self._high_risk_ports
            is_large_transfer = event.bytes_out >= large_bytes
            if not (is_risky_port or is_large_transfer):
                continue

            mb_out = event.bytes_out / (1024 * 1024)
            if is_risky_port and is_large_transfer:
                severity = Severity.HIGH
                risk_score = 84
                reason = f"allowed high-risk port {event.dest_port} with {mb_out:.2f} MB outbound"
            elif is_risky_port:
                severity = Severity.MEDIUM
                risk_score = 62
                reason = f"allowed connection on high-risk port {event.dest_port} ({event.service})"
            else:
                severity = Severity.MEDIUM
                risk_score = 60
                reason = f"large outbound transfer ({mb_out:.2f} MB) to {event.dest_ip}:{event.dest_port}"

            alerts.append(
                Alert(
                    alert_id=self._next_alert_id(),
                    rule_id="SOC-NET-002",
                    title="Suspicious Outbound Network Connection",
                    severity=severity,
                    risk_score=risk_score,
                    timestamp=event.timestamp,
                    source_ip=event.source_ip,
                    username="N/A",
                    mitre_tactic="Command and Control / Exfiltration",
                    mitre_technique="T1071 / T1041 (Exfiltration Over C2 Channel)",
                    description=f"Internal host {event.source_ip} had an {reason}.",
                    recommended_action=(
                        f"Isolate host {event.source_ip} if unauthorized, inspect running processes, "
                        f"and block destination {event.dest_ip}:{event.dest_port}."
                    ),
                    evidence=[
                        f"{event.source_ip} -> {event.dest_ip}:{event.dest_port} ({event.protocol})",
                        f"Action: {event.action} | Bytes out: {event.bytes_out:,}",
                    ],
                )
            )
        return alerts

    def _detect_watchlist_hits(
        self,
        auth_events: list[AuthEvent],
        net_events: list[NetworkEvent],
    ) -> list[Alert]:
        """Correlate auth and network events against the malicious IP watchlist."""
        if not self._watchlist:
            return []

        hits: dict[str, dict[str, Any]] = {}

        def ensure_entry(ip: str, ts: Any) -> dict[str, Any]:
            if ip not in hits:
                hits[ip] = {
                    "first_seen": ts,
                    "users": set(),
                    "evidence": [],
                    "active_breach": False,
                }
            return hits[ip]

        for event in auth_events:
            if event.source_ip in self._watchlist:
                entry = ensure_entry(event.source_ip, event.timestamp)
                entry["users"].add(event.username)
                entry["evidence"].append(
                    f"Auth {event.status} for '{event.username}' at {event.timestamp.isoformat()}"
                )
                if event.status == "SUCCESS":
                    entry["active_breach"] = True

        for event in net_events:
            for matched_ip, direction in (
                (event.source_ip, "inbound from"),
                (event.dest_ip, "outbound to"),
            ):
                if matched_ip in self._watchlist:
                    entry = ensure_entry(matched_ip, event.timestamp)
                    entry["evidence"].append(
                        f"Network {event.action} {direction} {matched_ip}:{event.dest_port} "
                        f"({event.bytes_out:,} B) at {event.timestamp.isoformat()}"
                    )
                    if event.action == "ALLOW" and direction == "outbound to":
                        entry["active_breach"] = True

        alerts: list[Alert] = []
        for ip, entry in hits.items():
            reason = self._watchlist[ip]
            active_breach = entry["active_breach"]
            severity = Severity.CRITICAL if active_breach else Severity.HIGH
            risk_score = 95 if active_breach else 78
            users = sorted(entry["users"])

            alerts.append(
                Alert(
                    alert_id=self._next_alert_id(),
                    rule_id="SOC-TI-001",
                    title="Threat Intelligence Watchlist IP Match",
                    severity=severity,
                    risk_score=risk_score,
                    timestamp=entry["first_seen"],
                    source_ip=ip,
                    username=", ".join(users) if users else "N/A",
                    mitre_tactic="Command and Control / Initial Access",
                    mitre_technique="T1071 (Application Layer Protocol)",
                    description=f"Watchlist IP {ip} ({reason}) observed in {len(entry['evidence'])} event(s).",
                    recommended_action=(
                        f"Ensure {ip} is blocked across perimeter firewalls and EDR; "
                        "investigate any allowed outbound hosts or targeted accounts."
                    ),
                    evidence=entry["evidence"][:8],
                )
            )
        return alerts

    def _compute_stats(
        self,
        auth_events: list[AuthEvent],
        net_events: list[NetworkEvent],
        alerts: list[Alert],
    ) -> dict[str, Any]:
        """Compute high-level SOC telemetry metrics for dashboards and reports."""
        severity_counts = Counter(a.severity.value for a in alerts)
        auth_status_counts = Counter(e.status for e in auth_events)
        top_ips = Counter(e.source_ip for e in auth_events if e.status == "FAILED").most_common(5)
        targeted_users = Counter(e.username for e in auth_events if e.status == "FAILED").most_common(5)
        max_risk = max((a.risk_score for a in alerts), default=0)

        return {
            "severity_counts": {
                sev.value: severity_counts.get(sev.value, 0) for sev in Severity
            },
            "auth_status_counts": dict(auth_status_counts),
            "network_allowed": sum(1 for e in net_events if e.action == "ALLOW"),
            "network_denied": sum(1 for e in net_events if e.action == "DENY"),
            "top_failing_ips": [{"ip": ip, "count": cnt} for ip, cnt in top_ips],
            "top_targeted_users": [{"username": u, "count": cnt} for u, cnt in targeted_users],
            "max_risk_score": max_risk,
        }
