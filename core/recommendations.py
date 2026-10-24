"""Context-Aware Recommendation Engine for Argus Security Alerts.

This module provides deterministic, pure advisory guidance for network administrators
reviewing ARP spoofing and MITM alerts (CONFLICT, DUPLICATE_GATEWAY, FLOOD).

Guiding Principles:
- Advisory only: never triggers automated blocking, packet injection, or network modification.
- Contextual: blends AlertType, AlertSeverity, and structured evidence fields.
- Proportional: clearly distinguishes observed anomalies from confirmed attacks.
- Non-destructive: advises verification before any disruptive network action.
"""

from copy import deepcopy
from typing import Any, Dict, List, Optional


def get_alert_recommendation(
    alert: Dict[str, Any],
    all_alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Generate structured, context-aware guidance for a security alert.

    Args:
        alert: Dictionary representing an Alert entity. Must not be mutated.
        all_alerts: Optional list of currently loaded alerts for correlation.

    Returns:
        Dictionary containing structured advisory guidance.
    """
    # Defensive copy & normalization
    alert_copy = deepcopy(alert) if isinstance(alert, dict) else {}

    raw_severity = str(alert_copy.get("severity") or "").strip().upper()
    raw_type = str(alert_copy.get("alert_type") or "").strip().upper()

    # Normalization
    valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    valid_types = {"CONFLICT", "DUPLICATE_GATEWAY", "FLOOD"}

    severity = raw_severity if raw_severity in valid_severities else (raw_severity or "UNCLASSIFIED")
    alert_type = raw_type if raw_type in valid_types else (raw_type or "UNKNOWN")

    evidence = alert_copy.get("evidence") or {}
    if not isinstance(evidence, dict):
        evidence = {}

    target_ip = alert_copy.get("ip_address") or evidence.get("ip_address") or evidence.get("gateway_ip") or evidence.get("claimed_ip")
    claimed_mac = alert_copy.get("mac_address") or evidence.get("claimed_mac") or evidence.get("source_mac")
    previous_mac = evidence.get("previous_mac")
    trusted_macs = evidence.get("trusted_macs")

    # Build comparison object
    comparison = {
        "target_ip": target_ip or "Not available",
        "claimed_mac": claimed_mac or "Not available",
        "previous_mac": previous_mac or (", ".join(trusted_macs) if trusted_macs else None),
        "has_comparison": bool(previous_mac or trusted_macs),
        "is_gateway": bool(evidence.get("is_gateway") or alert_type == "DUPLICATE_GATEWAY"),
        "is_flapping": bool(evidence.get("is_flapping")),
        "opcode": evidence.get("opcode"),
        "rule_id": evidence.get("rule_id"),
        "seconds_since_previous": evidence.get("seconds_since_previous"),
        "packet_count": evidence.get("packet_count"),
        "window_seconds": evidence.get("window_seconds"),
        "threshold": evidence.get("threshold"),
    }

    # Derive guidance based on alert_type and severity
    if alert_type == "CONFLICT":
        rec = _guidance_conflict(severity, comparison, alert_copy)
    elif alert_type == "DUPLICATE_GATEWAY":
        rec = _guidance_duplicate_gateway(severity, comparison, alert_copy)
    elif alert_type == "FLOOD":
        rec = _guidance_flood(severity, comparison, alert_copy)
    else:
        rec = _guidance_fallback(severity, alert_type, comparison, alert_copy)

    # Perform cross-alert correlation
    rec["related_alerts"] = _correlate_alerts(alert_copy, all_alerts or [])
    rec["comparison"] = comparison
    rec["severity"] = severity
    rec["alert_type"] = alert_type

    return rec


def _guidance_conflict(
    severity: str,
    comp: Dict[str, Any],
    alert: Dict[str, Any],
) -> Dict[str, Any]:
    """Generate guidance for IP-to-MAC binding conflicts."""
    target_ip = comp["target_ip"]
    claimed_mac = comp["claimed_mac"]
    prev_mac = comp["previous_mac"]

    meaning = (
        f"ARGUS detected that IP address {target_ip} is being claimed by MAC address {claimed_mac}, "
        f"which differs from the previously recorded binding"
        f"{f' ({prev_mac})' if prev_mac else ''}. "
        "This indicates that two different physical devices claim the same IPv4 address."
    )

    caveat = (
        "An IP-MAC conflict can stem from benign causes: DHCP lease reassignment, device replacement, "
        "host migration across VLANs, or VM failover. Do not assume malicious intent without verification."
    )

    if severity == "CRITICAL":
        summary = "Suggested response: Urgent verification and escalation"
        risk = (
            f"High impact risk: This conflict affects critical infrastructure or the default gateway. "
            f"If unverified, LAN traffic intended for {target_ip} may be misdirected or intercepted (Man-in-the-Middle)."
        )
        steps = [
            f"Urgently inspect trusted network inventory or IPAM records for {target_ip} to identify the authorized owner.",
            f"Cross-reference switch port mappings for claimed MAC ({claimed_mac}) and previous MAC ({prev_mac or 'known owner'}).",
            "Check network operations logs for recent emergency hardware swaps, DHCP reconfigurations, or hypervisor failovers.",
            "Correlate with related DUPLICATE_GATEWAY or FLOOD alerts in ARGUS around the same timestamp.",
            "If the conflict is unexplained and traffic interception is suspected, immediately escalate to the incident response team.",
        ]
        escalate_when = (
            "Escalate immediately if the IP belongs to a core gateway, domain controller, or server, "
            "or if the conflict persists and no authorized network maintenance is documented."
        )
    elif severity == "HIGH":
        summary = "Suggested response: Investigate promptly"
        risk = (
            f"Substantial risk: Multiple MAC addresses claim {target_ip} with rapid succession or affecting critical hosts. "
            "Host communication may experience packet loss, session resets, or traffic diversion."
        )
        steps = [
            f"Compare claimed MAC ({claimed_mac}) with previously observed MAC ({prev_mac or 'previous device'}).",
            "Consult DHCP server lease logs and switch MAC address tables to locate the physical switch port.",
            "Determine if the claimed MAC is announcing other IP addresses across the subnet.",
            "Review concurrent ARGUS alerts to check for gratuitous flood bursts from the same MAC.",
            "Preserve timestamped alert evidence and notify the network administrator if unauthorized.",
        ]
        escalate_when = (
            "Escalate if repeated binding changes occur (MAC flapping), if multiple hosts report duplicate IP warnings, "
            "or if the claimed MAC cannot be found in legitimate asset inventory."
        )
    else:  # MEDIUM or LOW or UNCLASSIFIED
        summary = "Suggested response: Verify the binding"
        risk = (
            f"Moderate anomaly: A new MAC address claimed {target_ip}. This may be an unauthorized claim or routine DHCP lease churn."
        )
        steps = [
            f"Compare the new claim ({claimed_mac}) and previous MAC ({prev_mac or 'baseline'}).",
            "Check trusted network inventory, DHCP lease history, or router/switch ARP tables.",
            "Confirm whether a device replacement, DHCP release/renew, or scheduled maintenance occurred.",
            "Observe whether the binding remains stable or alternates between different hardware addresses.",
            "Record verification notes before taking any configuration action.",
        ]
        escalate_when = (
            "Escalate if the mapping alternates repeatedly between MACs or if the host owner reports connectivity anomalies."
        )

    return {
        "summary": summary,
        "meaning": meaning,
        "risk": risk,
        "steps": steps,
        "verification": [
            f"Run 'arp -a' or query the core switch ARP table for {target_ip} from an administrative workstation.",
            f"Check DHCP server logs to confirm whether {claimed_mac} received an authorized lease for {target_ip}.",
            "Inspect the physical switch port table to identify the port and VLAN of the claiming MAC.",
            "Confirm with the device owner whether new hardware or a USB-to-Ethernet dongle was connected.",
        ],
        "avoid": [
            "Do NOT blindly block the MAC address on the switch without confirming if it belongs to a legitimate device or staff laptop.",
            "Do NOT flush network-wide ARP caches prematurely, as this will erase forensic evidence in switch tables.",
            "Do NOT conduct intrusive active port scans or send unsolicited injection packets from ARGUS.",
        ],
        "escalateWhen": escalate_when,
        "evidenceToPreserve": [
            f"ARGUS alert record ID #{alert.get('id') or 'N/A'}, timestamp, and occurrence count ({alert.get('occurrence_count') or 1}).",
            f"Claimed MAC: {claimed_mac}, Previous MAC: {prev_mac or 'N/A'}, Target IP: {target_ip}.",
            "Switch CAM / MAC address table dump and port security violation counters.",
            "DHCP server audit logs for the 30-minute window surrounding the event.",
        ],
        "caveat": caveat,
    }


def _guidance_duplicate_gateway(
    severity: str,
    comp: Dict[str, Any],
    alert: Dict[str, Any],
) -> Dict[str, Any]:
    """Generate guidance for duplicate/untrusted gateway claims."""
    target_ip = comp["target_ip"]
    claimed_mac = comp["claimed_mac"]
    trusted_macs = comp["previous_mac"]

    meaning = (
        f"ARGUS observed MAC address {claimed_mac} claiming to be the default gateway ({target_ip}). "
        f"This MAC does not match the configured or previously trusted gateway MAC"
        f"{f' ({trusted_macs})' if trusted_macs else ''}. "
        "Because the default gateway routes external and inter-VLAN traffic, rogue gateway claims "
        "can divert subnet traffic through an unauthorized machine."
    )

    caveat = (
        "While duplicate gateway claims are classic indicators of ARP-based Man-in-the-Middle attacks, "
        "they can also be caused by authorized gateway redundancy protocols (VRRP, HSRP, CARP), router failover, "
        "or a recently replaced router NIC whose MAC was not yet added to ARGUS's trusted allowlist."
    )

    if severity == "CRITICAL":
        summary = "Suggested response: Urgently validate gateway identity and escalate if unexplained"
        risk = (
            "Severe security hazard: All subnet traffic may currently be routed through an unauthorized entity, "
            "exposing credentials, unencrypted payloads, and DNS queries to inspection or tampering."
        )
        steps = [
            f"Urgently verify whether an authorized router failover (e.g. VRRP/HSRP) or hardware upgrade is active for {target_ip}.",
            f"Locate the switch port for claimed MAC ({claimed_mac}) using switch management (CAM/MAC table lookup).",
            "Check if the claimed MAC matches a known infrastructure device, secondary router, or virtual firewall.",
            "Correlate with concurrent CONFLICT and FLOOD alerts across other subnet hosts in ARGUS.",
            "If the claim cannot be attributed to authorized gateway operations, notify security/network leads immediately.",
        ]
        escalate_when = (
            "Escalate immediately if the claimed MAC is unknown, if gateway failover is not in progress, "
            "or if multiple subnet clients report certificate warnings or connectivity degradation."
        )
    elif severity == "HIGH":
        summary = "Suggested response: Investigate competing gateway claim promptly"
        risk = (
            "Substantial risk: An unexpected device is claiming the default gateway IP. "
            "Subnet hosts may experience intermittent routing or man-in-the-middle interception."
        )
        steps = [
            f"Inspect core router logs to confirm active gateway state and physical interface MAC for {target_ip}.",
            "Check with the network engineering team for planned maintenance or gateway failover exercises.",
            "Determine the switch port associated with the claiming MAC address.",
            "Review ARGUS alert history for previous occurrences or flapping behavior from this source.",
            "Preserve captured evidence and alert the network administrator.",
        ]
        escalate_when = (
            "Escalate if the claim is unrecognized, repeats across audit cycles, or coincides with traffic anomalies."
        )
    else:  # MEDIUM or LOW or UNCLASSIFIED
        summary = "Suggested response: Verify expected gateway and check for planned failover"
        risk = (
            "Potential anomaly: An alternative MAC address claimed the gateway IP. "
            "May represent an unconfigured secondary VRRP router or an unauthorized device."
        )
        steps = [
            f"Check if {claimed_mac} is a legitimate secondary or standby gateway router.",
            "Confirm whether VRRP / HSRP virtual MACs are configured on the network segment.",
            "Update ARGUS's trusted gateway MAC allowlist in configuration if this is an approved router.",
            "Monitor gateway traffic passively to verify binding stability.",
        ]
        escalate_when = (
            "Escalate if the secondary claim is verified as coming from a non-routing endpoint (e.g. workstation or IoT device)."
        )

    return {
        "summary": summary,
        "meaning": meaning,
        "risk": risk,
        "steps": steps,
        "verification": [
            f"Query the core router console directly to verify its physical MAC and active VRRP/HSRP virtual MAC.",
            f"Check switch MAC tables ('show mac address-table address {claimed_mac}') to identify the ingress port.",
            "Verify whether 802.1X, DHCP Snooping, or Dynamic ARP Inspection (DAI) logged any binding conflicts.",
            "Confirm that the claimed MAC is not an unmanaged access point, rogue hypervisor vSwitch, or tethered device.",
        ],
        "avoid": [
            "Do NOT prematurely disconnect the switch port or block the MAC without verifying if it is the genuine router.",
            "Do NOT apply automated host-level ARP cache flushes that could cause sudden connectivity blackouts.",
            "Do NOT send active ARP probe bursts into the subnet from ARGUS.",
        ],
        "escalateWhen": escalate_when,
        "evidenceToPreserve": [
            f"ARGUS alert record ID #{alert.get('id') or 'N/A'}, timestamp, and occurrence count ({alert.get('occurrence_count') or 1}).",
            f"Configured Gateway IP: {target_ip}, Claimed MAC: {claimed_mac}, Trusted MACs: {trusted_macs or 'None'}.",
            "Upstream router interface status and VRRP / HSRP state transition logs.",
            "Switch port security logs and spanning-tree topology change notification (TCN) counters.",
        ],
        "caveat": caveat,
    }


def _guidance_flood(
    severity: str,
    comp: Dict[str, Any],
    alert: Dict[str, Any],
) -> Dict[str, Any]:
    """Generate guidance for Gratuitous ARP floods."""
    claimed_mac = comp["claimed_mac"]
    target_ip = comp["target_ip"]
    count = comp["packet_count"]
    window = comp["window_seconds"]
    thresh = comp["threshold"]

    count_str = f"{count} packets" if count is not None else "an elevated number of packets"
    window_str = f"within a {window}s window" if window is not None else "in a short time window"
    thresh_str = f" (threshold: {thresh})" if thresh is not None else ""

    meaning = (
        f"ARGUS observed a high volume of Gratuitous ARP (GARP) packets from MAC {claimed_mac}: "
        f"{count_str} {window_str}{thresh_str}. "
        "Gratuitous ARPs broadcast a device's IP-MAC association without a prior request. "
        "A sudden flood can be an attempt to rapidly poison the ARP caches of all LAN hosts."
    )

    caveat = (
        "High GARP rates can occur legitimately during: operating system bootup, network interface teaming (NIC bonding/LACP) "
        "failover, hypervisor vMotion migrations, cluster heartbeat initialization, or DHCP client address acquisition. "
        "Check whether a server or appliance rebooted around this time."
    )

    if severity == "CRITICAL":
        summary = "Suggested response: Prioritize immediate investigation of sustained activity and escalate"
        risk = (
            "High rate broadcast hazard: Sustained gratuitous ARP flooding can overwrite subnet ARP tables wholesale "
            "and saturate switch control planes or client network stacks."
        )
        steps = [
            f"Identify the physical switch port for source MAC {claimed_mac} via the switch MAC address table.",
            "Check whether the source device is performing an intentional cluster failover or is rebooting.",
            "Correlate with concurrent CONFLICT or DUPLICATE_GATEWAY alerts originating from the same source MAC.",
            "Inspect ARGUS pipeline health to confirm monitor queue depth and ensure zero dropped packets.",
            "If flooding is sustained and non-operational, contact the network/security team to investigate the endpoint.",
        ]
        escalate_when = (
            "Escalate immediately if the burst is accompanied by gateway claims, if the rate continues indefinitely, "
            "or if switch CPU utilization spikes due to broadcast storm activity."
        )
    elif severity == "HIGH":
        summary = "Suggested response: Investigate sustained ARP burst and correlate related alerts"
        risk = (
            "Significant broadcast anomaly: An abnormal rate of unsolicited ARP announcements was observed. "
            "May cause localized broadcast storm or cache overwrite."
        )
        steps = [
            f"Review the observed burst rate ({count_str} in {window_str}) against baseline network traffic.",
            "Check if any virtual machine migrations, Docker/Kubernetes network restarts, or NIC bonding tests occurred.",
            "Look for associated binding conflict alerts involving the same IP or MAC.",
            "Verify device identity through DHCP lease history and asset management.",
            "Preserve alert telemetry and document findings.",
        ]
        escalate_when = (
            "Escalate if the source MAC is claiming multiple distinct IP addresses or if network packet loss increases."
        )
    else:  # MEDIUM or LOW or UNCLASSIFIED
        summary = "Suggested response: Check for legitimate burst or configuration event"
        risk = (
            "Moderate broadcast anomaly: A brief burst of gratuitous ARP announcements exceeded normal threshold. "
            "Often self-limiting and associated with endpoint startup."
        )
        steps = [
            f"Check if source device {claimed_mac} recently reconnected or woke from sleep.",
            "Confirm whether NIC bonding / link aggregation failover triggered gratuitous announcements.",
            "Monitor whether the burst terminates naturally or repeats periodically.",
            "Document observation for baseline threshold tuning if legitimate.",
        ]
        escalate_when = (
            "Escalate if the burst rate increases or if the device begins announcing conflicting gateway addresses."
        )

    return {
        "summary": summary,
        "meaning": meaning,
        "risk": risk,
        "steps": steps,
        "verification": [
            f"Locate source MAC {claimed_mac} in switch MAC address tables to identify the physical port and VLAN.",
            "Examine system logs on the source host for network restart, NIC teaming failover, or DHCP renewal events.",
            "Verify if switch storm control or port broadcast rate-limiting was triggered.",
            "Check ARGUS queue health metrics to confirm the detection engine was not backlogged during the burst.",
        ],
        "avoid": [
            "Do NOT immediately shut down the switch port; benign server cluster failovers legitimately broadcast GARPs.",
            "Do NOT alter global network broadcast settings without confirming the root cause.",
            "Do NOT initiate active network scans targeting the source device.",
        ],
        "escalateWhen": escalate_when,
        "evidenceToPreserve": [
            f"ARGUS alert record ID #{alert.get('id') or 'N/A'}, timestamp, and occurrence count ({alert.get('occurrence_count') or 1}).",
            f"Source MAC: {claimed_mac}, Target IP: {target_ip or 'Broadcast'}, Rate: {count_str} in {window_str}.",
            "Packet capture snippet (PCAP) of the gratuitous ARP broadcast frames if available.",
            "Switch port broadcast counter statistics and storm control logs.",
        ],
        "caveat": caveat,
    }


def _guidance_fallback(
    severity: str,
    alert_type: str,
    comp: Dict[str, Any],
    alert: Dict[str, Any],
) -> Dict[str, Any]:
    """Safe fallback guidance for unknown or unclassified alerts."""
    target_ip = comp["target_ip"]
    claimed_mac = comp["claimed_mac"]

    meaning = (
        f"ARGUS recorded an alert of type '{alert_type}' with severity '{severity}' for IP {target_ip} "
        f"and MAC {claimed_mac}. Detailed pattern matching was not matched for this alert variant."
    )

    summary = (
        "Suggested response: Urgent review of unclassified alert"
        if severity == "CRITICAL"
        else "Suggested response: Review alert evidence and verify baseline"
    )

    return {
        "summary": summary,
        "meaning": meaning,
        "risk": (
            "Unclassified risk: An anomaly was flagged by detection rules. "
            "Inspect raw evidence to determine potential network impact."
        ),
        "steps": [
            "Review the raw evidence dictionary and alert description in the details below.",
            f"Confirm the legitimacy of IP {target_ip} and MAC {claimed_mac} in network asset inventory.",
            "Check for any planned network engineering tasks or abnormal traffic reports.",
            "Preserve alert evidence for technical support review.",
        ],
        "verification": [
            "Cross-reference the timestamp with switch and DHCP server logs.",
            "Verify whether the affected host reports connectivity issues.",
        ],
        "avoid": [
            "Do NOT execute automatic port blocking or device isolation on unclassified events.",
            "Do NOT wipe alert logs or reboot monitoring infrastructure.",
        ],
        "escalateWhen": "Escalate if the alert repeats or if unexpected host disconnection occurs.",
        "evidenceToPreserve": [
            f"Alert ID #{alert.get('id') or 'N/A'}, description, and raw evidence payload.",
            f"Timestamp: {alert.get('timestamp') or 'N/A'}.",
        ],
        "caveat": "This alert type or severity is not standard; guidance is conservative and advisory.",
    }


def _correlate_alerts(
    target_alert: Dict[str, Any],
    all_alerts: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Identify and explain correlations between the target alert and other loaded alerts.

    Correlations are strictly advisory and derived solely from the provided alert list.
    """
    if not all_alerts or not isinstance(all_alerts, list):
        return []

    target_id = target_alert.get("id")
    target_ip = target_alert.get("ip_address")
    target_mac = (target_alert.get("mac_address") or "").lower()

    # Parse target timestamp if available
    target_ts_iso = target_alert.get("timestamp")
    target_ts = None
    if target_ts_iso:
        try:
            from datetime import datetime
            target_ts = datetime.fromisoformat(str(target_ts_iso).replace("Z", "+00:00")).timestamp()
        except Exception:
            target_ts = None

    correlated = []

    for other in all_alerts:
        if not isinstance(other, dict):
            continue
        other_id = other.get("id")
        # Do not correlate an alert with itself
        if target_id is not None and other_id is not None and target_id == other_id:
            continue
        if target_id is None and other is target_alert:
            continue

        other_ip = other.get("ip_address")
        other_mac = (other.get("mac_address") or "").lower()
        other_type = other.get("alert_type")
        other_sev = other.get("severity")

        reasons = []

        if target_ip and other_ip and target_ip == other_ip:
            reasons.append(f"Same Target IP ({target_ip})")

        if target_mac and other_mac and target_mac == other_mac:
            reasons.append(f"Same Claimed MAC ({target_mac})")

        # Temporal correlation within 60 seconds
        other_ts_iso = other.get("timestamp")
        if target_ts is not None and other_ts_iso:
            try:
                from datetime import datetime
                other_ts = datetime.fromisoformat(str(other_ts_iso).replace("Z", "+00:00")).timestamp()
                diff_sec = abs(target_ts - other_ts)
                if diff_sec <= 60:
                    reasons.append(f"Observed within {round(diff_sec)}s window")
            except Exception:
                pass

        if reasons:
            correlated.append({
                "id": other_id,
                "alert_type": other_type,
                "severity": other_sev,
                "timestamp": other.get("timestamp"),
                "ip_address": other_ip,
                "mac_address": other_mac,
                "reasons": reasons,
                "explanation": " · ".join(reasons),
            })

    # Return top 5 most relevant correlations
    return correlated[:5]
