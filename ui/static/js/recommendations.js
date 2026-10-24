/**
 * Argus Context-Aware Alert Recommendations Engine (Frontend)
 *
 * Provides deterministic, pure client-side advisory guidance for security analysts.
 * Zero side-effects: never transmits packets, modifies caches, or alters server data.
 */

(function (global) {
    'use strict';

    function getAlertRecommendation(alert, allAlerts) {
        if (!alert || typeof alert !== 'object') {
            alert = {};
        }

        // Defensive normalization
        const rawSev = String(alert.severity || '').trim().toUpperCase();
        const rawType = String(alert.alert_type || '').trim().toUpperCase();

        const validSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
        const validTypes = ['CONFLICT', 'DUPLICATE_GATEWAY', 'FLOOD'];

        const severity = validSeverities.includes(rawSev) ? rawSev : (rawSev || 'UNCLASSIFIED');
        const alertType = validTypes.includes(rawType) ? rawType : (rawType || 'UNKNOWN');

        const evidence = (alert.evidence && typeof alert.evidence === 'object') ? alert.evidence : {};

        const targetIp = alert.ip_address || evidence.ip_address || evidence.gateway_ip || evidence.claimed_ip || 'Not available';
        const claimedMac = alert.mac_address || evidence.claimed_mac || evidence.source_mac || 'Not available';
        const previousMac = evidence.previous_mac || (Array.isArray(evidence.trusted_macs) ? evidence.trusted_macs.join(', ') : null);

        const comparison = {
            targetIp: targetIp,
            claimedMac: claimedMac,
            previousMac: previousMac,
            hasComparison: Boolean(previousMac),
            isGateway: Boolean(evidence.is_gateway || alertType === 'DUPLICATE_GATEWAY'),
            isFlapping: Boolean(evidence.is_flapping),
            opcode: evidence.opcode || null,
            ruleId: evidence.rule_id || null,
            secondsSincePrevious: evidence.seconds_since_previous !== undefined ? evidence.seconds_since_previous : null,
            packetCount: evidence.packet_count !== undefined ? evidence.packet_count : null,
            windowSeconds: evidence.window_seconds !== undefined ? evidence.window_seconds : null,
            threshold: evidence.threshold !== undefined ? evidence.threshold : null
        };

        let guidance;
        if (alertType === 'CONFLICT') {
            guidance = guidanceConflict(severity, comparison, alert);
        } else if (alertType === 'DUPLICATE_GATEWAY') {
            guidance = guidanceDuplicateGateway(severity, comparison, alert);
        } else if (alertType === 'FLOOD') {
            guidance = guidanceFlood(severity, comparison, alert);
        } else {
            guidance = guidanceFallback(severity, alertType, comparison, alert);
        }

        guidance.severity = severity;
        guidance.alertType = alertType;
        guidance.comparison = comparison;
        guidance.relatedAlerts = correlateAlerts(alert, allAlerts || []);

        return guidance;
    }

    function guidanceConflict(severity, comp, alert) {
        const ip = comp.targetIp;
        const mac = comp.claimedMac;
        const prev = comp.previousMac;

        const meaning = `ARGUS detected that IP address ${ip} is being claimed by MAC address ${mac}, ` +
            `which differs from the previously recorded binding${prev ? ` (${prev})` : ''}. ` +
            `This indicates that two different physical network interfaces have claimed the same IPv4 address.`;

        const caveat = `An IP-to-MAC conflict can stem from benign network events: DHCP lease reassignment, device replacement, ` +
            `host roaming between access points, or virtual machine migration. Do not treat this observation as a confirmed attack without verification.`;

        let summary, risk, steps, escalateWhen;

        if (severity === 'CRITICAL') {
            summary = 'Suggested response: Urgent verification and escalation';
            risk = `High impact risk: This conflict affects critical infrastructure or the default gateway. ` +
                `If unauthorized, traffic intended for ${ip} may be misdirected or intercepted via ARP cache poisoning (MITM).`;
            steps = [
                `Urgently inspect trusted network inventory or IPAM records for ${ip} to verify the authorized device owner.`,
                `Cross-reference switch port tables for claimed MAC (${mac}) and previous MAC (${prev || 'known baseline'}).`,
                `Check network engineering logs for recent emergency hardware replacements, hypervisor failovers, or DHCP scope changes.`,
                `Correlate with concurrent DUPLICATE_GATEWAY or FLOOD alerts in ARGUS around the same timestamp.`,
                `If the conflict is unexplained and traffic interception is suspected, immediately initiate the incident response protocol.`
            ];
            escalateWhen = `Escalate immediately if the IP belongs to a core gateway, domain controller, or server, ` +
                `or if the conflict persists and no authorized network maintenance is documented.`;
        } else if (severity === 'HIGH') {
            summary = 'Suggested response: Investigate promptly';
            risk = `Substantial risk: Multiple MAC addresses are competing for ${ip} in rapid succession. ` +
                `The affected host may experience connection drops, intermittent reachability, or session hijacking.`;
            steps = [
                `Compare the claimed MAC (${mac}) with the previously observed MAC (${prev || 'previous device'}).`,
                `Consult DHCP server lease logs and switch MAC address tables to identify the physical switch port.`,
                `Determine whether the claimed MAC is announcing additional IP addresses across the subnet.`,
                `Review concurrent ARGUS alerts to check for gratuitous flood bursts from the same hardware source.`,
                `Preserve timestamped alert evidence and notify the network administrator if unauthorized.`
            ];
            escalateWhen = `Escalate if repeated binding changes occur (MAC flapping), if multiple users report duplicate IP warnings, ` +
                `or if the claimed MAC cannot be found in legitimate asset inventory.`;
        } else {
            summary = 'Suggested response: Verify the binding';
            risk = `Moderate anomaly: A new MAC address claimed ${ip}. This may be an unauthorized claim or routine DHCP lease churn.`;
            steps = [
                `Compare the new claim (${mac}) with the previous MAC (${prev || 'baseline'}).`,
                `Check trusted network inventory, DHCP lease history, or router/switch ARP tables.`,
                `Confirm whether a device replacement, DHCP release/renew, or scheduled maintenance occurred.`,
                `Observe whether the binding remains stable or alternates between different hardware addresses.`,
                `Record verification notes before taking any configuration action.`
            ];
            escalateWhen = `Escalate if the mapping alternates repeatedly between MACs or if the host owner reports connectivity anomalies.`;
        }

        return {
            summary: summary,
            meaning: meaning,
            risk: risk,
            steps: steps,
            verification: [
                `Query the switch ARP table for ${ip} from an authorized management console.`,
                `Check DHCP server logs to confirm whether ${mac} received an authorized lease for ${ip}.`,
                `Inspect the physical switch port table to identify the port, VLAN, and speed of the claiming MAC.`,
                `Confirm with the device owner whether new hardware or a USB-to-Ethernet dongle was connected.`
            ],
            avoid: [
                `Do NOT blindly block the MAC address on the switch without confirming if it belongs to a legitimate device or staff laptop.`,
                `Do NOT flush network-wide ARP caches prematurely, as this will erase forensic evidence in switch tables.`,
                `Do NOT conduct intrusive active port scans or send unsolicited injection packets from ARGUS.`
            ],
            escalateWhen: escalateWhen,
            evidenceToPreserve: [
                `ARGUS alert record ID #${alert.id || 'N/A'}, timestamp, and occurrence count (${alert.occurrence_count || 1}).`,
                `Claimed MAC: ${mac}, Previous MAC: ${prev || 'N/A'}, Target IP: ${ip}.`,
                `Switch CAM / MAC address table dump and port security violation counters.`,
                `DHCP server audit logs for the 30-minute window surrounding the event.`
            ],
            caveat: caveat
        };
    }

    function guidanceDuplicateGateway(severity, comp, alert) {
        const ip = comp.targetIp;
        const mac = comp.claimedMac;
        const trusted = comp.previousMac;

        const meaning = `ARGUS observed MAC address ${mac} claiming to be the default gateway (${ip}). ` +
            `This MAC does not match the configured or previously trusted gateway MAC${trusted ? ` (${trusted})` : ''}. ` +
            `Because the default gateway routes external and inter-VLAN traffic, rogue gateway claims ` +
            `can divert subnet traffic through an unauthorized machine.`;

        const caveat = `While duplicate gateway claims are classic indicators of ARP-based Man-in-the-Middle attacks, ` +
            `they can also be caused by authorized gateway redundancy protocols (VRRP, HSRP, CARP), router failover, ` +
            `or a recently replaced router NIC whose MAC was not yet added to ARGUS's trusted allowlist.`;

        let summary, risk, steps, escalateWhen;

        if (severity === 'CRITICAL') {
            summary = 'Suggested response: Urgently validate gateway identity and escalate if unexplained';
            risk = `Severe security hazard: Subnet traffic may currently be diverted through an unauthorized entity, ` +
                `exposing credentials, unencrypted payloads, and DNS queries to inspection or tampering.`;
            steps = [
                `Urgently verify whether an authorized router failover (e.g. VRRP/HSRP) or hardware upgrade is active for ${ip}.`,
                `Locate the switch port for claimed MAC (${mac}) using switch management (CAM/MAC table lookup).`,
                `Check if the claimed MAC matches a known infrastructure device, secondary router, or virtual firewall.`,
                `Correlate with concurrent CONFLICT and FLOOD alerts across other subnet hosts in ARGUS.`,
                `If the claim cannot be attributed to authorized gateway operations, notify security and network leads immediately.`
            ];
            escalateWhen = `Escalate immediately if the claimed MAC is unknown, if gateway failover is not in progress, ` +
                `or if multiple subnet clients report certificate warnings or connectivity degradation.`;
        } else if (severity === 'HIGH') {
            summary = 'Suggested response: Investigate competing gateway claim promptly';
            risk = `Substantial risk: An unexpected device is claiming the default gateway IP. ` +
                `Subnet hosts may experience intermittent routing or man-in-the-middle interception.`;
            steps = [
                `Inspect core router logs to confirm active gateway state and physical interface MAC for ${ip}.`,
                `Check with the network engineering team for planned maintenance or gateway failover exercises.`,
                `Determine the switch port associated with the claiming MAC address.`,
                `Review ARGUS alert history for previous occurrences or flapping behavior from this source.`,
                `Preserve captured evidence and alert the network administrator.`
            ];
            escalateWhen = `Escalate if the claim is unrecognized, repeats across audit cycles, or coincides with traffic anomalies.`;
        } else {
            summary = 'Suggested response: Verify expected gateway and check for planned failover';
            risk = `Potential anomaly: An alternative MAC address claimed the gateway IP. ` +
                `May represent an unconfigured secondary VRRP router or an unauthorized device.`;
            steps = [
                `Check if ${mac} is a legitimate secondary or standby gateway router.`,
                `Confirm whether VRRP / HSRP virtual MACs are configured on the network segment.`,
                `Update ARGUS's trusted gateway MAC allowlist in configuration if this is an approved router.`,
                `Monitor gateway traffic passively to verify binding stability.`
            ];
            escalateWhen = `Escalate if the secondary claim is verified as coming from a non-routing endpoint (e.g. workstation or IoT device).`;
        }

        return {
            summary: summary,
            meaning: meaning,
            risk: risk,
            steps: steps,
            verification: [
                `Query the core router console directly to verify its physical MAC and active VRRP/HSRP virtual MAC.`,
                `Check switch MAC tables ('show mac address-table address ${mac}') to identify the ingress port.`,
                `Verify whether 802.1X, DHCP Snooping, or Dynamic ARP Inspection (DAI) logged any binding conflicts.`,
                `Confirm that the claimed MAC is not an unmanaged access point, rogue hypervisor vSwitch, or tethered device.`
            ],
            avoid: [
                `Do NOT prematurely disconnect the switch port or block the MAC without verifying if it is the genuine router.`,
                `Do NOT apply automated host-level ARP cache flushes that could cause sudden connectivity blackouts.`,
                `Do NOT send active ARP probe bursts into the subnet from ARGUS.`
            ],
            escalateWhen: escalateWhen,
            evidenceToPreserve: [
                `ARGUS alert record ID #${alert.id || 'N/A'}, timestamp, and occurrence count (${alert.occurrence_count || 1}).`,
                `Configured Gateway IP: ${ip}, Claimed MAC: ${mac}, Trusted MACs: ${trusted || 'None'}.`,
                `Upstream router interface status and VRRP / HSRP state transition logs.`,
                `Switch port security logs and spanning-tree topology change notification (TCN) counters.`
            ],
            caveat: caveat
        };
    }

    function guidanceFlood(severity, comp, alert) {
        const ip = comp.targetIp;
        const mac = comp.claimedMac;
        const count = comp.packetCount;
        const window = comp.windowSeconds;
        const thresh = comp.threshold;

        const countStr = count !== null ? `${count} packets` : 'an elevated number of packets';
        const windowStr = window !== null ? `within a ${window}s window` : 'in a short time window';
        const threshStr = thresh !== null ? ` (threshold: ${thresh})` : '';

        const meaning = `ARGUS observed a high volume of Gratuitous ARP (GARP) packets from MAC ${mac}: ` +
            `${countStr} ${windowStr}${threshStr}. ` +
            `Gratuitous ARPs broadcast a device's IP-MAC association without a prior request. ` +
            `A sudden flood can be an attempt to rapidly poison the ARP caches of all LAN hosts.`;

        const caveat = `High GARP rates can occur legitimately during: operating system bootup, network interface teaming (NIC bonding/LACP) ` +
            `failover, hypervisor vMotion migrations, cluster heartbeat initialization, or DHCP client address acquisition. ` +
            `Check whether a server or appliance rebooted around this time.`;

        let summary, risk, steps, escalateWhen;

        if (severity === 'CRITICAL') {
            summary = 'Suggested response: Prioritize immediate investigation of sustained activity and escalate';
            risk = `High rate broadcast hazard: Sustained gratuitous ARP flooding can overwrite subnet ARP tables wholesale ` +
                `and saturate switch control planes or client network stacks.`;
            steps = [
                `Identify the physical switch port for source MAC ${mac} via the switch MAC address table.`,
                `Check whether the source device is performing an intentional cluster failover or is rebooting.`,
                `Correlate with concurrent CONFLICT or DUPLICATE_GATEWAY alerts originating from the same source MAC.`,
                `Inspect ARGUS pipeline health to confirm monitor queue depth and ensure zero dropped packets.`,
                `If flooding is sustained and non-operational, contact the network/security team to investigate the endpoint.`
            ];
            escalateWhen = `Escalate immediately if the burst is accompanied by gateway claims, if the rate continues indefinitely, ` +
                `or if switch CPU utilization spikes due to broadcast storm activity.`;
        } else if (severity === 'HIGH') {
            summary = 'Suggested response: Investigate sustained ARP burst and correlate related alerts';
            risk = `Significant broadcast anomaly: An abnormal rate of unsolicited ARP announcements was observed. ` +
                `May cause localized broadcast storm or cache overwrite.`;
            steps = [
                `Review the observed burst rate (${countStr} in ${windowStr}) against baseline network traffic.`,
                `Check if any virtual machine migrations, Docker/Kubernetes network restarts, or NIC bonding tests occurred.`,
                `Look for associated binding conflict alerts involving the same IP or MAC.`,
                `Verify device identity through DHCP lease history and asset management.`,
                `Preserve alert telemetry and document findings.`
            ];
            escalateWhen = `Escalate if the source MAC is claiming multiple distinct IP addresses or if network packet loss increases.`;
        } else {
            summary = 'Suggested response: Check for legitimate burst or configuration event';
            risk = `Moderate broadcast anomaly: A brief burst of gratuitous ARP announcements exceeded normal threshold. ` +
                `Often self-limiting and associated with endpoint startup.`;
            steps = [
                `Check if source device ${mac} recently reconnected or woke from sleep.`,
                `Confirm whether NIC bonding / link aggregation failover triggered gratuitous announcements.`,
                `Monitor whether the burst terminates naturally or repeats periodically.`,
                `Document observation for baseline threshold tuning if legitimate.`
            ];
            escalateWhen = `Escalate if the burst rate increases or if the device begins announcing conflicting gateway addresses.`;
        }

        return {
            summary: summary,
            meaning: meaning,
            risk: risk,
            steps: steps,
            verification: [
                `Locate source MAC ${mac} in switch MAC address tables to identify the physical port and VLAN.`,
                `Examine system logs on the source host for network restart, NIC teaming failover, or DHCP renewal events.`,
                `Verify if switch storm control or port broadcast rate-limiting was triggered.`,
                `Check ARGUS queue health metrics to confirm the detection engine was not backlogged during the burst.`
            ],
            avoid: [
                `Do NOT immediately shut down the switch port; benign server cluster failovers legitimately broadcast GARPs.`,
                `Do NOT alter global network broadcast settings without confirming the root cause.`,
                `Do NOT initiate active network scans targeting the source device.`
            ],
            escalateWhen: escalateWhen,
            evidenceToPreserve: [
                `ARGUS alert record ID #${alert.id || 'N/A'}, timestamp, and occurrence count (${alert.occurrence_count || 1}).`,
                `Source MAC: ${mac}, Target IP: ${ip || 'Broadcast'}, Rate: ${countStr} in ${windowStr}.`,
                `Packet capture snippet (PCAP) of the gratuitous ARP broadcast frames if available.`,
                `Switch port broadcast counter statistics and storm control logs.`
            ],
            caveat: caveat
        };
    }

    function guidanceFallback(severity, alertType, comp, alert) {
        const ip = comp.targetIp;
        const mac = comp.claimedMac;

        const meaning = `ARGUS recorded an alert of type '${alertType}' with severity '${severity}' for IP ${ip} ` +
            `and MAC ${mac}. Detailed pattern matching was not matched for this alert variant.`;

        const summary = severity === 'CRITICAL'
            ? 'Suggested response: Urgent review of unclassified alert'
            : 'Suggested response: Review alert evidence and verify baseline';

        return {
            summary: summary,
            meaning: meaning,
            risk: `Unclassified risk: An anomaly was flagged by detection rules. ` +
                `Inspect raw evidence to determine potential network impact.`,
            steps: [
                `Review the raw evidence dictionary and alert description in the details below.`,
                `Confirm the legitimacy of IP ${ip} and MAC ${mac} in network asset inventory.`,
                `Check for any planned network engineering tasks or abnormal traffic reports.`,
                `Preserve alert evidence for technical support review.`
            ],
            verification: [
                `Cross-reference the timestamp with switch and DHCP server logs.`,
                `Verify whether the affected host reports connectivity issues.`
            ],
            avoid: [
                `Do NOT execute automatic port blocking or device isolation on unclassified events.`,
                `Do NOT wipe alert logs or reboot monitoring infrastructure.`
            ],
            escalateWhen: `Escalate if the alert repeats or if unexpected host disconnection occurs.`,
            evidenceToPreserve: [
                `Alert ID #${alert.id || 'N/A'}, description, and raw evidence payload.`,
                `Timestamp: ${alert.timestamp || 'N/A'}.`
            ],
            caveat: `This alert type or severity is not standard; guidance is conservative and advisory.`
        };
    }

    function correlateAlerts(targetAlert, allAlerts) {
        if (!Array.isArray(allAlerts) || allAlerts.length === 0) {
            return [];
        }

        const targetId = targetAlert.id;
        const targetIp = targetAlert.ip_address;
        const targetMac = (targetAlert.mac_address || '').toLowerCase();

        let targetTs = null;
        if (targetAlert.timestamp) {
            try {
                targetTs = new Date(targetAlert.timestamp).getTime();
            } catch (e) {
                targetTs = null;
            }
        }

        const correlated = [];

        for (let i = 0; i < allAlerts.length; i++) {
            const other = allAlerts[i];
            if (!other || typeof other !== 'object') continue;

            const otherId = other.id;
            if (targetId !== undefined && otherId !== undefined && targetId === otherId) {
                continue;
            }
            if (targetId === undefined && other === targetAlert) {
                continue;
            }

            const otherIp = other.ip_address;
            const otherMac = (other.mac_address || '').toLowerCase();
            const reasons = [];

            if (targetIp && otherIp && targetIp === otherIp) {
                reasons.append ? reasons.append(`Same Target IP (${targetIp})`) : reasons.push(`Same Target IP (${targetIp})`);
            }

            if (targetMac && otherMac && targetMac === otherMac) {
                reasons.push(`Same Claimed MAC (${targetMac})`);
            }

            if (targetTs !== null && other.timestamp) {
                try {
                    const otherTs = new Date(other.timestamp).getTime();
                    const diffSec = Math.abs(targetTs - otherTs) / 1000;
                    if (diffSec <= 60) {
                        reasons.push(`Observed within ${Math.round(diffSec)}s window`);
                    }
                } catch (e) {
                    // Ignore date parse issues
                }
            }

            if (reasons.length > 0) {
                correlated.push({
                    id: otherId,
                    alert_type: other.alert_type,
                    severity: other.severity,
                    timestamp: other.timestamp,
                    ip_address: otherIp,
                    mac_address: otherMac,
                    reasons: reasons,
                    explanation: reasons.join(' · ')
                });
            }
        }

        return correlated.slice(0, 5);
    }

    // Export for Browser & Node.js test environments
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = {
            getAlertRecommendation: getAlertRecommendation,
            correlateAlerts: correlateAlerts
        };
    } else {
        global.ArgusRecommendations = {
            getAlertRecommendation: getAlertRecommendation,
            correlateAlerts: correlateAlerts
        };
    }

})(typeof window !== 'undefined' ? window : this);
