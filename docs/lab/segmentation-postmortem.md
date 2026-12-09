# Postmortem: two ways out of the lab

**2026-11-09 · Severity: high · Status: fixed and verified; 3 small follow-ups open**

The lab exists so I can attack it, and one rule matters more than the others: attacks stay in the
lab and never reach my home network. During a routine firewall update I found two ways that rule
could be broken. One path went **around** the firewall; the other went **through** it on a rule
that was too broad. I closed and tested both the same day.

## Summary

| | Path 1: around the firewall | Path 2: through the firewall |
|---|---|---|
| What | Kali had a second network adapter on VMware NAT | The ATTACK and TARGET "Allow to Internet" rules had destination "any" |
| Effect | Kali's traffic skipped OPNsense and reached WEB01 (TARGET), the Windows host and the home network | Lab hosts could reach the home network's router and DNS server |
| Found by | The deny test after the OPNsense update | Checking TARGET → MGMT access the same day |
| Fix | One adapter per VM; the host on MGMT only | Internet rules exclude private networks; DNS and time served by each zone's firewall address |

![Before 2026-11-09: Kali reached the home network two ways. Path 1 went from Kali through a VMware NAT adapter to the Windows host, which also had an adapter on TARGET, so traffic reached WEB01 and the home network without passing OPNsense. Path 2 went through OPNsense on internet rules with destination any, which also matched the home network.](../assets/img/lab/seg-before.svg)

## How it was found

After updating OPNsense I ran the update checklist's test that default deny still holds: a port
scan from Kali (`10.10.3.3`, ATTACK) to WEB01 (`10.10.2.10:8080`, TARGET). The rules were correct
(block ATTACK → TARGET, then allow ATTACK → internet, no floating rules), yet the port answered
open.

If the rules were right and the port was open, the traffic wasn't passing the rules. A TCP
traceroute to the same port confirmed it: the first hop was the VMware NAT gateway, not OPNsense.
The firewall never saw the packets.

## Path 1: around the firewall

Kali had a second adapter on VMware NAT, and its default route used it. VMware NAT hands traffic
to the Windows host, and the host had its own virtual adapters on the TARGET and ATTACK networks.
So the host delivered Kali's packets straight to WEB01, and the same path reached the home network
and the internet around every firewall rule. In hindsight it also explained why my PC's browser
could open WEB01 directly while I was building the WAF.

What I changed:

1. Removed Kali's NAT adapter. Kali's default route is now OPNsense's ATTACK address.
2. Moved the Windows host to MGMT only by removing its TARGET and ATTACK adapters. It now reaches
   those zones through OPNsense, with persistent routes, and its access into ATTACK is limited to
   SSH and the Kali and Caldera tool ports.
3. Made it a standing rule in the build checklists: **one adapter per VM, on its own zone; internet
   through OPNsense, never VMware NAT** (only the firewall's WAN uses NAT).

The same scan from Kali now reads `filtered`. OPNsense logs the block (ATTACK interface,
Kali → WEB01:8080, visible in Splunk), and Suricata raises `ET SCAN NMAP -sS` (Wazuh rule
`100003`, level 10). The traceroute's first hop is OPNsense, and the tool connections from my PC
into ATTACK still work.

## Path 2: through the firewall

While checking what TARGET could reach in MGMT, I found the domain controller using the home
network's DNS servers as its forwarders. TARGET's "Allow TARGET to Internet" rule allowed it,
because its destination was "any", and ATTACK had the same kind of rule. "Any" matched three
things: the internet, the home network, and the firewall's own services. From Kali, connections to
the home router's web port and to the home DNS server both succeeded.

I fixed it in this order so nothing lost DNS or time:

1. TARGET rules, top to bottom: allow the Wazuh agent ports to the Wazuh server, block TARGET → MGMT,
   block TARGET → ATTACK, then the internet rule.
2. Pointed the domain controller's DNS forwarder and time source at its own zone's firewall address
   (the lab's resolver forwards the queries on).
3. Created an alias `PRIVATE_NETS` (all private address ranges, lab and home) and changed both
   internet rules to destination "not `PRIVATE_NETS`".
4. That broke the domain controller's DNS, because its zone's firewall address is private too. I
   added a top rule per zone that allows only DNS and time to the zone's own firewall address.

From Kali, the home router and DNS server are now blocked (both were open before), and the internet
still works. From the domain controller, only the Wazuh agent port is reachable on MGMT; the web
consoles of Wazuh, Splunk and n8n are blocked. DNS and time work in both zones, and the Wazuh
agents stayed connected.

![After the fix: Kali has one adapter, so all traffic passes OPNsense. OPNsense blocks ATTACK to TARGET and blocks the home network, while internet access still works. The Windows host is on MGMT only and reaches the zones through OPNsense.](../assets/img/lab/seg-after.svg)

## What went well

- The deny test on the firewall update checklist caught it.
- I didn't dismiss "rules correct but port open", and that mismatch led straight to the path.
- Safeguards came first. Before the update I took an encrypted config backup and a VM snapshot,
  so the rule changes could be undone. Before removing the host's adapters I added the routes and
  narrow rules it needed, so no tooling broke.
- The fix shows up in the firewall log and as a Suricata alert as well as in the scan result.

## What went wrong

- Reviewing rules and running port scans shows whether traffic is blocked, but not which way the
  packets travel, so a route around the firewall stayed invisible until a result contradicted the
  rules.
- A NAT adapter on Kali and host adapters on the TARGET and ATTACK networks each looked harmless on
  their own. Until this, no checklist looked for extra adapters on lab VMs or the host.
- "Destination any" looked like "the internet" in the rule list. When I narrowed it, the domain
  controller's DNS broke, because the old rule had also been allowing its queries to the firewall.

## Lessons

1. A firewall rule only protects traffic that passes through the firewall. Test segmentation with a
   traceroute as well as a port scan; an open port behind correct rules means checking the path.
2. OPNsense ends every interface with an implicit deny, so ask whether any pass rule matches the
   traffic.
3. Destination "any" also matches private networks and the firewall itself. Write internet rules
   as "not private networks", then add back what the zone needs from the firewall (DNS, time).
4. After every rule change, test DNS and time: narrowing a broad rule breaks whatever it was
   allowing.

## Follow-ups

| Item | Status |
|---|---|
| One adapter per VM, host on MGMT only, internet rules exclude private networks | Done 2026-11-09 |
| Standing rule added to the build checklist and topology notes | Done |
| Check the lab VMs that were powered off that day for NAT or bridged adapters, when next used | **Open** |
| Point the Ubuntu endpoint's time source at its zone's firewall address, when next powered on | **Open** |
| Turn on logging for the TARGET block rules | **Open** |

## Evidence

The full working notes (commands, outputs, rule tables as built) are in the lab's private
runbooks. On this site: the [architecture](architecture.md) page's zone design and the
[data flow](architecture.md#data-flow) that carries the firewall logs and Suricata alerts used to
verify the fix.
