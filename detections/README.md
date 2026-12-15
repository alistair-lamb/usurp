# Detecting usurp

usurp exists to be caught. This directory is the other half of the loop: the detection
for what usurp does, plus a way to prove the detection actually fired on a real attack.

- **[`zeek/arp-spoof.zeek`](zeek/arp-spoof.zeek)** — a Zeek policy that watches ARP on the
  segment and raises a notice when an IP's claimed MAC changes, or when a configured gateway's
  MAC moves (high confidence).
- **[`sigma/arp_cache_poisoning.yml`](sigma/arp_cache_poisoning.yml)** — a Sigma rule over
  Zeek's `notice.log` so the same detection drops into a SIEM / detection-as-code pipeline,
  ATT&CK-mapped to [T1557.002](https://attack.mitre.org/techniques/T1557/002/).

## Why ARP, and why this signal

usurp poisons by forging ARP replies that bind the **gateway's IP to the attacker's MAC**. So
the highest-fidelity signal isn't volume or timing — it's the binding itself: an IP that was at
one MAC is suddenly claimed by another. A gateway changing MAC is the loudest version of this,
because gateways effectively never do it on their own. The Zeek policy tracks `IP -> MAC` from
the sender fields of every ARP frame and alerts on a flip; seed `known` with your real gateway
binding so the very first forged reply is caught against ground truth instead of baselined.

## Attack → alert → proof

```
ATTACK                         ALERT                              PROOF
---------------------------    --------------------------------   ------------------------------
sudo usurp -V -r \             ARPSpoof::ARP_Gateway_             usurp -V classifies each host:
     192.168.50.0/24             Impersonation in notice.log        PASS   -> poison took
                               -> Sigma fires in the SIEM           BYPASS -> poison missed
                                                                    LOST   -> entry expired
```

A sample `notice.log` line from the sweep above:

```
#note                              msg                                               sub
ARPSpoof::ARP_Gateway_Impersonation 192.168.50.1 changed MAC 2c:3a:fd:11:22:33 ->     192.168.50.1
                                    aa:bb:cc:00:11:22 (configured gateway)
```

The `--verify` pass is what turns this from a demo into a measurement. Because usurp tells you
which hosts were **actually** poisoned (`PASS`) and which were not (`BYPASS` / `LOST`), you can:

- confirm each alert is a **true positive**, not a coincidence of normal churn;
- measure what the rule **missed** — hosts that verified `PASS` but produced no notice;
- pair it with usurp's timing flags (`-O`, `-w`, `-R`) to find how slow a sweep has to get
  before the detection stops firing. That number is your detection's real floor.

## Running it

```bash
# On a sensor watching the segment (SPAN port, or Zeek on the host):
zeek -i eth0 detections/zeek/arp-spoof.zeek \
  "ARPSpoof::gateways += { 192.168.50.1 }"

# Then, from an attacker host on the same segment:
sudo usurp -V -r 192.168.50.0/24

# tail -f notice.log  — the ARPSpoof:: notices appear as the sweep lands.
```

Convert the Sigma rule to your backend with [sigma-cli](https://github.com/SigmaHQ/sigma-cli),
e.g. `sigma convert -t <backend> sigma/arp_cache_poisoning.yml`.

## Tuning

The honest false positives are legitimate IP→MAC moves: DHCP churn, a NIC or hardware swap, and
gateway HA failover (VRRP / CARP / HSRP) moving a virtual IP between real MACs. In a stable lab
these are rare; in production, scope `gateways` tightly and allow-list known failover pairs. DHCP
snooping with Dynamic ARP Inspection (DAI) prevents the attack upstream of this detection — if
you run DAI, usurp's `BYPASS` / `LOST` verdicts are how you confirm it's actually working.
