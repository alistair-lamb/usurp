##! Detect ARP cache poisoning and gateway impersonation by watching for an
##! IP address whose claimed MAC changes, or a configured gateway whose MAC moves.
##!
##! This is the defensive half of `usurp`. usurp forges ARP replies that rebind
##! the gateway's IP to the attacker's MAC, so the direct, high-fidelity signal
##! is an IP->MAC binding that flips to a new MAC on the segment.
##!
##! MITRE ATT&CK: T1557.002 - Adversary-in-the-Middle: ARP Cache Poisoning
##!
##! Load it on a Zeek sensor that sees the ARP/broadcast domain you want to
##! watch (a SPAN/mirror port, or Zeek running on the host itself):
##!
##!   zeek -i eth0 detections/zeek/arp-spoof.zeek
##!
##! Tune it from local.zeek, e.g.:
##!
##!   redef ARPSpoof::gateways += { 192.168.50.1 };
##!   redef ARPSpoof::known    += { [192.168.50.1] = "2c:3a:fd:11:22:33" };

module ARPSpoof;

export {
	redef enum Notice::Type += {
		## An IP address was seen claiming a MAC different from the one
		## previously observed (or configured) for it.
		ARP_Cache_Poisoning,
		## A configured gateway IP was seen claiming a new MAC. High
		## confidence: gateways do not normally change their MAC.
		ARP_Gateway_Impersonation,
	};

	## Gateway IPs to watch with high sensitivity. A MAC change on one of
	## these is almost always an attack (or a router/HA failover).
	option gateways: set[addr] = {};

	## Optional known-good IP->MAC bindings. Seed gateways and critical
	## hosts here so the first observed frame is checked against ground
	## truth instead of being learned as the baseline.
	option known: table[addr] of string = {};

	## Suppress repeat notices for the same IP->new-MAC pair for this long.
	option suppress_for: interval = 1 hr;
}

# Learned IP -> MAC bindings (seeded from `known` at startup).
global bindings: table[addr] of string = table();

event zeek_init()
	{
	for ( ip, mac in known )
		bindings[ip] = mac;
	}

function check(spa: addr, sha: string)
	{
	# Ignore incomplete / placeholder senders (ARP probes, etc.).
	if ( sha == "00:00:00:00:00:00" || spa == 0.0.0.0 )
		return;

	if ( spa !in bindings )
		{
		bindings[spa] = sha;   # first sighting of this IP: baseline it
		return;
		}

	if ( bindings[spa] == sha )
		return;                # unchanged, nothing to do

	local old = bindings[spa];
	local is_gw = spa in gateways;

	NOTICE([
		$note = is_gw ? ARP_Gateway_Impersonation : ARP_Cache_Poisoning,
		$msg = fmt("%s changed MAC %s -> %s%s", spa, old, sha,
		           is_gw ? " (configured gateway)" : ""),
		$sub = fmt("%s", spa),
		$identifier = fmt("%s-%s", spa, sha),
		$suppress_for = suppress_for
	]);

	bindings[spa] = sha;       # track the new value so each subsequent flip alerts
	}

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string,
                TPA: addr, THA: string)
	{
	check(SPA, SHA);
	}

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string,
                  TPA: addr, THA: string)
	{
	# Gratuitous ARP and the requests arpspoof emits both carry the sender's
	# claimed binding in SPA/SHA, so check them the same way as replies.
	check(SPA, SHA);
	}
