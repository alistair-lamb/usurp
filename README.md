# usurp

Subnet-wide ARP poisoner for validating ARP-spoofing detections in a lab. Linux and macOS.

`usurp` discovers live hosts on the local subnet, prints them with vendor lookups, and then
tells each one that the default gateway now lives at your MAC address — usurping the gateway's
place on the segment. It is built for people testing whether their IDS/SIEM rules, switch
features, or NDR sensors actually catch ARP spoofing — not for long-running stealth MITM.

> **The other half — detection.** usurp ships with the detection for what it does. See
> [`detections/`](detections/) for a Zeek policy and a Sigma rule that catch the poisoning, and
> the full **attack → alert → proof** loop that uses `--verify` as ground truth.

```
$ sudo ./usurp.sh -V -r
[*] scanning 192.168.50.0/24 ...
interface  eth0   mac aa:bb:cc:00:11:22
gateway    192.168.50.1
local      192.168.50.77/24   subnet 192.168.50.0/24

IP               MAC                LIKELY VENDOR
------------------------------------------------------------
192.168.50.1     2c:3a:fd:11:22:33  Ubiquiti Inc  <- gateway
192.168.50.20    00:1c:42:aa:bb:cc  Parallels, Inc.
192.168.50.31    b8:27:eb:dd:ee:ff  Raspberry Pi Foundation
192.168.50.44    d8:3a:dd:12:34:56  Espressif Inc.

[*] gateway MAC: 2c:3a:fd:11:22:33
[*] forwarding: OFF (poisoned traffic is black-holed)
...
```

## Quickstart

```bash
./install-deps.sh                              # install arpspoof/nmap/tcpdump
sudo ./usurp.sh -h                             # see all options
sudo ./usurp.sh -y                             # discover + poison the whole subnet
sudo ./usurp.sh -t 192.168.50.20 -f -r         # one target, full MITM, restore on exit
sudo ./usurp.sh -d 300 -V -r -y                # timed 5-minute run, verified, restored
```

## Requirements

| | |
|---|---|
| OS | Linux, macOS |
| Privileges | root (raw sockets) |
| Required | `arpspoof` from dsniff |
| Optional | `nmap` (host discovery + vendors), `tcpdump` (`--verify`) |

The bundled installer detects your platform and package manager and installs only what's missing:

```bash
./install-deps.sh          # add -y to skip the prompt
```

Or install the dependencies by hand:

```bash
# Debian/Ubuntu
sudo apt install dsniff nmap tcpdump

# Fedora
sudo dnf install dsniff nmap tcpdump

# macOS (tcpdump ships with the OS)
brew install dsniff nmap
```

On macOS, `dsniff` depends on an old libpcap API and the brew formula can produce a binary that
exits immediately on Apple Silicon. Run it from a real terminal under `sudo`; if it still dies,
build dsniff against a patched libpcap.

## Install

```bash
git clone https://github.com/<you>/usurp.git
cd usurp
sudo make install          # -> /usr/local/bin/usurp
```

Or just run `sudo ./usurp.sh`.

## Usage

```
sudo usurp [options]
```

### Discovery
| Flag | Meaning |
|---|---|
| `-i IFACE` | Interface to use (default: from the routing table) |
| `-g GATEWAY` | Gateway to impersonate (default: auto-detected) |
| `-t LIST` | Comma-separated targets; skips discovery |
| `-n` | No nmap, use the ARP/neighbour table only |

### Traffic
| Flag | Meaning |
|---|---|
| `-f` / `--forward` | Enable IPv4 forwarding so traffic passes through you |
| `-o` / `--one-way` | Poison hosts only; do not poison the gateway |

### Timing
| Flag | Meaning |
|---|---|
| `-R RATE` / `--rate` | Hosts poisoned per second (default `4`) |
| `-j PERCENT` / `--jitter` | Randomise each interval by ±PERCENT (default `40`) |
| `-w SECONDS` / `--window` | Spread all targets across this window instead of using `-R` |
| `-O` / `--organic` | Shuffle order and draw delays from a long-tailed distribution |
| `-d SECONDS` / `--duration` | Hold the poison this long, then stop and clean up (default: until Ctrl-C) |

### Verification
| Flag | Meaning |
|---|---|
| `-V` / `--verify` | Capture traffic after poisoning and classify each host |
| `-T SECONDS` / `--verify-timeout` | Capture window (default `6`) |
| `-s` / `--strict` | Exit non-zero if any host fails |

### Other
| Flag | Meaning |
|---|---|
| `-r` / `--restore` | Restore forwarding value and flush ARP cache on exit |
| `-y` / `--yes` | Skip the confirmation prompt |
| `-v`, `-h` | Version, help |

## What it actually does

1. Detects the platform and resolves gateway, interface, local address, and subnet.
2. Enumerates live hosts (`nmap -sn`, or the neighbour table with `-n`).
3. Prints the subnet, the gateway, and every host with MAC and vendor.
4. Sets `net.ipv4.ip_forward` (Linux) or `net.inet.ip.forwarding` (macOS) per `-f`.
5. Runs `arpspoof -t <host> <gateway>` per target, telling each host the gateway is at your MAC.
   Unless `-o` is given, it also runs `arpspoof -t <gateway> <host>` so return traffic comes back
   through you.

Direction matters. Poisoning only the hosts (`-o`) reliably trips duplicate-ARP and MAC-change
rules, but black-holes traffic because the gateway never learns to route replies through you.
Bidirectional poisoning is what makes a real MITM possible — which is why it is the default and
`-f` exists to make it functional.

## Timing: rate, jitter, organic mode, and duration

A flat poison sweep is a burst: N gratuitous ARPs within a second or two. Almost every sensor
flags that, which is useful for confirming a rule fires and useless for testing whether a slow
sweep is detected.

- `-R` sets a fixed mean interval between hosts.
- `-j` randomises each interval by a percentage so bursts are not perfectly periodic.
- `-O` switches to exponential inter-arrival times (the shape real DHCP churn and roaming
  produces) and shuffles the target order so the sweep does not walk the subnet sequentially.
- `-w` pins the total sweep duration and derives the mean from it, so `-w 300` over 30 hosts is
  one host every ~10s regardless of `-R`.
- `-d` caps how long the poison is *held*. After the sweep lands (and after `-V` runs), usurp
  keeps the ARP entries poisoned for this many seconds, then stops and cleans up on its own.
  Without `-d` it runs until you Ctrl-C. Pairs naturally with `-r` for a hands-off, self-restoring
  test window, and with `-s` so the timed run still exits non-zero on a verification failure.

Organic mode is the one to reach for when the test is "does our detection catch a patient
attacker", not "does our detection catch ARP spoofing at all".

## Reading `--verify`

You cannot read a remote host's ARP cache, so the script captures frames *from* each target for
the timeout window and classifies the ethernet destination:

| Verdict | Meaning |
|---|---|
| `PASS` | Frames from the host addressed to your MAC with a non-local IP destination — it is routing through you |
| `BYPASS` | Frames from the host addressed to the real gateway MAC — the poison did not take |
| `LOST` | Host is broadcasting ARP requests for the gateway — its entry expired or was overwritten |
| `UNVERIFIED` | No frames seen; the host is idle, so re-run with traffic or a longer `-T` |

`BYPASS` and `LOST` are real failures worth chasing: a second poisoner on the segment, a static
ARP entry, DHCP snooping with dynamic ARP inspection, or port security pinning the MAC.

## Detecting it

usurp exists to be caught, so it ships with the detection for what it does. The
[`detections/`](detections/) directory is the other half of the loop:

- **[`detections/zeek/arp-spoof.zeek`](detections/zeek/arp-spoof.zeek)** — a Zeek policy that
  watches ARP and raises a notice when an IP's MAC changes, or when a configured gateway's MAC
  moves (high confidence). usurp forges ARP replies that rebind the gateway IP to your MAC, so
  the binding flip *is* the attack.
- **[`detections/sigma/arp_cache_poisoning.yml`](detections/sigma/arp_cache_poisoning.yml)** —
  a Sigma rule over Zeek's `notice.log` so it drops into a SIEM / detection-as-code pipeline,
  ATT&CK-mapped to [T1557.002](https://attack.mitre.org/techniques/T1557/002/).

The point of pairing them is **ground truth**: run the attack, watch the rule fire, and read the
`--verify` verdicts to confirm the alert was a true positive rather than a guess. Because
`--verify` tells you which hosts were actually poisoned (`PASS`) versus not (`BYPASS` / `LOST`),
you can measure what the rule *missed* and — with the timing flags — how slow a sweep has to get
before it stops firing. See [`detections/README.md`](detections/README.md) for the full
attack → alert → proof walkthrough.

## Recipes

```bash
# Loud sweep: validate that a rule fires at all
sudo usurp -y -f

# Patient sweep across five minutes, verified, restored on exit
sudo usurp -w 300 -O -V -r -y

# Timed window: poison for 5 minutes, then auto-stop and restore
sudo usurp -d 300 -V -r -y

# Single target, full MITM, watch it in the pcap
sudo usurp -t 192.168.50.20 -f -r

# Idle-lab run: no forwarding, so nothing breaks, just detection noise
sudo usurp -o -R 2 -r
```

## Restore semantics

`-r` restores the forwarding value captured at startup (not a blind `1`) and flushes the local
ARP cache. Remote hosts are *not* fixed by this — they recover when their own ARP entries expire,
typically 30–120s. If you need instant recovery, bounce the switch port or the host's interface.
Plain `arping` cannot forge the real gateway MAC, so there is no in-script corrective ARP.

Without `-r`, forwarding is left wherever you set it. Always use `-r` in a shared lab.

## Known limitations

- IPv4 only. IPv6 NDP is untouched.
- Not a real MITM proxy: no TLS interception, no packet rewriting. Pair it with something else
  if you need to inspect payloads.
- Host discovery is subnet-scoped and misses hosts that block ARP or sit behind a router.
- `--verify` needs the hosts to actually be transmitting. Silence is not proof of success.
- macOS with System Integrity Protection will still let you poison, but the host firewall may
  drop forwarded traffic — `-f` is not guaranteed to work there.
- 802.1X, DAI, and port security can each defeat the poison outright; `--verify` will tell you.

## License

MIT. See `LICENSE`.

Use only on networks you own or have written permission to test.
