# Blue Team lab: pfSense firewall, Suricata IPS and kill chain investigation

**ESGI · Bachelor 3 Networks & Security · Blue Team project (October 2026)**
by Ramzi Zerhouni and Youssef El Boukaili

A virtual network built with Vagrant and libvirt. A pfSense firewall sits between an attacker network and an
internal network, and Suricata runs on it as an **inline IPS** (Netmap) that **drops** traffic matching custom
rules. A scripted kill chain is then run against two Debian targets, and the result is investigated: timeline,
IOCs, MITRE ATT&CK mapping, artifacts and false-positive tuning.

📄 **Full report (French, 29 pages):** [docs/report.pdf](docs/report.pdf)

![Lab architecture](docs/images/architecture.png)

| Machine | Network | Address | Role |
|---|---|---|---|
| `attacker` (Kali) | WAN `net-wan` | 10.10.10.10 | Runs the scans and the kill chain |
| `legitimate` (Debian) | WAN `net-wan` | 10.10.10.20 | Trusted monitoring client, used for the false-positive test |
| `pfsense` | WAN / LAN / management | 10.10.10.1 · 10.20.1.254 · DHCP | Gateway, firewall, Suricata IPS on the LAN interface |
| `vm1` (Debian) | LAN `net-firewall-lan` | 10.20.1.10 | nginx, SSH |
| `vm2` (Debian) | LAN `net-firewall-lan` | 10.20.1.11 | vsftpd, SSH, Apache/PHP with an intentionally unsafe upload form |

WAN and LAN are layer-2 libvirt networks with no host address, so all attacker ↔ target traffic has to go
through pfSense. The management interface (OPT1) is only used by Vagrant and the WebGUI.

## Custom Suricata rules

All rules are in [rules/local.rules](rules/local.rules) and use the `drop` action.

| SID | Detects | Target | How |
|---|---|---|---|
| 1000011 | Sensitive HTTP URI probe | VM1/VM2 :80 | `http.uri` contains `/_api/v1/access-tokens` (found during a Nikto scan; the User-Agent was not reliable) |
| 1000012 | SSH brute force | VM1 :22 | More than 5 SYN from one source in 60 s (`detection_filter`) |
| 1000013 | DNS exfiltration | LAN → any :53 | First DNS label of 40+ alphanumeric characters |
| 1000014 | FTP brute force | VM2 :21 | More than 5 SYN from one source in 60 s |
| 1000090 | Whitelist | 10.10.10.20 → VM2 :21 | `pass` rule for the trusted client, see below |

![SID 1000012 dropped in pfSense](docs/images/sid-1000012-drop.png)

## Kill chain

[scripts/attack-killchain.sh](scripts/attack-killchain.sh) runs on the attacker, one phase at a time or all at
once, and saves its evidence in a timestamped `~/blue-team-evidence/` folder.

| Phase | Actions | MITRE ATT&CK | Defense |
|---|---|---|---|
| Reconnaissance | Nmap on VM1/VM2, Gobuster on VM2, URI probe on VM1 | T1046 | SID 1000011 drop |
| Initial access | Nikto, repeated SSH/FTP connections, Hydra | T1110 | SID 1000012 and 1000014 drop |
| Execution / persistence | Upload of a PHP web shell to VM2, `id` and `hostname` as `www-data` | T1059, T1505.003 | Artifact and its hashes |
| Exfiltration | Fake secret hex-encoded into long DNS labels | T1048.003 | SID 1000013 drop |

[scripts/monitor-suricata-custom.sh](scripts/monitor-suricata-custom.sh) runs on pfSense and follows the
Suricata alert log, filtered on the custom SIDs.

## False positives

- **Scan noise:** the SSH rule first covered the whole LAN, so an Nmap scan of VM2 could trigger SID 1000012
  before the brute-force phase. The rule now targets VM1:22 only, and VM2:21 has its own rule (1000014).
- **Trusted client:** the `legitimate` machine makes quick FTP connections that reach the 1000014 threshold.
  A `pass` rule limited to that one source, one target and one port (SID 1000090) stops the false block,
  while the same traffic from the attacker is still dropped.

## Running the lab

Requirements: Linux with KVM, libvirt, Vagrant and the `vagrant-libvirt` plugin.

```bash
cd lab
vagrant up pfsense vm1 vm2 attacker legitimate
```

- The `pfsense-ce-v6` box is **not published**: it is a pfSense CE install prepared for Vagrant (a `vagrant`
  user with the Vagrant key, passwordless sudo, sshd at boot, `/bin/sh` shell, management rules on OPT1).
  Section 3.1 of the report describes how it was built.
- `provision-pfsense-suricata.sh` installs the Suricata package and copies the rules. A few settings are then
  done in the WebGUI: add Suricata on the LAN interface, `HOME_NET = 10.20.1.0/24`, enable IPS / Netmap mode,
  load the custom rules, and disable hardware offloading (*System > Advanced > Networking*).
- Then, on the attacker:

  ```bash
  ./attack-killchain.sh all     # or: preflight | recon | access | exec | exfil
  ```

> [!WARNING]
> VM2 is **intentionally vulnerable** (unauthenticated file upload with PHP execution, plain FTP) and the
> scripts contain lab-only passwords. Only run this inside an isolated lab network.

## Repository layout

| Path | Contents |
|---|---|
| `lab/` | `Vagrantfile` and the provisioning scripts for pfSense, VM1 and VM2 |
| `rules/` | The custom Suricata rules |
| `scripts/` | Kill chain and alert monitor |
| `docs/` | The report and the images used here |

## License

[MIT](LICENSE)
