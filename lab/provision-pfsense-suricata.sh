#!/bin/sh
set -e

echo "[0/4] Configuration de l'acces Internet via OPT1"

route delete default 2>/dev/null || true
route add default 192.168.121.1

echo "Default route:"
route -n get default

echo "Test Internet:"
ping -c 2 8.8.8.8

echo "[1/4] Mise a jour des depots pfSense"
pkg-static update -f

echo "[2/4] Installation de Suricata"
pkg-static install -y pfSense-pkg-suricata

echo "[3/4] Depot des regles personnalisees sur le disque"
mkdir -p /usr/local/etc/suricata/custom-rules

cat > /usr/local/etc/suricata/custom-rules/local.rules <<'EOF'
# ===== Projet BlueTeam 3SI : regles personnalisees =====

drop http 10.10.10.0/24 any -> 10.20.1.0/24 any (msg:"CUSTOM WEB Suspicious API Token Probe"; flow:established,to_server; http.uri; content:"/_api/v1/access-tokens"; nocase; classtype:web-application-attack; sid:1000011; rev:3;)

drop tcp 10.10.10.0/24 any -> 10.20.1.10 22 (msg:"CUSTOM SSH Brute Force VM1 - 5 connections in 60s"; flags:S; detection_filter:track by_src, count 5, seconds 60; classtype:attempted-admin; sid:1000012; rev:3;)

drop dns 10.20.1.0/24 any -> any 53 (msg:"CUSTOM DNS Possible Exfiltration - Long Label"; dns.query; pcre:"/^[a-zA-Z0-9]{40,}\./"; classtype:policy-violation; sid:1000013; rev:2;)

drop tcp 10.10.10.0/24 any -> 10.20.1.11 21 (msg:"CUSTOM FTP Brute Force VM2 - 5 connections in 60s"; flags:S; detection_filter:track by_src, count 5, seconds 60; classtype:attempted-admin; sid:1000014; rev:1;)

pass tcp 10.10.10.20 any -> 10.20.1.11 21 (msg:"WHITELIST Trusted FTP Client"; sid:1000090; rev:1;)
EOF

echo ""
echo "===================================================================="
echo "Suricata installe et regles personnalisees deposees."
echo "===================================================================="
echo " Management : 192.168.121.0/24 -> Internet via 192.168.121.1"
echo " WAN        : 10.10.10.0/24"
echo " LAN        : 10.20.1.0/24"
echo ""
echo "Etapes GUI restantes :"
echo " 1. Services > Suricata > Interfaces > Add"
echo " 2. Interface LAN"
echo " 3. HOME_NET = 10.20.1.0/24"
echo " 4. Activer le mode IPS/Netmap"
echo " 5. Charger les regles custom"
echo " 6. Demarrer Suricata"
echo "===================================================================="
