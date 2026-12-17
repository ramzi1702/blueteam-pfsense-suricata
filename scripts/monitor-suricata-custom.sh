#!/bin/sh
# monitor-suricata-custom.sh
# Affiche uniquement les alertes des 3 regles custom du lab.

SIDS='1000011|1000012|1000013|1000014'
LOGROOT='/var/log/suricata'

echo '=== Suricata custom alerts monitor ==='
echo '1000011 = WEB suspicious API token probe'
echo '1000012 = SSH connection-rate / brute force'
echo '1000013 = DNS long-label exfiltration'
echo '1000014 = FTP connection-rate / brute force'
echo

# Le paquet pfSense peut stocker les logs dans un sous-dossier par interface.
# On privilegie alerts.log, qui correspond au journal affiche dans le WebGUI.
LOGS=$(find "$LOGROOT" -type f -name 'alerts.log' 2>/dev/null)

if [ -z "$LOGS" ]; then
    echo "Aucun alerts.log trouve sous $LOGROOT"
    echo 'Fichiers Suricata disponibles :'
    find "$LOGROOT" -type f 2>/dev/null | sort
    exit 1
fi

echo 'Logs surveilles :'
echo "$LOGS"
echo

echo '--- Alertes deja presentes ---'
cat $LOGS 2>/dev/null | grep -E "1:(${SIDS})|sid[:= ]*(${SIDS})" || true

echo
echo '--- Nouvelles alertes (Ctrl+C pour quitter) ---'
# tail accepte plusieurs fichiers et affiche leur provenance si necessaire.
tail -F $LOGS 2>/dev/null | grep -E "1:(${SIDS})|sid[:= ]*(${SIDS})"
