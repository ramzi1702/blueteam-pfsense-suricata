#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive

# -----------------------------------------------------------------------------
# VM2 volontairement vulnerable pour le laboratoire Blue Team isole.
# Services : Apache/PHP, formulaire d'upload non securise, FTP et SSH.
# Ne jamais deployer cette configuration hors du reseau de lab.
# -----------------------------------------------------------------------------

LAB_GW="10.20.1.254"
FTP_USER="ftpuser"
FTP_PASSWORD="ftpP@ss123"
WEB_ROOT="/var/www/html"
UPLOAD_DIR="${WEB_ROOT}/uploads"

apt-get update
apt-get install -y \
  apache2 \
  php \
  libapache2-mod-php \
  vsftpd \
  openssh-server \
  curl \
  dnsutils \
  xxd

# Eviter un conflit avec l'ancien provisionnement nginx de VM2.
if systemctl list-unit-files | grep -q '^nginx\.service'; then
  systemctl disable --now nginx || true
fi

systemctl enable --now apache2
systemctl enable --now ssh
systemctl enable --now vsftpd

# -----------------------------------------------------------------------------
# Compte FTP du scenario Hydra
# -----------------------------------------------------------------------------
if ! id "$FTP_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$FTP_USER"
fi
echo "${FTP_USER}:${FTP_PASSWORD}" | chpasswd

cat >/etc/vsftpd.conf <<'EOF'
listen=NO
listen_ipv6=YES
anonymous_enable=NO
local_enable=YES
write_enable=YES
local_umask=022
chroot_local_user=YES
allow_writeable_chroot=YES
pam_service_name=vsftpd
use_localtime=YES
xferlog_enable=YES
connect_from_port_20=YES
ssl_enable=NO
EOF

systemctl restart vsftpd

# -----------------------------------------------------------------------------
# Application web volontairement vulnerable
# - upload.php accepte tout type de fichier sans controle
# - /uploads autorise l'execution PHP
# -----------------------------------------------------------------------------
mkdir -p "$UPLOAD_DIR"
chown -R www-data:www-data "$UPLOAD_DIR"
chmod 0775 "$UPLOAD_DIR"

cat >"${WEB_ROOT}/index.html" <<'EOF'
<!doctype html>
<html lang="fr">
<head><meta charset="utf-8"><title>VM2 Upload Portal</title></head>
<body>
  <h1>VM2 Upload Portal</h1>
  <p>Application volontairement vulnerable pour le laboratoire Blue Team.</p>
  <form action="/upload.php" method="post" enctype="multipart/form-data">
    <input type="file" name="file" required>
    <button type="submit">Upload</button>
  </form>
  <p><a href="/uploads/">Fichiers envoyes</a></p>
</body>
</html>
EOF

cat >"${WEB_ROOT}/upload.php" <<'PHP'
<?php
header('Content-Type: text/plain; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_FILES['file'])) {
    http_response_code(400);
    echo "Usage: multipart/form-data avec le champ file\n";
    exit;
}

$name = basename($_FILES['file']['name']);
$destination = __DIR__ . '/uploads/' . $name;

if (!move_uploaded_file($_FILES['file']['tmp_name'], $destination)) {
    http_response_code(500);
    echo "Upload failed\n";
    exit;
}

chmod($destination, 0644);
echo "UPLOAD_OK /uploads/" . $name . "\n";
PHP

# Autorise le listing pour faciliter la demonstration et l'extraction de fichiers.
cat >/etc/apache2/conf-available/blue-team-lab.conf <<'EOF'
<Directory /var/www/html/uploads>
    Options Indexes FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
EOF

a2enconf blue-team-lab
systemctl reload apache2

# -----------------------------------------------------------------------------
# Routage du LAN vers pfSense
# -----------------------------------------------------------------------------
ip route replace default via "$LAB_GW"

# Tests locaux non destructifs
curl -fsS http://127.0.0.1/ >/dev/null
ss -lnt | grep -E ':(21|22|80)[[:space:]]' || true

cat <<EOF
>>> vm2 provisioning complete
    HTTP upload : http://10.20.1.11/upload.php
    Uploads     : http://10.20.1.11/uploads/
    FTP user    : ${FTP_USER}
    FTP password: ${FTP_PASSWORD}
    Gateway     : ${LAB_GW}
EOF
