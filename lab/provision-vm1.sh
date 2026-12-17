#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y nginx openssh-server curl

systemctl enable --now nginx
systemctl enable --now ssh

# Utilisateur cible pour le brute force SSH (hydra)
useradd -m -s /bin/bash labadmin || true
echo "labadmin:P@ssw0rd123" | chpasswd

# S'assurer que l'auth par mot de passe est active (hydra en a besoin)
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
systemctl restart ssh

# Une page un peu plus réaliste pour que nikto trouve quelque chose à signaler
cat >/var/www/html/index.html <<'EOF'
<html><head><title>Internal Portal</title></head>
<body><h1>Welcome</h1><p>Server-Status</p></body></html>
EOF

ip route replace default via 10.20.1.254

echo ">>> vm1: nginx + ssh provisioning complete."
