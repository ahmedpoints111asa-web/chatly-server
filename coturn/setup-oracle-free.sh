#!/bin/bash
# Chatly private TURN on Oracle Cloud Always Free (free forever, $0).
# Run ONCE on your Oracle VM (Ubuntu 22.04/24.04, Ampere ARM or AMD — both free).
# What it does: installs coturn, writes /etc/turnserver.conf, opens the
# firewall ports, enables the service, and prints the 3 values to paste
# into Render (Chatly service -> Environment -> TURN_URL / TURN_USER / TURN_PASS).
# Usage:  sudo bash setup-oracle-free.sh
#         (it will ask for a TURN username and password)
set -e
if [ "$(id -u)" != "0" ]; then echo "Run as root: sudo bash setup-oracle-free.sh"; exit 1; fi
read -p "TURN username [chatly]: " TURN_USER; TURN_USER=${TURN_USER:-chatly}
read -s -p "TURN password (strong, no spaces): " TURN_PASS; echo
[ -n "$TURN_PASS" ] || { echo "Password cannot be empty."; exit 1; }
PUBLIC_IP=$(curl -s https://ifconfig.me || hostname -I | awk '{print $1}')
echo "Detected public IP: $PUBLIC_IP"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq coturn ufw
# Firewall: 3478 (TURN) + 5349 (TURNS) + relay range, TCP and UDP.
ufw allow 3478/tcp; ufw allow 3478/udp
ufw allow 5349/tcp; ufw allow 5349/udp
ufw allow 49152:65535/udp
ufw --force enable || true
# Config (based on coturn/turnserver.conf in this repo).
cp /etc/turnserver.conf /etc/turnserver.conf.bak 2>/dev/null || true
cat > /etc/turnserver.conf <<CONF
listening-port=3478
tls-listening-port=5349
listening-ip=0.0.0.0
external-ip=$PUBLIC_IP
relay-ip=0.0.0.0
min-port=49152
max-port=65535
user=$TURN_USER:$TURN_PASS
realm=chatly-turn
no-cli
log-file=/var/log/turnserver.log
simple-log
CONF
systemctl enable --now coturn
sleep 2
systemctl is-active --quiet coturn && echo "coturn is running." || { echo "coturn failed to start — check: journalctl -u coturn"; exit 1; }
echo
echo "Done. Paste these 3 values into Render (Chatly service -> Environment):"
echo "  TURN_URL=turn:$PUBLIC_IP:3478"
echo "  TURN_USER=$TURN_USER"
echo "  TURN_PASS=$TURN_PASS"
echo "Then redeploy Chatly. Remember: also open the same ports in the Oracle"
echo "Cloud console (VCN -> Security Lists / Network Security Group):"
echo "  3478 TCP+UDP, 5349 TCP+UDP, 49152-65535 UDP, source 0.0.0.0/0"
