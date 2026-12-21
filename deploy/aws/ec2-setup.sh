#!/usr/bin/env bash
# One-time setup of an Ubuntu 22.04/24.04 EC2 instance for Sentinel IDS.
#
# Use it either as EC2 "User data" when launching the instance, or over SSH:
#   curl -fsSL https://raw.githubusercontent.com/Abdulahad-809/ids-dev-ops/main/deploy/aws/ec2-setup.sh | sudo bash
#
# Installs Docker Engine + Compose plugin, adds 2 GB swap (so small instances
# can build the images), clones the repo, writes .env for the instance's public
# IP and starts the stack.
set -euxo pipefail

REPO_URL="${REPO_URL:-https://github.com/Abdulahad-809/ids-dev-ops.git}"
APP_USER="${APP_USER:-ubuntu}"
APP_DIR="/home/${APP_USER}/ids-dev-ops"

# --- Docker Engine + Compose plugin (official repository) ---
apt-get update -y
apt-get install -y ca-certificates curl git
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update -y
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
usermod -aG docker "$APP_USER"

# --- swap: t2/t3.micro has 1 GB RAM, the Next.js build needs more ---
if ! swapon --show | grep -q /swapfile; then
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# --- application ---
if [ ! -d "$APP_DIR/.git" ]; then
  sudo -u "$APP_USER" git clone "$REPO_URL" "$APP_DIR"
fi
cd "$APP_DIR"

# Public IP from instance metadata (IMDSv2)
TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
PUBLIC_IP=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 || true)

if [ ! -f .env ]; then
  sudo -u "$APP_USER" cp .env.example .env
  if [ -n "$PUBLIC_IP" ]; then
    sed -i "s#^CORS_ALLOWED_ORIGINS=.*#CORS_ALLOWED_ORIGINS=http://${PUBLIC_IP}#" .env
  fi
fi

docker compose up -d --build --wait --wait-timeout 900
docker compose ps
echo "Sentinel IDS is live: http://${PUBLIC_IP:-<public-ip>}/  (API: http://${PUBLIC_IP:-<public-ip>}:8080/api/health)"
