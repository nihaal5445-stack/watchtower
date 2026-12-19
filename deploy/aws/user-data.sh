#!/usr/bin/env bash
# EC2 user-data (Amazon Linux 2023, arm64). setup.sh fills in __BUCKET__, __REGION__ and __PREFIX__.
# Installs Docker, fetches the code from the private S3 bucket, and starts the service.
# There is no SSH: administer with SSM Session Manager.
set -euxo pipefail
BUCKET="__BUCKET__"
REGION="__REGION__"
PREFIX="__PREFIX__"
COMPOSE_VERSION="v2.29.7"

dnf -y update --security
dnf -y install docker unzip
systemctl enable --now docker

# docker compose (standalone binary, pinned)
arch="$(uname -m)"; [ "$arch" = "aarch64" ] || [ "$arch" = "x86_64" ]
curl -fsSL -o /usr/local/bin/docker-compose \
  "https://github.com/docker/compose/releases/download/${COMPOSE_VERSION}/docker-compose-linux-${arch}"
chmod 755 /usr/local/bin/docker-compose

# code: the zip uploaded by setup.sh / update.sh (private bucket, read by the instance role)
mkdir -p /opt/watchtower
aws s3 cp --region "$REGION" "s3://${BUCKET}/watchtower.zip" /tmp/watchtower.zip
unzip -q -o /tmp/watchtower.zip -d /opt/watchtower-src
cp -a /opt/watchtower-src/watchtower/. /opt/watchtower/
rm -rf /opt/watchtower-src /tmp/watchtower.zip
chmod 700 /opt/watchtower/deploy/aws/*.sh

printf 'AWS_REGION=%s\nWATCHTOWER_PARAM_PREFIX=%s\n' "$REGION" "$PREFIX" > /etc/default/watchtower
install -m 644 /opt/watchtower/deploy/aws/watchtower.service /etc/systemd/system/watchtower.service
sed -i '/^\[Service\]/a EnvironmentFile=/etc/default/watchtower' /etc/systemd/system/watchtower.service
systemctl daemon-reload
systemctl enable --now watchtower.service
