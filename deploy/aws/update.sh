#!/usr/bin/env bash
# Ship a new version: upload the zip, then tell the server (through SSM, no SSH) to fetch it,
# rebuild and restart. Scan snapshots live in a Docker volume and survive the update.
#   bash update.sh watchtower.zip
#   WT_NAME=watchtower-au bash update.sh watchtower.zip   # update the second stack
set -euo pipefail
ZIP="${1:?usage: bash update.sh watchtower.zip}"
NAME="${WT_NAME:-watchtower}"           # set WT_NAME=watchtower-au for a second, separate stack
[[ "$NAME" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "WT_NAME must be lowercase letters, digits and hyphens" >&2; exit 2; }
STATE="$HOME/$NAME-aws.state"
export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
# shellcheck disable=SC1090
. "$STATE"
grep -q "watchtower/backend/Dockerfile" < <(unzip -l "$ZIP") || { echo "$ZIP is not a Watchtower zip" >&2; exit 1; }
aws s3 cp --only-show-errors "$ZIP" "s3://$BUCKET/watchtower.zip"
# a server that was just started needs a minute before Session Manager can reach it
for i in $(seq 1 36); do
  ping="$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$INSTANCE" \
          --query 'InstanceInformationList[0].PingStatus' --output text 2>/dev/null || true)"
  [ "$ping" = "Online" ] && break
  [ "$i" = 1 ] && echo "waiting for the server to come online in Session Manager..."
  sleep 5
done
[ "$ping" = "Online" ] || { echo "server is not online in Session Manager (is it running?)" >&2; exit 1; }
echo "uploaded; asking $INSTANCE to update"
CMD_ID="$(aws ssm send-command --instance-ids "$INSTANCE" --document-name AWS-RunShellScript \
  --comment "$NAME update" --parameters commands="[
    \"set -e\",
    \"aws s3 cp --region $AWS_REGION s3://$BUCKET/watchtower.zip /tmp/w.zip\",
    \"rm -rf /tmp/w && unzip -q /tmp/w.zip -d /tmp/w\",
    \"rsync -a --delete --exclude .env /tmp/w/watchtower/ /opt/watchtower/\",
    \"chmod 700 /opt/watchtower/deploy/aws/*.sh\",
    \"systemctl restart watchtower\",
    \"rm -rf /tmp/w /tmp/w.zip\",
    \"systemctl is-active watchtower\"]" \
  --query Command.CommandId --output text)"
aws ssm wait command-executed --command-id "$CMD_ID" --instance-id "$INSTANCE" || true
aws ssm get-command-invocation --command-id "$CMD_ID" --instance-id "$INSTANCE" \
  --query '[Status,StandardOutputContent,StandardErrorContent]' --output text
