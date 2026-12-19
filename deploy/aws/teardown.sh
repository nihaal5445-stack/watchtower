#!/usr/bin/env bash
# Remove everything setup.sh created (run after the evaluation, before infra is decommissioned).
#   bash teardown.sh            # keeps the /watchtower/ parameters
#   bash teardown.sh --params   # also deletes them
#   WT_NAME=watchtower-au bash teardown.sh   # remove the second stack only
set -euo pipefail
NAME="${WT_NAME:-watchtower}"           # set WT_NAME=watchtower-au for a second, separate stack
[[ "$NAME" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "WT_NAME must be lowercase letters, digits and hyphens" >&2; exit 2; }
STATE="$HOME/$NAME-aws.state"
PREFIX="/$NAME/"
export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
# shellcheck disable=SC1090
. "$STATE"
read -rp "Delete the $NAME server, its address, bucket and CloudFront distribution? Type DELETE: " ans
[ "$ans" = "DELETE" ] || { echo "cancelled"; exit 1; }

if [ -n "${DIST:-}" ]; then
  ETAG="$(aws cloudfront get-distribution-config --id "$DIST" --query ETag --output text)"
  aws cloudfront get-distribution-config --id "$DIST" --query DistributionConfig > /tmp/cf.json
  sed -i 's/"Enabled": true/"Enabled": false/' /tmp/cf.json
  aws cloudfront update-distribution --id "$DIST" --if-match "$ETAG" --distribution-config file:///tmp/cf.json >/dev/null
  echo "disabling CloudFront (can take 15 minutes)..."
  aws cloudfront wait distribution-deployed --id "$DIST"
  ETAG="$(aws cloudfront get-distribution-config --id "$DIST" --query ETag --output text)"
  aws cloudfront delete-distribution --id "$DIST" --if-match "$ETAG" && echo "CloudFront deleted"
  rm -f /tmp/cf.json
fi
if [ -n "${INSTANCE:-}" ]; then
  aws ec2 terminate-instances --instance-ids "$INSTANCE" >/dev/null
  aws ec2 wait instance-terminated --instance-ids "$INSTANCE" && echo "server terminated (disk deleted)"
fi
[ -n "${ALLOC:-}" ] && aws ec2 release-address --allocation-id "$ALLOC" && echo "Elastic IP released"
[ -n "${SG:-}" ] && aws ec2 delete-security-group --group-id "$SG" && echo "security group deleted"
if [ -n "${BUCKET:-}" ]; then
  aws s3 rm --only-show-errors "s3://$BUCKET" --recursive && aws s3api delete-bucket --bucket "$BUCKET" && echo "bucket deleted"
fi
ROLE="${ROLE:-WatchtowerServerRole}"
aws iam remove-role-from-instance-profile --instance-profile-name "$ROLE" --role-name "$ROLE" 2>/dev/null || true
aws iam delete-instance-profile --instance-profile-name "$ROLE" 2>/dev/null || true
aws iam delete-role-policy --role-name "$ROLE" --policy-name "$NAME-read" 2>/dev/null || true
aws iam detach-role-policy --role-name "$ROLE" --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore 2>/dev/null || true
aws iam delete-role --role-name "$ROLE" 2>/dev/null && echo "role deleted" || true
if [ "${1:-}" = "--params" ]; then
  for p in $(aws ssm get-parameters-by-path --path "$PREFIX" --recursive --query 'Parameters[*].Name' --output text); do
    aws ssm delete-parameter --name "$p"; done
  echo "parameters deleted"
fi
mv "$STATE" "$STATE.removed"
echo "done"
