#!/usr/bin/env bash
# Watchtower on AWS: one small arm64 server behind CloudFront. Run in AWS CloudShell.
#
#   bash setup.sh watchtower.zip                      # CloudFront in front (HTTPS, recommended)
#   bash setup.sh watchtower.zip --direct-cidr 1.2.3.4/32   # no CloudFront: HTTP, one IP only
#   WT_NAME=watchtower-au bash setup.sh watchtower.zip      # a second stack: its own server, secrets, URL
#
# What it creates (all tagged Project=watchtower, recorded in ~/watchtower-aws.state):
#   - SSM parameters under /watchtower/ (API token, origin secret, OpenAI key as SecureString)
#   - a private S3 bucket holding the code zip (public access blocked)
#   - an IAM role for the server: SSM Session Manager + read /watchtower/* + read the zip
#   - a security group: port 80 from CloudFront only (or from one CIDR); no SSH, no RDP, no DB
#   - a t4g.small Amazon Linux 2023 instance (IMDSv2 only, encrypted disk) with an Elastic IP
#   - a CloudFront distribution: HTTPS for viewers, a secret header to the origin
# Safe to re-run: existing pieces are reused.
set -euo pipefail

ZIP="${1:-}"
shift || true
DIRECT_CIDR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --direct-cidr) DIRECT_CIDR="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

REGION="${AWS_REGION:-ap-south-1}"
NAME="${WT_NAME:-watchtower}"           # set WT_NAME=watchtower-au for a second, separate stack
[[ "$NAME" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "WT_NAME must be lowercase letters, digits and hyphens" >&2; exit 2; }
STATE="$HOME/$NAME-aws.state"
PREFIX="/$NAME/"
TYPE="${WATCHTOWER_INSTANCE_TYPE:-t4g.small}"
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"
TAGS="Key=Project,Value=$NAME"

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '   %s\n' "$*"; }
die()  { printf '\n\033[31mSTOPPED:\033[0m %s\n' "$*" >&2; exit 1; }
save() { grep -v "^$1=" "$STATE" 2>/dev/null > "$STATE.tmp" || true; echo "$1=$2" >> "$STATE.tmp"; mv "$STATE.tmp" "$STATE"; }
denied() { die "$1
   Your role may not be allowed to do this. Ask the organisers to allow it, or to create it for you.
   (Nothing secret was printed. Re-run this script after the fix; finished steps are skipped.)"; }

[ -n "$ZIP" ] && [ -f "$ZIP" ] || die "usage: bash setup.sh watchtower.zip [--direct-cidr IP/32]  (upload the zip to CloudShell first)"
grep -q "watchtower/backend/Dockerfile" < <(unzip -l "$ZIP") || die "$ZIP does not look like a Watchtower zip"
if [ -n "$DIRECT_CIDR" ]; then
  [[ "$DIRECT_CIDR" =~ ^[0-9.]+/(2[4-9]|3[0-2])$ ]] || die "--direct-cidr must be a narrow IPv4 range such as 203.0.113.7/32 (never 0.0.0.0/0)"
fi

say "Account"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)" || die "not signed in (open CloudShell from the AWS console)"
ok "account $ACCOUNT, region $REGION"
touch "$STATE"; chmod 600 "$STATE"

# ---------------------------------------------------------------------------
say "1/6 Settings in Parameter Store ($PREFIX)"
param_exists() { aws ssm get-parameter --name "$1" --query Parameter.Name --output text >/dev/null 2>&1; }
put_secure() { aws ssm put-parameter --name "$1" --type SecureString --value "$2" --overwrite \
                 --description "$NAME" >/dev/null || denied "could not write $1"; }
put_plain()  { param_exists "$1" || aws ssm put-parameter --name "$1" --type String --value "$2" \
                 --description "$NAME" >/dev/null || denied "could not write $1"; }

if ! param_exists "$PREFIX"WATCHTOWER_API_TOKEN; then
  put_secure "$PREFIX"WATCHTOWER_API_TOKEN "$(openssl rand -hex 32)"; ok "API token generated"
else ok "API token already set"; fi
if ! param_exists "$PREFIX"ORIGIN_VERIFY; then
  put_secure "$PREFIX"ORIGIN_VERIFY "$(openssl rand -hex 24)"; ok "origin secret generated"
else ok "origin secret already set"; fi
if ! param_exists "$PREFIX"OPENAI_API_KEY; then
  printf '   OpenAI API key (input hidden; press Enter to skip and use template explanations): '
  read -rs OPENAI_KEY; echo
  if [ -n "$OPENAI_KEY" ]; then
    put_secure "$PREFIX"OPENAI_API_KEY "$OPENAI_KEY"; unset OPENAI_KEY
    put_plain "$PREFIX"LLM_PROVIDER openai
    put_plain "$PREFIX"OPENAI_MODEL_SMALL gpt-4o-mini
    ok "OpenAI key stored"
  else
    put_plain "$PREFIX"LLM_PROVIDER none; ok "no OpenAI key: explanations use templates"
  fi
else ok "OpenAI key already set"; fi
put_plain "$PREFIX"WATCHTOWER_ALLOW_LIVE 0
put_plain "$PREFIX"WATCHTOWER_DEMO 1
put_plain "$PREFIX"WATCHTOWER_KEV_POLL_HOURS 0
put_plain "$PREFIX"WATCHTOWER_PUBLIC_DEMO 0
if [ -n "$DIRECT_CIDR" ]; then put_plain "$PREFIX"REAL_IP_FROM 127.0.0.1/32; fi

# ---------------------------------------------------------------------------
say "2/6 Private S3 bucket for the code"
BUCKET="$NAME-artifacts-$ACCOUNT-$REGION"
if ! aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  aws s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration LocationConstraint="$REGION" >/dev/null \
    || denied "could not create bucket $BUCKET"
  aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-tagging --bucket "$BUCKET" --tagging "TagSet=[{$TAGS}]" || true
  ok "created $BUCKET (public access blocked)"
else ok "bucket $BUCKET exists"; fi
aws s3 cp --only-show-errors "$ZIP" "s3://$BUCKET/watchtower.zip" || denied "could not upload the zip"
ok "uploaded $(basename "$ZIP")"
save BUCKET "$BUCKET"

# ---------------------------------------------------------------------------
say "3/6 Server role (Session Manager + read $PREFIX* + read the zip)"
if [ "$NAME" = watchtower ]; then ROLE="WatchtowerServerRole"; else ROLE="$NAME-server-role"; fi
save ROLE "$ROLE"
if ! aws iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  aws iam create-role --role-name "$ROLE" --tags "$TAGS" --assume-role-policy-document '{
    "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' \
    >/dev/null || denied "could not create IAM role $ROLE"
  ok "created role $ROLE"
fi
aws iam attach-role-policy --role-name "$ROLE" --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore \
  || denied "could not attach AmazonSSMManagedInstanceCore"
aws iam put-role-policy --role-name "$ROLE" --policy-name "$NAME-read" --policy-document "{
  \"Version\":\"2012-10-17\",\"Statement\":[
   {\"Effect\":\"Allow\",\"Action\":[\"ssm:GetParametersByPath\",\"ssm:GetParameters\",\"ssm:GetParameter\"],
    \"Resource\":[\"arn:aws:ssm:$REGION:$ACCOUNT:parameter/$NAME\",\"arn:aws:ssm:$REGION:$ACCOUNT:parameter/$NAME/*\"]},
   {\"Effect\":\"Allow\",\"Action\":\"kms:Decrypt\",\"Resource\":\"*\",
    \"Condition\":{\"StringEquals\":{\"kms:ViaService\":\"ssm.$REGION.amazonaws.com\"}}},
   {\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::$BUCKET/watchtower.zip\"}]}" \
  || denied "could not attach the read policy to $ROLE"
if ! aws iam get-instance-profile --instance-profile-name "$ROLE" >/dev/null 2>&1; then
  aws iam create-instance-profile --instance-profile-name "$ROLE" >/dev/null || denied "could not create instance profile"
  aws iam add-role-to-instance-profile --instance-profile-name "$ROLE" --role-name "$ROLE"
  ok "created instance profile; waiting for IAM to propagate"; sleep 15
fi
ok "role ready: no other permissions"

# ---------------------------------------------------------------------------
say "4/6 Network: security group in the default VPC"
VPC="$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)"
[ "$VPC" != "None" ] || die "no default VPC in $REGION; ask the organisers which VPC/subnet to use"
SG="$(aws ec2 describe-security-groups --filters Name=group-name,Values="$NAME-origin" Name=vpc-id,Values="$VPC" \
      --query 'SecurityGroups[0].GroupId' --output text)"
if [ "$SG" = "None" ]; then
  SG="$(aws ec2 create-security-group --group-name "$NAME-origin" --vpc-id "$VPC" \
        --description "$NAME: port 80 from CloudFront only" \
        --tag-specifications "ResourceType=security-group,Tags=[{$TAGS}]" --query GroupId --output text)" \
    || denied "could not create a security group"
  ok "created $SG"
fi
if [ -n "$DIRECT_CIDR" ]; then
  aws ec2 authorize-security-group-ingress --group-id "$SG" --ip-permissions \
    "IpProtocol=tcp,FromPort=80,ToPort=80,IpRanges=[{CidrIp=$DIRECT_CIDR,Description=$NAME-direct}]" \
    >/dev/null 2>&1 || true
  ok "port 80 open to $DIRECT_CIDR only"
else
  PL="$(aws ec2 describe-managed-prefix-lists --filters Name=prefix-list-name,Values=com.amazonaws.global.cloudfront.origin-facing \
        --query 'PrefixLists[0].PrefixListId' --output text)"
  aws ec2 authorize-security-group-ingress --group-id "$SG" --ip-permissions \
    "IpProtocol=tcp,FromPort=80,ToPort=80,PrefixListIds=[{PrefixListId=$PL,Description=cloudfront-only}]" \
    >/dev/null 2>&1 || true
  ok "port 80 open to CloudFront's origin-facing addresses only ($PL)"
fi
ok "no SSH (22), no RDP (3389), no database ports: administration is through Session Manager"
save SG "$SG"

# ---------------------------------------------------------------------------
say "5/6 Server ($TYPE, Amazon Linux 2023 arm64)"
INSTANCE="$(aws ec2 describe-instances --filters Name=tag:Name,Values="$NAME" \
            Name=instance-state-name,Values=pending,running,stopping,stopped \
            --query 'Reservations[0].Instances[0].InstanceId' --output text)"
if [ "$INSTANCE" = "None" ]; then
  AMI="$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 \
         --query Parameter.Value --output text)"
  UD="$(mktemp)"; sed -e "s/__BUCKET__/$BUCKET/" -e "s/__REGION__/$REGION/" -e "s|__PREFIX__|$PREFIX|" "$(dirname "$0")/user-data.sh" > "$UD"
  INSTANCE="$(aws ec2 run-instances --image-id "$AMI" --instance-type "$TYPE" \
      --iam-instance-profile Name="$ROLE" --security-group-ids "$SG" \
      --metadata-options HttpTokens=required,HttpEndpoint=enabled,HttpPutResponseHopLimit=2 \
      --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=16,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}' \
      --user-data "file://$UD" \
      --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME},{$TAGS}]" \
                           "ResourceType=volume,Tags=[{$TAGS}]" \
      --query 'Instances[0].InstanceId' --output text)" || denied "could not launch the instance"
  rm -f "$UD"
  ok "launched $INSTANCE; waiting until it is running"
  aws ec2 wait instance-running --instance-ids "$INSTANCE"
else ok "instance $INSTANCE exists"; fi
save INSTANCE "$INSTANCE"

ALLOC="$(aws ec2 describe-addresses --filters Name=tag:Project,Values="$NAME" --query 'Addresses[0].AllocationId' --output text)"
if [ "$ALLOC" = "None" ]; then
  ALLOC="$(aws ec2 allocate-address --domain vpc --tag-specifications "ResourceType=elastic-ip,Tags=[{$TAGS}]" \
           --query AllocationId --output text)" || denied "could not allocate an Elastic IP"
fi
aws ec2 associate-address --allocation-id "$ALLOC" --instance-id "$INSTANCE" >/dev/null
save ALLOC "$ALLOC"
sleep 5
ORIGIN="$(aws ec2 describe-instances --instance-ids "$INSTANCE" --query 'Reservations[0].Instances[0].PublicDnsName' --output text)"
[ -n "$ORIGIN" ] && [ "$ORIGIN" != "None" ] || die "instance has no public DNS name (default VPC without DNS hostnames?)"
ok "fixed address: $ORIGIN"

# ---------------------------------------------------------------------------
if [ -n "$DIRECT_CIDR" ]; then
  say "6/6 Done (no CloudFront)"
  ok "Open http://$ORIGIN/ from $DIRECT_CIDR in about 5 minutes (the server installs Docker and builds first)."
  ok "Plain HTTP: the API token crosses the network unencrypted. Prefer the CloudFront setup when allowed."
else
  say "6/6 CloudFront (HTTPS for viewers, secret header to the server)"
  DIST="$(aws cloudfront list-distributions --query "DistributionList.Items[?Comment=='$NAME'].Id | [0]" --output text 2>/dev/null || echo None)"
  if [ "$DIST" = "None" ] || [ -z "$DIST" ]; then
    CACHE="$(aws cloudfront list-cache-policies --type managed \
             --query "CachePolicyList.Items[?CachePolicy.CachePolicyConfig.Name=='Managed-CachingDisabled'].CachePolicy.Id | [0]" --output text)"
    ORP="$(aws cloudfront list-origin-request-policies --type managed \
           --query "OriginRequestPolicyList.Items[?OriginRequestPolicy.OriginRequestPolicyConfig.Name=='Managed-AllViewerExceptHostHeader'].OriginRequestPolicy.Id | [0]" --output text)"
    SECRET="$(aws ssm get-parameter --name "$PREFIX"ORIGIN_VERIFY --with-decryption --query Parameter.Value --output text)"
    CFG="$(mktemp)"; chmod 600 "$CFG"
    cat > "$CFG" <<JSON
{
  "CallerReference": "$NAME-$(date +%s)",
  "Comment": "$NAME",
  "Enabled": true,
  "PriceClass": "PriceClass_200",
  "HttpVersion": "http2and3",
  "Origins": {"Quantity": 1, "Items": [{
    "Id": "$NAME-origin", "DomainName": "$ORIGIN",
    "CustomHeaders": {"Quantity": 1, "Items": [{"HeaderName": "X-Origin-Verify", "HeaderValue": "$SECRET"}]},
    "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "http-only",
                           "OriginReadTimeout": 60, "OriginKeepaliveTimeout": 5,
                           "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}}}]},
  "DefaultCacheBehavior": {
    "TargetOriginId": "$NAME-origin",
    "ViewerProtocolPolicy": "redirect-to-https",
    "AllowedMethods": {"Quantity": 7, "Items": ["GET","HEAD","OPTIONS","PUT","POST","PATCH","DELETE"],
                       "CachedMethods": {"Quantity": 2, "Items": ["GET","HEAD"]}},
    "CachePolicyId": "$CACHE",
    "OriginRequestPolicyId": "$ORP",
    "Compress": true
  }
}
JSON
    DIST="$(aws cloudfront create-distribution --distribution-config "file://$CFG" --query Distribution.Id --output text)" \
      || { rm -f "$CFG"; denied "could not create the CloudFront distribution (re-run with --direct-cidr YOUR.IP/32 as a fallback)"; }
    rm -f "$CFG"; unset SECRET
    ok "created distribution $DIST (takes 5-15 minutes to go live worldwide)"
  else ok "distribution $DIST exists"; fi
  save DIST "$DIST"
  DOMAIN="$(aws cloudfront get-distribution --id "$DIST" --query Distribution.DomainName --output text)"
  say "Done"
  ok "Dashboard: https://$DOMAIN/   (live in 5-15 minutes)"
  ok "The server itself only answers CloudFront, and only with the secret header."
fi

cat <<EOF

   Sign in to the dashboard with the API token. To see it (do not paste it in chat, slides or screenshots):
     aws ssm get-parameter --name "$PREFIX"WATCHTOWER_API_TOKEN --with-decryption --query Parameter.Value --output text

   Check the server (no SSH needed):
     aws ssm start-session --target $INSTANCE
       sudo systemctl status watchtower
       sudo tail -50 /var/log/cloud-init-output.log
EOF
