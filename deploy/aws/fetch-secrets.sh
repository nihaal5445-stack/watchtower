#!/usr/bin/env bash
# Runs on the server before each start. Reads every parameter under /watchtower/ from
# SSM Parameter Store (SecureStrings decrypted with the instance role) and writes
# /opt/watchtower/.env, readable by root only. Nothing secret is stored in git, the
# image, the user-data or the shell history.
set -euo pipefail
REGION="${AWS_REGION:-ap-south-1}"
PREFIX="${WATCHTOWER_PARAM_PREFIX:-/watchtower/}"
OUT="${1:-/opt/watchtower/.env}"

umask 077
tmp="$(mktemp "${OUT}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

aws ssm get-parameters-by-path --region "$REGION" --path "$PREFIX" --recursive --with-decryption \
    --query 'Parameters[*].[Name,Value]' --output text |
while IFS=$'\t' read -r name value; do
    key="${name#"$PREFIX"}"
    if [[ ! "$key" =~ ^[A-Z][A-Z0-9_]*$ ]]; then
        echo "skipping parameter with unexpected name: $name" >&2
        continue
    fi
    if [[ "$value" == *$'\n'* ]]; then
        echo "skipping $key: multi-line values are not supported" >&2
        continue
    fi
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
done

grep -q '^WATCHTOWER_API_TOKEN=.\{24,\}' "$tmp" || {
    echo "refusing to start: ${PREFIX}WATCHTOWER_API_TOKEN is missing or shorter than 24 characters" >&2
    exit 1
}
# behind CloudFront the security group only admits CloudFront, so nginx may trust X-Forwarded-For
grep -q '^REAL_IP_FROM=' "$tmp" || echo 'REAL_IP_FROM=0.0.0.0/0' >> "$tmp"
mv "$tmp" "$OUT"
trap - EXIT
echo "wrote $(wc -l < "$OUT") settings to $OUT (values not shown)"
