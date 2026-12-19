# Deploying Watchtower on AWS

One small server behind CloudFront. About 20 minutes, mostly waiting.

```
viewer ──HTTPS──▶ CloudFront ──HTTP + secret header──▶ nginx (:80) ──▶ API + dashboard
                                                       │
                     security group: port 80 from CloudFront only; no SSH, RDP or DB ports
```

| Piece | Choice | Why |
|---|---|---|
| Server | t4g.small, Amazon Linux 2023 (arm64), 16 GB encrypted disk | enough for the API, scans and a few users; cheap |
| Access for you | SSM Session Manager | no SSH key, no port 22 open |
| Secrets | SSM Parameter Store, `/watchtower/*`, SecureString | fetched by the server at each start into a root-only file; never in git, the image or user-data |
| HTTPS | CloudFront default certificate (`https://xxxx.cloudfront.net`) | no domain needed |
| Origin lock | CloudFront prefix list in the security group + secret `X-Origin-Verify` header | the server answers only CloudFront, and only with the header |
| Instance metadata | IMDSv2 only | blocks the classic credential-theft path |
| Code delivery | private S3 bucket (public access blocked) | the repo can stay private until submission |

Cost is mainly the server and its public address. Check current prices for your region, and stop the
server when you are not using it (see below).

## Before you start

- You need console access to the account, in the region you will use (the scripts default to `ap-south-1`;
  set `AWS_REGION` to change it).
- The script creates an IAM role, a security group, an Elastic IP, an S3 bucket and a CloudFront
  distribution. If your role is not allowed one of these, the script stops and says which one, so you can
  ask for it. Re-running after the fix skips the finished steps.
- Use a fresh OpenAI key with a spending limit set in the OpenAI dashboard. The script reads it with hidden
  input and stores it only in Parameter Store.

## Deploy

1. Open the AWS console in the right account and region, then open **CloudShell** (the terminal icon in the top bar).
2. In CloudShell: **Actions → Upload file**, and upload the Watchtower zip.
3. Run:
   ```
   unzip -q watchtower-*.zip && cd watchtower/deploy/aws
   bash setup.sh ~/watchtower-*.zip
   ```
4. When asked, paste the OpenAI key (nothing shows while you type) or press Enter to skip it.
5. The script prints the dashboard address. It takes 5-15 minutes to go live (the server installs Docker
   and builds the image; CloudFront deploys worldwide).
6. Get the API token and paste it into the dashboard when asked:
   ```
   aws ssm get-parameter --name /watchtower/WATCHTOWER_API_TOKEN --with-decryption --query Parameter.Value --output text
   ```
   Treat it like a password: not in chat, slides or screenshots.

If CloudFront is not allowed, use the fallback (plain HTTP, open only to your own address):
```
bash setup.sh ~/watchtower-*.zip --direct-cidr YOUR.PUBLIC.IP/32
```

## Check on it

```
aws ssm start-session --target <instance id printed by setup.sh>
sudo systemctl status watchtower
sudo tail -50 /var/log/cloud-init-output.log      # first boot
sudo docker compose -f /opt/watchtower/docker-compose.yml logs --tail 50
```

## Change a setting

Settings are parameters under `/watchtower/` (Systems Manager → Parameter Store). After changing one,
restart so the server reads it again:
```
aws ssm send-command --instance-ids <instance id> --document-name AWS-RunShellScript \
  --parameters 'commands=["systemctl restart watchtower"]'
```

| Parameter | Default | Meaning |
|---|---|---|
| `WATCHTOWER_API_TOKEN` | generated | dashboard and API token (SecureString) |
| `ORIGIN_VERIFY` | generated | secret header CloudFront sends (SecureString) |
| `OPENAI_API_KEY`, `LLM_PROVIDER`, `OPENAI_MODEL_SMALL` | from setup | AI explanations |
| `WATCHTOWER_ALLOW_LIVE` | `0` | `1` allows passive scans of real domains. Only with the domain owner's written permission |
| `WATCHTOWER_KEV_POLL_HOURS` | `0` | check CISA's KEV list every N hours (needs `ALLOW_LIVE=1`) |
| `WATCHTOWER_PUBLIC_DEMO` | `0` | `1` lets anyone view, run scripted lab scans and replay a KEV entry without the token |
| `NVD_API_KEY` | none | optional, raises NVD's rate limit |

## Ship a new version

```
bash update.sh ~/watchtower-new.zip
```
Scan snapshots are kept in a Docker volume and survive updates.

## Load test

Through CloudFront, as a viewer would (run in CloudShell; the token stays in an environment variable):
```
export WATCHTOWER_API_TOKEN="$(aws ssm get-parameter --name /watchtower/WATCHTOWER_API_TOKEN --with-decryption --query Parameter.Value --output text)"
python3 ~/watchtower/backend/watchtower/tools/loadtest.py --url https://<your distribution>.cloudfront.net --mode viewer
unset WATCHTOWER_API_TOKEN
```
A steady 5 requests/s, then a burst of 60: about 40 are served and the rest get 429 (the per-viewer rate limit).

The API's own capacity, measured on the server (no SSH: through Session Manager):
```
CMD=$(aws ssm send-command --instance-ids <instance id> --document-name AWS-RunShellScript \
  --parameters 'commands=["cd /opt/watchtower && /usr/local/bin/docker-compose exec -T api python -m watchtower.tools.loadtest --url http://127.0.0.1:8000 --mode capacity --seconds 20"]' \
  --query Command.CommandId --output text)
sleep 100
aws ssm get-command-invocation --instance-id <instance id> --command-id "$CMD" --query StandardOutputContent --output text
```

## Save money

```
aws ec2 stop-instances --instance-ids <instance id>     # the address stays; CloudFront shows an error until started
aws ec2 start-instances --instance-ids <instance id>    # back in about a minute
```

## Remove everything

```
bash teardown.sh            # server, address, bucket, CloudFront, role (keeps parameters)
bash teardown.sh --params   # also deletes the /watchtower/ parameters
```

## A second, separate stack

Set `WT_NAME` to run another copy beside the first. It gets its own server, Parameter Store
prefix (`/<name>/`), API token, IAM role, security group, bucket, CloudFront URL and state file
(`~/<name>-aws.state`). Nothing is shared with the default `watchtower` stack.

    WT_NAME=watchtower-au bash setup.sh watchtower.zip
    WT_NAME=watchtower-au bash update.sh watchtower.zip
    WT_NAME=watchtower-au bash teardown.sh

Without `WT_NAME` the scripts behave exactly as before.
