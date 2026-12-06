# Cloud Misconfiguration & Attack Path Watchdog

![CI](https://github.com/Sanketthorat45/cloud-attack-path-watchdog/actions/workflows/ci.yml/badge.svg)

Continuous attack-surface detection engine that runs against a local mock cloud (LocalStack). It finds publicly exposed storage, maps IAM privilege escalation paths in a graph, and catches leaked credentials in git commits, then links all three together.

> **Lab only.** Everything runs against LocalStack with fake credentials. Never point this at real accounts or other people's repositories.

## Features

| Feature | What it does |
|---|---|
| Public storage scanner | Detects S3 buckets exposed via ACL or bucket policy, accounts for Public Access Block, assigns severity |
| IAM privilege escalation graph | Collects users/roles/policies, loads them into Neo4j, finds paths to admin (e.g. `iam:CreatePolicyVersion`, role chaining) |
| Secret detection | Regex + entropy scan of git commit diffs (added lines only), secrets are masked |
| Leak-to-IAM linking | Matches a leaked access key to its IAM user and shows its path to admin |
| Drift detection | SQLite state: alerts only on NEW findings, tracks RESOLVED, re-alerts on regression |
| Scheduler + alerts | APScheduler loop, console output, optional Discord/Slack webhook |

## Architecture

```
LocalStack (S3, IAM, STS) --> scanners --> findings --> SQLite (drift) --> alerts
Neo4j <-- IAM graph + leaked keys           git repo --> secret scanner --^
```

## Demo

![IAM escalation graph](docs/iam_graph.png)
![Leaked key to admin](docs/leaked_key_path.png)

## Setup

```bash
git clone https://github.com/Sanketthorat45/cloud-attack-path-watchdog.git
cd cloud-attack-path-watchdog
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Create a `.env` file with your LocalStack auth token:

```
LOCALSTACK_AUTH_TOKEN=your_token
```

```bash
docker compose up -d
python seed/seed_aws.py
python seed/seed_iam.py
python -m engine.scheduler
```

Optional alerts: set `ALERT_WEBHOOK_URL` to a Discord or Slack webhook.

Run tests: `python -m pytest -v`

## MITRE ATT&CK (Cloud) mapping

| Detection | Technique |
|---|---|
| Public S3 buckets | T1530 Data from Cloud Storage |
| IAM privesc paths | T1078.004 Valid Accounts: Cloud Accounts, T1098 Account Manipulation |
| Hardcoded keys in git | T1552.001 Credentials In Files |

## Limitations and roadmap

- AWS only for now. Azure (Azurite) and GCP (fake-gcs-server) scanners are planned.
- Privesc coverage is a subset of known techniques (single permissions and one Lambda combo).
- Git monitoring polls a local repo; a webhook receiver is planned.
- Streamlit dashboard is planned.

## Related tools

Prowler and ScoutSuite (posture scanning), gitleaks (secrets), Pacu (exploitation), PMapper and Cartography (IAM graphs). This project's angle is combining storage exposure, IAM paths and leaked keys in one correlated view.