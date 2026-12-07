# Cloud Security & Compliance Scanner

A serverless tool that scans an AWS account every day for common security misconfigurations, stores every finding with a severity, emails a summary, and **safely auto-fixes** the one class of issue where that is low-risk and easy to undo.

Python and boto3 on AWS Lambda, scheduled by EventBridge, with findings in DynamoDB and alerts through SNS. Deployed with Terraform and shipped by GitHub Actions using OIDC, so no AWS keys are stored anywhere.

```
EventBridge (daily, 13:00 UTC)
      │
      ▼
Lambda: scanner  ── read-only IAM role ──►  S3 · EC2 · IAM APIs
      │  runs 4 checks, one failure never stops the others
      ├──► DynamoDB   finding history: severity, timestamps, status (90-day TTL)
      ├──► SNS        email summary after every scan
      │
      ▼  only findings on the auto-fix allow-list (async invoke)
Lambda: remediator ── may only change S3 Block Public Access ──► fixes it
      │  re-checks the exclude tag · honours dry-run · records before/after + undo
      └──► DynamoDB   finding status → REMEDIATED / DRY_RUN / SKIPPED_IGNORED

CloudWatch alarms on both functions' errors ──► same SNS topic
```

## What it checks

| Check | Severity | Response | Why this response |
|---|---|---|---|
| **S3 bucket doesn't block public access** | HIGH if public right now (public policy or ACL), MEDIUM if not public yet | **Auto-fix:** enable all four Block Public Access settings | Safe, instant, and reversible with one command, which the remediator records |
| **Security group open to 0.0.0.0/0 or ::/0 on SSH (22) or RDP (3389)** | HIGH | Alert only | Removing the rule can lock people out; the right CIDR is a human decision |
| **IAM user without MFA** | HIGH with console password, LOW API-only, MEDIUM if console access can't be determined | Alert only | Only the user can enrol an MFA device |
| **Unencrypted EBS volume** | MEDIUM | Alert only | Encrypting means snapshot, copy, swap and downtime: a planned change |

Account-level S3 Block Public Access is taken into account. A setting that's on for the whole account covers every bucket.

## Safety switches

Auto-remediation that changes the wrong thing is worse than no remediation, so there are four layers:

1. **Allow-list.** Only checks listed in `FIXES` in [`remediator.py`](src/secscan/remediator.py) can be fixed. Any other request is refused with `NOT_ALLOWED`. Adding an auto-fix means a reviewed code change.
2. **Exclude tag.** Tag any bucket, security group, IAM user or volume with `scanner:ignore = true` and it is skipped and only counted as suppressed. The remediator **re-reads the tags right before changing anything**, so a tag added after the scan still wins.
3. **Dry-run mode.** `dry_run = true` (the Terraform default, and the code's default if the variable is missing) makes the remediator record what it *would* change, and change nothing.
4. **Audit trail.** Every remediation writes a JSON log line and updates the finding in DynamoDB with the before/after settings and the exact `aws s3api put-public-access-block …` command to undo it.

## Least-privilege IAM

| Role | Can do | Cannot do |
|---|---|---|
| Scanner | `Get*`/`List*`/`Describe*` on S3, EC2, IAM config; write to *its own* table and topic; invoke the remediator | Change any resource |
| Remediator | `GetBucketTagging`, `Get/PutBucketPublicAccessBlock`; `UpdateItem` on the findings table | Anything else, including S3 objects, bucket policies, EC2 and IAM |
| GitHub deploy (OIDC) | `UpdateFunctionCode` on these two functions | Infrastructure changes (those go through Terraform) |

The OIDC role trusts only `main` of this repo, in both of GitHub's subject formats. That includes the immutable `owner@id/repo@id` form, so a deleted-and-recreated repo with the same name can't assume it.

## Demo: catching and fixing real misconfigurations

[`infra/demo.tf`](infra/demo.tf) creates resources that are wrong on purpose, and harmless:

- `…-demo-open-…`: a bucket with Block Public Access **off**. It has no public policy or ACL, so nothing is actually exposed.
- `…-demo-ignored-…`: the same misconfiguration, tagged `scanner:ignore = true`.
- `…-demo-open-ssh`: a security group allowing SSH from `0.0.0.0/0`, attached to nothing.

A live scan of the deployed stack:

```json
{
  "scan_id": "scan-20261207T233406Z-2b76c8",
  "dry_run": false,
  "total": 3,
  "by_severity": { "HIGH": 1, "MEDIUM": 1, "LOW": 1 },
  "suppressed": ["cloud-security-scanner-demo-ignored-839601440527"],
  "autofix_queued": 1,
  "errors": []
}
```

```
HIGH    Security group sg-02623665a5db83f74 (cloud-security-scanner-demo-open-ssh) allows SSH (22) from anywhere   OPEN
MEDIUM  S3 bucket cloud-security-scanner-demo-open-839601440527 does not block public access                       REMEDIATED
LOW     IAM user Jaden (API only) has no MFA device                                                                OPEN
```

Remediator log for the bucket (CloudWatch):

```json
{"event": "remediation", "check_id": "S3_PUBLIC_ACCESS", "resource_id": "cloud-security-scanner-demo-open-839601440527",
 "dry_run": false, "status": "REMEDIATED", "action": "s3:PutPublicAccessBlock",
 "before": {"BlockPublicAcls": false, "IgnorePublicAcls": false, "BlockPublicPolicy": false, "RestrictPublicBuckets": false},
 "after":  {"BlockPublicAcls": true,  "IgnorePublicAcls": true,  "BlockPublicPolicy": true,  "RestrictPublicBuckets": true},
 "undo_command": "aws s3api put-public-access-block --bucket cloud-security-scanner-demo-open-839601440527 --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"}
```

To run the demo again, `terraform apply` turns the bucket's Block Public Access back off. Then trigger a scan:

```bash
aws lambda invoke --function-name cloud-security-scanner-scanner --region us-east-2 --cli-read-timeout 310 scan-result.json
```

## Repository layout

```
src/secscan/
  checks/           one module per check: run(session, cfg) -> CheckResult
  scanner.py        scanner Lambda handler + run_scan()
  remediator.py     remediator Lambda handler + the auto-fix allow-list
  store.py          DynamoDB findings history
  notify.py         email summary
  config.py         env settings, scanner:ignore rule
tests/              30 tests with moto (no real AWS calls)
infra/              Terraform: Lambdas, IAM, DynamoDB, SNS, EventBridge, alarms, OIDC, demo
infra/bootstrap/    one-time S3 bucket for Terraform state (versioned, encrypted, TLS-only)
.github/workflows/  CI: lint + tests, terraform fmt/validate, OIDC deploy of Lambda code
```

## Deploying it yourself

Prerequisites: Terraform ≥ 1.10, the AWS CLI logged in, and Python 3.13.

```bash
# 1. State bucket (once)
cd infra/bootstrap && terraform init && terraform apply
#    put the bucket name it prints into infra/backend.tf

# 2. The stack
cd .. && cp terraform.tfvars.example terraform.tfvars   # set alert_email, keep dry_run = true at first
terraform init && terraform apply
#    confirm the SNS subscription email AWS sends you

# 3. CI deploys: add the values from this output as GitHub repository variables
terraform output github_actions_variables
```

If the account already has a GitHub OIDC provider (only one is allowed per account), set `create_github_oidc_provider = false` and it is looked up instead.

Running the tests locally:

```bash
python -m venv .venv && .venv/Scripts/pip install -r requirements-dev.txt   # .venv/bin on macOS/Linux
pytest -v && ruff check . && ruff format --check .
```

## CI/CD

Every push and pull request runs:

1. **Lint and test.** Ruff plus 30 pytest tests against moto-mocked AWS.
2. **Terraform.** `fmt -check` and `validate` for both stacks.
3. **Deploy** (pushes to `main` only, after 1 and 2 pass). It zips `src/`, assumes the deploy role through OIDC, updates both functions, waits for them, and **fails unless each function's live `CodeSha256` matches the package it built**.

## Cost

This costs effectively $0 at one scan per day: a few Lambda seconds, a handful of on-demand DynamoDB writes, one SNS email, two CloudWatch alarms (inside the free 10), and 30-day log retention. Nothing runs between scans. `terraform destroy` in `infra/` removes everything except the state bucket.

## Lessons learned

- **An org SCP blocked `iam:GetLoginProfile`.** The first live scan returned `AccessDenied` on the MFA check even though the role's policy allowed it. `simulate-principal-policy` showed `AllowedByOrganizations: false`. The fix was to read console-password status from the **IAM credential report** (one call for all users, the CIS-benchmark source) and fall back to `GetLoginProfile`. If both are blocked, the finding is still reported with severity MEDIUM, "console access unknown", instead of the check failing.
- **SNS encryption vs. alarms.** CloudWatch alarms can't publish to a topic encrypted with the AWS-managed SNS key, and a customer-managed KMS key costs $1/month. The topic carries only resource IDs and titles, so it stays unencrypted, and that trade-off is documented in the code.
- **Terraform and the remediator disagree, on purpose.** The demo bucket is declared misconfigured, so after a fix Terraform sees drift. That makes `terraform apply` a one-step way to re-arm the demo. In a real account the scanner would leave Terraform-managed resources to the pipeline.

## Possible next steps

- More checks: CloudTrail enabled, root account MFA and access keys, IAM access keys older than 90 days, RDS public access.
- Multi-account scanning through an assumed role per account.
- Slack or Teams notifications, and a weekly trend report from the DynamoDB history.
- Map each check to its CIS AWS Foundations Benchmark control ID.
