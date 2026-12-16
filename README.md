# AWS IAM Security Analyzer

> A read-only Python tool that finds AWS IAM misconfigurations and privilege escalation paths.

Part of the **AWS Security Mastery** series by an AWS Community Builder.

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![AWS](https://img.shields.io/badge/AWS-IAM-orange.svg)](https://aws.amazon.com/iam/)

## 🎯 Overview

The analyzer reads your account's IAM configuration and reports findings by severity:

- 🔴 **Critical**: root access keys, root without MFA, direct paths to admin
- 🟠 **High**: console users without MFA, long-term admin users, indirect escalation paths
- 🟡 **Medium**: stale or unrotated credentials, wildcard policies, admin roles
- 🟢 **Low**: new access keys that have never been used

It is **read-only**. It only calls IAM and STS `Get*`, `List*` and `GenerateCredentialReport`.

## 🚀 Checks

| # | Check | What it looks for |
|---|-------|-------------------|
| 1 | **Root account** | Root access keys (CIS 1.4), root MFA (CIS 1.5) |
| 2 | **MFA** | Users with a console password but no MFA (CIS 1.10) |
| 3 | **Unused and stale credentials** | Passwords and access keys unused for 45+ days (CIS 1.12), keys older than 90 days (CIS 1.14) |
| 4 | **Admin principals** | Users and roles with `Action: *` on `Resource: *` |
| 5 | **Privilege escalation** | 16 known paths to admin, for every user and role |
| 6 | **Overly permissive policies** | Customer-managed and inline policies with `*`, `service:*` or `Allow` + `NotAction` |

### How it works

- **One API call for the whole account.** `GetAccountAuthorizationDetails` returns every user, group, role and policy, with pagination, instead of several calls per principal.
- **Group permissions are included.** A user's effective permissions combine their inline policies, their attached managed policies, and the policies of every group they belong to.
- **Real IAM wildcard matching.** `iam:Put*`, `iam:*` and `*` all match `iam:PutUserPolicy`, and matching is case-insensitive like IAM itself.
- **`NotAction` and explicit denies are handled.** `Allow` + `NotAction` grants everything except the listed actions, and an unconditional `Deny` on `Resource: *` removes the action.
- **One credential report, not one call per user.** MFA and credential age come from the IAM credential report.

## 🔍 Privilege Escalation Paths

A principal is flagged when it is allowed **all** the actions for a path. The paths come from Rhino Security Labs' research, [AWS IAM Privilege Escalation – Methods and Mitigation](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/).

| Path | Required actions | Severity | How it is abused |
|------|------------------|----------|------------------|
| `create_policy_version` | `iam:CreatePolicyVersion` | Critical | Publish a new default version of an attached policy that grants `*:*` |
| `attach_user_policy` | `iam:AttachUserPolicy` | Critical | Attach the AWS-managed `AdministratorAccess` policy to yourself |
| `put_user_policy` | `iam:PutUserPolicy` | Critical | Write an inline `*:*` policy on yourself |
| `update_assume_role` | `iam:UpdateAssumeRolePolicy`, `sts:AssumeRole` | Critical | Make a privileged role trust you, then assume it |
| `pass_role_lambda` | `iam:PassRole`, `lambda:CreateFunction`, `lambda:InvokeFunction` | Critical | Run your code in Lambda under a privileged role |
| `set_default_policy_version` | `iam:SetDefaultPolicyVersion` | High | Roll an attached policy back to a more permissive version |
| `attach_group_policy` | `iam:AttachGroupPolicy` | High | Attach `AdministratorAccess` to your group |
| `attach_role_policy` | `iam:AttachRolePolicy` | High | Attach `AdministratorAccess` to a role you can assume |
| `put_group_policy` | `iam:PutGroupPolicy` | High | Write an inline `*:*` policy on your group |
| `put_role_policy` | `iam:PutRolePolicy` | High | Write an inline `*:*` policy on a role you can assume |
| `add_user_to_group` | `iam:AddUserToGroup` | High | Add yourself to an admin group |
| `create_access_key` | `iam:CreateAccessKey` | High | Create keys for a more privileged user |
| `create_login_profile` | `iam:CreateLoginProfile` | High | Give a privileged user a console password you know |
| `update_login_profile` | `iam:UpdateLoginProfile` | High | Reset a privileged user's console password |
| `pass_role_ec2` | `iam:PassRole`, `ec2:RunInstances` | High | Launch an instance with a privileged instance profile |
| `pass_role_cloudformation` | `iam:PassRole`, `cloudformation:CreateStack` | High | Deploy a stack that runs as a privileged service role |

Principals that already have full admin are reported once under **Admin principals**, not 16 times here.

## 📋 Prerequisites

- Python 3.8 or later, and `boto3`
- AWS credentials (a profile, environment variables or an IAM role)
- Read access to IAM. Attach the AWS-managed `SecurityAudit` policy, or this minimal policy:

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": [
          "iam:Get*",
          "iam:List*",
          "iam:GenerateCredentialReport",
          "sts:GetCallerIdentity"
        ],
        "Resource": "*"
      }
    ]
  }
  ```

## 🔧 Installation

```bash
git clone https://github.com/snblaise/iam-sec-analyzer.git
cd iam-sec-analyzer
pip install -r requirements.txt
```

## 💻 Usage

```bash
# Scan with your default credentials
python3 iam_analyzer.py

# Use a named profile and save JSON results
python3 iam_analyzer.py --profile audit --output results.json

# Mask account IDs, ARNs, IAM names and key IDs, so the output is safe to share
python3 iam_analyzer.py --profile audit --redact --output results-redacted.json

# Redact everything except names that start with "lab-" (handy for demos)
python3 iam_analyzer.py --redact --keep-names lab-

# Change the thresholds for stale credentials
python3 iam_analyzer.py --unused-days 90 --key-max-age 180
```

### Use it in CI/CD

`--fail-on` makes the scan exit with code `2` when it finds anything at or above a severity, so a pipeline can stop on it:

```bash
python3 iam_analyzer.py --redact --fail-on critical
```

| Exit code | Meaning |
|-----------|---------|
| `0` | Scan finished, nothing at or above the `--fail-on` threshold |
| `1` | Scan could not run (credentials, permissions or network) |
| `2` | Findings at or above the `--fail-on` threshold |

## 📊 Sample Output

From a real production account, scanned with `--redact`:

```
📋 Account: 111122223333
👤 Caller: arn:aws:iam::111122223333:user/user-1
🕶️  Redacted: identifiers are masked

📊 Total Findings: 5
   🔴 Critical: 1
   🟠 High: 1
   🟡 Medium: 3
   🟢 Low: 0

──────────────────────────────────────────────────────────────────────
🔎 ROOT ACCOUNT
──────────────────────────────────────────────────────────────────────

🔴 Finding #1 [CRITICAL]
   Issue: Root account has access keys
   Description: Root keys cannot be limited by IAM policies; a leak means full account takeover
   Remediation: Sign in as root, delete the access keys, and use IAM roles for automation

──────────────────────────────────────────────────────────────────────
🔎 UNUSED CREDENTIALS
──────────────────────────────────────────────────────────────────────

🟡 Finding #2 [MEDIUM]
   Issue: Access key 1 for user-1 not rotated in 468 days
   Description: Access keys should be rotated every 90 days or less
   Remediation: Create a new key, move workloads to it, then delete the old key (better: replace the key with an IAM role)
```

An escalation finding lists each path and how it is abused:

```
🔴 Finding #1 [CRITICAL]
   Issue: 3 privilege escalation path(s) for user user-2
     • attach_user_policy [CRITICAL]: iam:AttachUserPolicy
       → Attach the AWS-managed AdministratorAccess policy to yourself
     • attach_group_policy [HIGH]: iam:AttachGroupPolicy
       → Attach AdministratorAccess to a group you belong to
     • attach_role_policy [HIGH]: iam:AttachRolePolicy
       → Attach AdministratorAccess to a role you can assume
   Remediation: Remove these permissions, or scope them to specific resources (for iam:PassRole, use the iam:PassedToService condition)
```

## ⚠️ Known Limitations

This is a fast, readable first pass, not a full IAM policy evaluator. It does **not** evaluate:

- **Resource scoping.** `iam:PassRole` limited to one harmless role is still flagged. Review each finding.
- **Conditions.** Statements with `Condition` blocks are treated as if the condition is met.
- **Permission boundaries and SCPs.** Findings note when a permission boundary is present, but its effect is not calculated.
- **Resource-based policies** (S3 bucket policies, KMS key policies, role trust policies beyond listing who is trusted).
- **Multi-step chains** across several principals.
- **Very recent credential changes.** MFA and credential-age findings come from the IAM credential report, which AWS reuses for up to 4 hours. The scan prints when the report was generated.

For those, use these alongside it:

| Tool | Use it for |
|------|-----------|
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) | External and unused access, policy validation, custom policy checks in CI |
| [PMapper](https://github.com/nccgroup/PMapper) | Graphing multi-step escalation paths between principals |
| [Prowler](https://github.com/prowler-cloud/prowler) | Full CIS and multi-service compliance scans |

## 🧪 Tests

The tests use in-memory fakes, so they need no AWS account:

```bash
pip install pytest
python3 -m pytest -q
```

## 🏗️ Project Structure

```
iam-sec-analyzer/
├── iam_analyzer.py              # The analyzer (single file)
├── requirements.txt             # boto3
├── tests/
│   └── test_iam_analyzer.py     # Unit tests, no AWS needed
├── examples/
│   ├── secure-policy.json       # A least-privilege policy
│   └── vulnerable-policy.json   # A policy with escalation paths
├── labs/
│   ├── lab1-setup.md            # Lab: build and exploit a vulnerable sandbox
│   ├── privesc-lab-create.sh    # Lab: 5 escalation paths, no keys or passwords
│   └── privesc-lab-cleanup.sh   # Deletes every lab-privesc-* resource
├── trust-policy.json            # Lambda trust policy used in the lab
└── LICENSE
```

## 🎓 Lab

[Lab 1](labs/lab1-setup.md) builds a deliberately vulnerable IAM setup, walks through two escalation exploits, and runs the analyzer to detect them. **Use a sandbox account only.**

For a lighter version, `labs/privesc-lab-create.sh` creates five escalation paths (including one inherited from a group, and one correctly scoped `iam:PassRole` that shows the analyzer's main false positive) without any access keys or passwords. Prove each path with `aws iam simulate-principal-policy`, then run `labs/privesc-lab-cleanup.sh`:

```bash
AWS_PROFILE=sandbox ./labs/privesc-lab-create.sh
python3 iam_analyzer.py --profile sandbox --redact --keep-names lab-privesc-
AWS_PROFILE=sandbox ./labs/privesc-lab-cleanup.sh
```

## 🛡️ Remediation Quick Reference

**Root access keys.** Sign in as root, open **Security credentials**, then deactivate and delete the keys.

**`iam:PassRole` escalation.** Limit which roles can be passed, and to which service:

```json
{
  "Effect": "Allow",
  "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::111122223333:role/app-lambda-role",
  "Condition": {
    "StringEquals": { "iam:PassedToService": "lambda.amazonaws.com" }
  }
}
```

**Self-service IAM permissions.** Add a permissions boundary to developer roles, and an SCP that denies IAM changes outside your platform team.

## 📝 Roadmap

- [x] Pagination, group permissions and wildcard-aware matching
- [x] Redacted output and CI exit codes
- [ ] Evaluate resource scoping and `iam:PassedToService` conditions
- [ ] Permissions boundary and SCP evaluation
- [ ] Cross-account trust analysis
- [ ] HTML report output
- [ ] AWS Security Hub integration
- [ ] Multi-account scanning with AWS Organizations

## ⚠️ Disclaimer

This tool is for security assessment and education. Only scan accounts you are authorized to assess, and review findings with your security team.

## 📄 License

MIT. See [LICENSE](LICENSE).

## 👤 Author

**Blaise Ngwa**, AWS Community Builder (Security)

- 💼 LinkedIn: [linkedin.com/in/blaisengwa](https://linkedin.com/in/blaisengwa)
- 🌐 GitHub: [github.com/snblaise](https://github.com/snblaise)

## 🙏 Acknowledgments

- Rhino Security Labs, for the privilege escalation research
- The AWS Community Builders program
- Open source tools that inspired this project: [Prowler](https://github.com/prowler-cloud/prowler), [ScoutSuite](https://github.com/nccgroup/ScoutSuite), [Pacu](https://github.com/RhinoSecurityLabs/pacu), [PMapper](https://github.com/nccgroup/PMapper)

---

**Next in the series:** building an automated IAM security audit pipeline.
