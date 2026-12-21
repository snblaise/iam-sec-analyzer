#!/usr/bin/env python3
"""
AWS IAM Security Analyzer

Finds common IAM misconfigurations and privilege escalation paths in an AWS
account. It is read-only: it only calls IAM/STS Get*, List* and
GenerateCredentialReport APIs.

Author: Blaise Ngwa - AWS Community Builder (Security)
"""

import argparse
import csv
import fnmatch
import io
import json
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_ORDER = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
SEVERITY_ICONS = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}

# Privilege escalation paths. A principal allowed ALL of the listed actions
# can raise its own privileges. Based on Rhino Security Labs' research,
# "AWS IAM Privilege Escalation - Methods and Mitigation".
PRIV_ESC_PATTERNS: Dict[str, Dict[str, Any]] = {
    'create_policy_version': {
        'actions': ['iam:CreatePolicyVersion'],
        'severity': 'CRITICAL',
        'how': 'Publish a new default version of a policy attached to you that grants *:*',
    },
    'set_default_policy_version': {
        'actions': ['iam:SetDefaultPolicyVersion'],
        'severity': 'HIGH',
        'how': 'Roll an attached policy back to an older, more permissive version',
    },
    'attach_user_policy': {
        'actions': ['iam:AttachUserPolicy'],
        'severity': 'CRITICAL',
        'how': 'Attach the AWS-managed AdministratorAccess policy to yourself',
    },
    'attach_group_policy': {
        'actions': ['iam:AttachGroupPolicy'],
        'severity': 'HIGH',
        'how': 'Attach AdministratorAccess to a group you belong to',
    },
    'attach_role_policy': {
        'actions': ['iam:AttachRolePolicy'],
        'severity': 'HIGH',
        'how': 'Attach AdministratorAccess to a role you can assume',
    },
    'put_user_policy': {
        'actions': ['iam:PutUserPolicy'],
        'severity': 'CRITICAL',
        'how': 'Write an inline *:* policy on yourself',
    },
    'put_group_policy': {
        'actions': ['iam:PutGroupPolicy'],
        'severity': 'HIGH',
        'how': 'Write an inline *:* policy on a group you belong to',
    },
    'put_role_policy': {
        'actions': ['iam:PutRolePolicy'],
        'severity': 'HIGH',
        'how': 'Write an inline *:* policy on a role you can assume',
    },
    'update_assume_role': {
        'actions': ['iam:UpdateAssumeRolePolicy', 'sts:AssumeRole'],
        'severity': 'CRITICAL',
        'how': "Edit a privileged role's trust policy to trust yourself, then assume it",
    },
    'add_user_to_group': {
        'actions': ['iam:AddUserToGroup'],
        'severity': 'HIGH',
        'how': 'Add yourself to an administrators group',
    },
    'create_access_key': {
        'actions': ['iam:CreateAccessKey'],
        'severity': 'HIGH',
        'how': 'Create access keys for another, more privileged user',
    },
    'create_login_profile': {
        'actions': ['iam:CreateLoginProfile'],
        'severity': 'HIGH',
        'how': 'Set a console password for a privileged user that has none',
    },
    'update_login_profile': {
        'actions': ['iam:UpdateLoginProfile'],
        'severity': 'HIGH',
        'how': "Reset a privileged user's console password",
    },
    'pass_role_lambda': {
        'actions': ['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'],
        'severity': 'CRITICAL',
        'how': 'Run your own code in Lambda under a more privileged role',
    },
    'pass_role_ec2': {
        'actions': ['iam:PassRole', 'ec2:RunInstances'],
        'severity': 'HIGH',
        'how': 'Launch an instance with a privileged instance profile and use its credentials',
    },
    'pass_role_cloudformation': {
        'actions': ['iam:PassRole', 'cloudformation:CreateStack'],
        'severity': 'HIGH',
        'how': 'Deploy a stack that runs with a privileged CloudFormation service role',
    },
}


# ---------------------------------------------------------------------------
# Policy helpers (pure functions, no AWS calls)
# ---------------------------------------------------------------------------

def as_list(value: Any) -> List[Any]:
    """IAM fields can be a single value or a list; always return a list."""
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        return [value]
    return list(value)


def parse_policy_document(doc: Any) -> Dict:
    """Accept a policy document as a dict or a (URL-encoded) JSON string."""
    if not doc:
        return {}
    if isinstance(doc, str):
        return json.loads(urllib.parse.unquote(doc))
    return doc


def statements_of(doc: Any) -> List[Dict]:
    statements = parse_policy_document(doc).get('Statement', [])
    if isinstance(statements, dict):
        return [statements]
    return list(statements)


def action_matches(pattern: str, action: str) -> bool:
    """IAM action matching: case-insensitive, with '*' and '?' wildcards."""
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def statement_covers_action(statement: Dict, action: str) -> bool:
    if 'Action' in statement:
        return any(action_matches(p, action) for p in as_list(statement['Action']))
    if 'NotAction' in statement:
        return not any(action_matches(p, action) for p in as_list(statement['NotAction']))
    return False


def is_unconditional_deny(statement: Dict) -> bool:
    """A Deny on all resources with no conditions always wins."""
    return (statement.get('Effect') == 'Deny'
            and 'Condition' not in statement
            and 'NotResource' not in statement
            and '*' in as_list(statement.get('Resource')))


def is_action_allowed(action: str, statements: List[Dict]) -> bool:
    """
    True if some Allow statement grants the action and no unconditional Deny
    blocks it. Resource scoping, conditions, permission boundaries and SCPs
    are NOT evaluated (see "Known limitations" in the README).
    """
    allowed = False
    for statement in statements:
        if not statement_covers_action(statement, action):
            continue
        if is_unconditional_deny(statement):
            return False
        if statement.get('Effect') == 'Allow':
            allowed = True
    return allowed


def has_full_admin(statements: List[Dict]) -> bool:
    """Allow Action "*" on Resource "*", with no conditions and no blanket denies."""
    if any(is_unconditional_deny(s) for s in statements):
        return False
    return any(
        s.get('Effect') == 'Allow'
        and '*' in as_list(s.get('Action'))
        and '*' in as_list(s.get('Resource'))
        and 'Condition' not in s
        for s in statements
    )


def detect_escalation_paths(statements: List[Dict]) -> List[Tuple[str, Dict[str, Any]]]:
    """Return every escalation path whose actions are all allowed."""
    return [
        (name, pattern)
        for name, pattern in PRIV_ESC_PATTERNS.items()
        if all(is_action_allowed(a, statements) for a in pattern['actions'])
    ]


def policy_wildcard_issues(statements: List[Dict]) -> Tuple[Optional[str], List[str]]:
    """Find risky wildcard usage in one policy. Returns (severity, issues)."""
    severity = None
    issues: List[str] = []

    def raise_to(level: str) -> None:
        nonlocal severity
        if severity is None or SEVERITY_ORDER[level] > SEVERITY_ORDER[severity]:
            severity = level

    for s in statements:
        if s.get('Effect') != 'Allow':
            continue
        actions = as_list(s.get('Action'))
        resources = as_list(s.get('Resource'))

        if '*' in actions and '*' in resources:
            issues.append('Action "*" on Resource "*" (full admin)')
            raise_to('HIGH')
        elif '*' in actions:
            issues.append('Action "*"')
            raise_to('MEDIUM')

        if 'NotAction' in s:
            excluded = ', '.join(as_list(s['NotAction']))
            issues.append(f'Allow + NotAction (grants everything except {excluded})')
            raise_to('MEDIUM')

        service_wide = sorted({a for a in actions if a != '*' and a.endswith(':*')})
        if service_wide:
            issues.append('Service-wide wildcards: ' + ', '.join(service_wide))
            raise_to('MEDIUM')

    return severity, list(dict.fromkeys(issues))


def trusted_principals(trust_doc: Any) -> List[str]:
    """Who can assume a role, from its trust policy."""
    principals: List[str] = []
    for s in statements_of(trust_doc):
        if s.get('Effect') != 'Allow':
            continue
        principal = s.get('Principal')
        if principal == '*':
            principals.append('*')
        elif isinstance(principal, dict):
            for value in principal.values():
                principals.extend(as_list(value))
    return sorted(set(principals))


def finding(severity: str, issue: str, description: str, remediation: str, **extra: Any) -> Dict:
    result = {
        'severity': severity,
        'issue': issue,
        'description': description,
        'remediation': remediation,
    }
    result.update(extra)
    return result


# ---------------------------------------------------------------------------
# Credential report (CIS AWS Foundations 1.10, 1.12, 1.14)
# ---------------------------------------------------------------------------

_NO_VALUE = {'', 'N/A', 'no_information', 'not_supported'}


def parse_report_time(value: Optional[str]) -> Optional[datetime]:
    if value is None or value in _NO_VALUE:
        return None
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None


def analyze_credential_report(rows: List[Dict[str, str]], now: datetime,
                              unused_days: int = 45,
                              key_max_age: int = 90) -> Tuple[List[Dict], List[Dict]]:
    """
    Return (mfa_findings, credential_findings) from parsed credential report
    rows. The root account row is skipped; root is checked separately.
    """
    mfa_findings: List[Dict] = []
    cred_findings: List[Dict] = []

    for row in rows:
        user = row.get('user', '')
        if user == '<root_account>':
            continue
        created = parse_report_time(row.get('user_creation_time'))

        # Console password
        if row.get('password_enabled') == 'true':
            if row.get('mfa_active') != 'true':
                mfa_findings.append(finding(
                    'HIGH',
                    f'User {user} has console access without MFA',
                    'A stolen or guessed password is enough to sign in',
                    f'Enable MFA for {user}, or remove the console password if it is not needed',
                ))

            last_used = parse_report_time(row.get('password_last_used'))
            reference = last_used or created
            if reference and (now - reference).days > unused_days:
                age = (now - reference).days
                detail = f'unused for {age} days' if last_used else f'never used ({age} days old)'
                cred_findings.append(finding(
                    'MEDIUM',
                    f'Console password for {user} {detail}',
                    f'Credentials unused for more than {unused_days} days should be disabled',
                    f'Remove the console password for {user}',
                ))

        # Access keys 1 and 2
        for n in (1, 2):
            if row.get(f'access_key_{n}_active') != 'true':
                continue
            rotated = parse_report_time(row.get(f'access_key_{n}_last_rotated'))
            last_used = parse_report_time(row.get(f'access_key_{n}_last_used_date'))

            if last_used is None:
                age = (now - rotated).days if rotated else 0
                if age > unused_days:
                    cred_findings.append(finding(
                        'MEDIUM',
                        f'Access key {n} for {user} never used ({age} days old)',
                        'An active key nobody uses is pure risk',
                        f'Deactivate, then delete, access key {n} for {user}',
                    ))
                else:
                    cred_findings.append(finding(
                        'LOW',
                        f'Access key {n} for {user} has never been used',
                        'The key was created recently and has not been used yet',
                        'Delete it if it is not needed',
                    ))
            elif (now - last_used).days > unused_days:
                cred_findings.append(finding(
                    'MEDIUM',
                    f'Access key {n} for {user} unused for {(now - last_used).days} days',
                    f'Credentials unused for more than {unused_days} days should be disabled',
                    f'Deactivate, then delete, access key {n} for {user}',
                ))

            if rotated and (now - rotated).days > key_max_age:
                cred_findings.append(finding(
                    'MEDIUM',
                    f'Access key {n} for {user} not rotated in {(now - rotated).days} days',
                    f'Access keys should be rotated every {key_max_age} days or less',
                    'Create a new key, move workloads to it, then delete the old key '
                    '(better: replace the key with an IAM role)',
                ))

    return mfa_findings, cred_findings


# ---------------------------------------------------------------------------
# Redaction, so results can be shared safely
# ---------------------------------------------------------------------------

class Redactor:
    """
    Masks account IDs, access key IDs and IAM names. Names are replaced with
    stable aliases (user-1, role-2, ...) so the output still reads clearly.
    """

    EXAMPLE_ACCOUNT = '111122223333'
    _ACCOUNT_RE = re.compile(r'(?<!\d)\d{12}(?!\d)')
    _KEY_RE = re.compile(r'\b(AKIA|ASIA)[A-Z0-9]{16}\b')
    _ARN_RE = re.compile(
        r'(arn:aws[a-z-]*:(?:iam|sts)::)(\d{12}):'
        r'([A-Za-z-]+)/([A-Za-z0-9+=.@_/-]+)'
    )
    _ALIAS_RE = re.compile(r'^(user|role|group|policy|session)-\d+$')
    _NAME_CHARS = r'A-Za-z0-9+=,.@_-'

    def __init__(self, enabled: bool = False, keep_prefixes: Tuple[str, ...] = ()):
        self.enabled = enabled
        self.keep_prefixes = tuple(p for p in keep_prefixes if p)
        self._aliases: Dict[str, str] = {}
        self._counters: Dict[str, int] = {}

    def _kept(self, name: str) -> bool:
        return bool(self.keep_prefixes) and name.startswith(self.keep_prefixes)

    def register(self, kind: str, name: Optional[str]) -> None:
        if not self.enabled or not name or name in self._aliases or self._kept(name):
            return
        self._counters[kind] = self._counters.get(kind, 0) + 1
        self._aliases[name] = f'{kind}-{self._counters[kind]}'

    def text(self, value: str) -> str:
        if not self.enabled:
            return value
        for name in sorted(self._aliases, key=len, reverse=True):
            value = re.sub(
                rf'(?<![{self._NAME_CHARS}]){re.escape(name)}(?![{self._NAME_CHARS}])',
                self._aliases[name], value)
        value = self._KEY_RE.sub(lambda m: m.group(1) + 'XXXXXXXXEXAMPLE', value)
        value = self._ARN_RE.sub(self._mask_arn, value)
        return self._ACCOUNT_RE.sub(self.EXAMPLE_ACCOUNT, value)

    def _mask_arn(self, match: 're.Match') -> str:
        prefix, _, kind, rest = match.groups()
        parts = rest.split('/')
        safe = [p if self._ALIAS_RE.match(p) or p == 'aws-service-role' or self._kept(p)
                else 'redacted' for p in parts]
        return f'{prefix}{self.EXAMPLE_ACCOUNT}:{kind}/{"/".join(safe)}'

    def deep(self, obj: Any) -> Any:
        if not self.enabled:
            return obj
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.deep(v) for v in obj]
        if isinstance(obj, dict):
            return {k: self.deep(v) for k, v in obj.items()}
        return obj


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class IAMSecurityAnalyzer:
    """Analyzes an AWS account's IAM configuration for security issues."""

    def __init__(self, profile_name: Optional[str] = None, region: str = 'us-east-1',
                 redact: bool = False, unused_days: int = 45, key_max_age: int = 90,
                 iam_client: Any = None, sts_client: Any = None,
                 keep_prefixes: Tuple[str, ...] = ()):
        if iam_client is None or sts_client is None:
            import boto3
            session = boto3.Session(profile_name=profile_name, region_name=region)
            iam_client = iam_client or session.client('iam')
            sts_client = sts_client or session.client('sts')
        self.iam = iam_client
        self.sts = sts_client
        self.redactor = Redactor(redact, keep_prefixes)
        self.unused_days = unused_days
        self.key_max_age = key_max_age
        self._details: Optional[Dict[str, Any]] = None
        self._credential_findings: Optional[Tuple[List[Dict], List[Dict]]] = None
        self.credential_report_time: Optional[str] = None

    # -- data loading -------------------------------------------------------

    def get_account_info(self) -> Dict:
        try:
            identity = self.sts.get_caller_identity()
            arn = identity['Arn']
            parts = arn.split(':', 5)[-1].split('/')
            if parts[0] == 'user':
                self.redactor.register('user', parts[-1])
            elif parts[0] == 'assumed-role' and len(parts) >= 3:
                self.redactor.register('role', parts[1])
                self.redactor.register('session', parts[2])
            return {
                'account_id': identity['Account'],
                'user_arn': arn,
                'user_id': identity['UserId'],
            }
        except Exception as e:
            return {'error': str(e)}

    def load_authorization_details(self) -> Dict[str, Any]:
        """
        One paginated call (GetAccountAuthorizationDetails) returns every user,
        group, role and policy, instead of several calls per principal.
        """
        if self._details is not None:
            return self._details

        details: Dict[str, Any] = {
            'users': [], 'groups': {}, 'roles': [], 'managed': {}, 'local_policies': [],
        }
        paginator = self.iam.get_paginator('get_account_authorization_details')
        for page in paginator.paginate():
            details['users'].extend(page.get('UserDetailList', []))
            for group in page.get('GroupDetailList', []):
                details['groups'][group['GroupName']] = group
            details['roles'].extend(page.get('RoleDetailList', []))
            for policy in page.get('Policies', []):
                doc = next((v.get('Document') for v in policy.get('PolicyVersionList', [])
                            if v.get('IsDefaultVersion')), None)
                details['managed'][policy['Arn']] = doc
                if '::aws:policy/' not in policy['Arn']:
                    details['local_policies'].append(
                        {'name': policy['PolicyName'], 'arn': policy['Arn'], 'document': doc})

        for user in details['users']:
            self.redactor.register('user', user['UserName'])
        for name in details['groups']:
            self.redactor.register('group', name)
        for role in details['roles']:
            self.redactor.register('role', role['RoleName'])
        for policy in details['local_policies']:
            self.redactor.register('policy', policy['name'])
        for principal in details['users'] + list(details['groups'].values()) + details['roles']:
            for key in ('UserPolicyList', 'GroupPolicyList', 'RolePolicyList'):
                for inline in principal.get(key, []):
                    self.redactor.register('policy', inline['PolicyName'])

        self._details = details
        return details

    def _managed_doc(self, arn: str) -> Any:
        details = self.load_authorization_details()
        if details['managed'].get(arn) is None:
            policy = self.iam.get_policy(PolicyArn=arn)['Policy']
            version = self.iam.get_policy_version(
                PolicyArn=arn, VersionId=policy['DefaultVersionId'])
            details['managed'][arn] = version['PolicyVersion']['Document']
        return details['managed'][arn]

    def _attached_statements(self, entity: Dict, inline_key: str) -> List[Dict]:
        statements: List[Dict] = []
        for inline in entity.get(inline_key, []):
            statements += statements_of(inline.get('PolicyDocument'))
        for attached in entity.get('AttachedManagedPolicies', []):
            statements += statements_of(self._managed_doc(attached['PolicyArn']))
        return statements

    def user_statements(self, user: Dict) -> List[Dict]:
        """Every policy statement that applies to a user, including via groups."""
        groups = self.load_authorization_details()['groups']
        statements = self._attached_statements(user, 'UserPolicyList')
        for group_name in user.get('GroupList', []):
            group = groups.get(group_name)
            if group:
                statements += self._attached_statements(group, 'GroupPolicyList')
        return statements

    def role_statements(self, role: Dict) -> List[Dict]:
        return self._attached_statements(role, 'RolePolicyList')

    def _scannable_roles(self) -> List[Dict]:
        return [r for r in self.load_authorization_details()['roles']
                if not r.get('Path', '/').startswith('/aws-service-role/')]

    def _get_credential_findings(self) -> Tuple[List[Dict], List[Dict]]:
        if self._credential_findings is None:
            deadline = time.time() + 60
            while self.iam.generate_credential_report()['State'] != 'COMPLETE':
                if time.time() > deadline:
                    raise TimeoutError('Credential report was not ready after 60 seconds')
                time.sleep(2)
            report = self.iam.get_credential_report()
            generated = report.get('GeneratedTime')
            if isinstance(generated, datetime):
                self.credential_report_time = generated.astimezone(timezone.utc).isoformat(
                    timespec='seconds')
            content = report['Content']
            if isinstance(content, bytes):
                content = content.decode('utf-8')
            rows = list(csv.DictReader(io.StringIO(content)))
            self._credential_findings = analyze_credential_report(
                rows, datetime.now(timezone.utc), self.unused_days, self.key_max_age)
        return self._credential_findings

    # -- checks -------------------------------------------------------------

    def check_root_account(self) -> Dict:
        """Root access keys (CIS 1.4) and root MFA (CIS 1.5)."""
        findings = []
        try:
            summary = self.iam.get_account_summary()['SummaryMap']
            if summary.get('AccountAccessKeysPresent', 0) > 0:
                findings.append(finding(
                    'CRITICAL',
                    'Root account has access keys',
                    'Root keys cannot be limited by IAM policies; a leak means full account takeover',
                    'Sign in as root, delete the access keys, and use IAM roles for automation',
                ))
            if summary.get('AccountMFAEnabled', 0) == 0:
                findings.append(finding(
                    'CRITICAL',
                    'Root account does not have MFA enabled',
                    'Anyone with the root password controls the whole account',
                    'Enable MFA on the root user (a hardware key or passkey is best)',
                ))
        except Exception as e:
            findings.append({'error': str(e)})
        return {'check': 'root_account', 'findings': findings}

    def check_mfa_enabled(self) -> Dict:
        try:
            findings = list(self._get_credential_findings()[0])
        except Exception as e:
            findings = [{'error': f'Credential report failed: {e}'}]
        return {'check': 'mfa_enabled', 'findings': findings}

    def check_unused_credentials(self) -> Dict:
        try:
            findings = list(self._get_credential_findings()[1])
        except Exception as e:
            findings = [{'error': f'Credential report failed: {e}'}]
        return {'check': 'unused_credentials', 'findings': findings}

    def check_admin_principals(self) -> Dict:
        """Users and roles with full administrator access."""
        findings = []
        try:
            for user in self.load_authorization_details()['users']:
                if has_full_admin(self.user_statements(user)):
                    findings.append(finding(
                        'HIGH',
                        f'User {user["UserName"]} has full administrator access',
                        'Long-term user credentials with *:* are a high-value target',
                        'Confirm this is needed; prefer short-lived admin roles '
                        '(IAM Identity Center) and require MFA',
                        principal=user['UserName'], principal_type='user',
                    ))
            for role in self._scannable_roles():
                if has_full_admin(self.role_statements(role)):
                    trusted = trusted_principals(role.get('AssumeRolePolicyDocument'))
                    findings.append(finding(
                        'MEDIUM',
                        f'Role {role["RoleName"]} has full administrator access',
                        'Trusted by: ' + (', '.join(trusted) or 'nobody'),
                        'Check who can assume this role and scope it down if possible',
                        principal=role['RoleName'], principal_type='role',
                    ))
        except Exception as e:
            findings.append({'error': str(e)})
        return {'check': 'admin_principals', 'findings': findings}

    def check_privilege_escalation(self) -> Dict:
        """Principals (not already admin) that can make themselves admin."""
        findings = []
        try:
            principals = [('user', u['UserName'], self.user_statements(u), u)
                          for u in self.load_authorization_details()['users']]
            principals += [('role', r['RoleName'], self.role_statements(r), r)
                           for r in self._scannable_roles()]

            for kind, name, statements, entity in principals:
                if has_full_admin(statements):
                    continue  # already admin; reported by check_admin_principals
                paths = detect_escalation_paths(statements)
                if not paths:
                    continue

                severity = max((p['severity'] for _, p in paths), key=SEVERITY_ORDER.get)
                notes = []
                if kind == 'role':
                    trusted = trusted_principals(entity.get('AssumeRolePolicyDocument'))
                    notes.append('Trusted by: ' + (', '.join(trusted) or 'nobody'))
                if entity.get('PermissionsBoundary'):
                    notes.append('Has a permissions boundary (not evaluated; may block some paths)')

                findings.append(finding(
                    severity,
                    f'{len(paths)} privilege escalation path(s) for {kind} {name}',
                    'Paths: ' + ', '.join(n for n, _ in paths),
                    'Remove these permissions, or scope them to specific resources '
                    '(for iam:PassRole, use the iam:PassedToService condition)',
                    principal=name, principal_type=kind, notes=notes,
                    paths=[{'name': n, 'severity': p['severity'],
                            'actions': p['actions'], 'how': p['how']} for n, p in paths],
                ))
        except Exception as e:
            findings.append({'error': str(e)})
        return {'check': 'privilege_escalation', 'findings': findings}

    def check_overly_permissive_policies(self) -> Dict:
        """Customer-managed and inline policies with risky wildcards."""
        findings = []
        try:
            details = self.load_authorization_details()
            policies = [(p['name'], 'customer-managed', p['document'])
                        for p in details['local_policies']]
            for kind, entities, key in (('user', details['users'], 'UserPolicyList'),
                                        ('group', list(details['groups'].values()), 'GroupPolicyList'),
                                        ('role', self._scannable_roles(), 'RolePolicyList')):
                name_key = {'user': 'UserName', 'group': 'GroupName', 'role': 'RoleName'}[kind]
                for entity in entities:
                    for inline in entity.get(key, []):
                        policies.append((inline['PolicyName'],
                                         f'inline on {kind} {entity[name_key]}',
                                         inline.get('PolicyDocument')))

            for name, where, doc in policies:
                severity, issues = policy_wildcard_issues(statements_of(doc))
                if severity:
                    findings.append(finding(
                        severity,
                        f'Policy {name} ({where}) is overly permissive',
                        '; '.join(issues),
                        'Replace wildcards with the specific actions and resource ARNs needed '
                        '(IAM Access Analyzer can generate a policy from CloudTrail activity)',
                    ))
        except Exception as e:
            findings.append({'error': str(e)})
        return {'check': 'overly_permissive_policies', 'findings': findings}

    # -- orchestration and output ------------------------------------------

    def run_all_checks(self) -> Dict:
        print('🔍 Starting IAM Security Analysis...\n')

        results: Dict[str, Any] = {
            'account_info': self.get_account_info(),
            'timestamp': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'redacted': self.redactor.enabled,
            'checks': [],
        }

        try:
            self.load_authorization_details()
        except Exception:
            pass  # each check reports the error itself

        checks = [
            ('Root Account Security', self.check_root_account),
            ('MFA Configuration', self.check_mfa_enabled),
            ('Unused and Stale Credentials', self.check_unused_credentials),
            ('Admin Principals', self.check_admin_principals),
            ('Privilege Escalation Paths', self.check_privilege_escalation),
            ('Overly Permissive Policies', self.check_overly_permissive_policies),
        ]
        for check_name, check_func in checks:
            print(f'Running: {check_name}...')
            results['checks'].append(check_func())

        # IAM reuses a credential report for up to 4 hours, so MFA and
        # credential-age findings can lag behind recent changes.
        results['credential_report_generated'] = self.credential_report_time
        return self.redactor.deep(results)

    @staticmethod
    def severity_counts(results: Dict) -> Dict[str, int]:
        counts = {s: 0 for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')}
        for check in results['checks']:
            for f in check.get('findings', []):
                if 'severity' in f:
                    counts[f['severity']] += 1
        return counts

    def print_results(self, results: Dict) -> None:
        print('\n' + '=' * 70)
        print('IAM SECURITY ANALYSIS RESULTS')
        print('=' * 70)

        info = results['account_info']
        print(f"\n📋 Account: {info.get('account_id', 'Unknown')}")
        print(f"👤 Caller: {info.get('user_arn', info.get('error', 'Unknown'))}")
        print(f"⏰ Scan Time: {results['timestamp']}")
        if results.get('redacted'):
            print('🕶️  Redacted: identifiers are masked')
        if results.get('credential_report_generated'):
            print(f"🗂️  Credential report: {results['credential_report_generated']} "
                  '(AWS reuses it for up to 4 hours)')

        counts = self.severity_counts(results)
        print(f'\n📊 Total Findings: {sum(counts.values())}')
        print(f"   🔴 Critical: {counts['CRITICAL']}")
        print(f"   🟠 High: {counts['HIGH']}")
        print(f"   🟡 Medium: {counts['MEDIUM']}")
        print(f"   🟢 Low: {counts['LOW']}")

        for check in results['checks']:
            findings = check.get('findings', [])
            if not findings:
                continue
            print(f"\n{'─' * 70}")
            print(f"🔎 {check['check'].upper().replace('_', ' ')}")
            print('─' * 70)

            for i, f in enumerate(findings, 1):
                if 'error' in f:
                    print(f"\n❌ Error: {f['error']}")
                    continue
                print(f"\n{SEVERITY_ICONS.get(f['severity'], '⚪')} Finding #{i} [{f['severity']}]")
                print(f"   Issue: {f['issue']}")
                if f.get('paths'):
                    for p in f['paths']:
                        print(f"     • {p['name']} [{p['severity']}]: {', '.join(p['actions'])}")
                        print(f"       → {p['how']}")
                    if f.get('notes'):
                        print(f"   Notes: {'; '.join(f['notes'])}")
                else:
                    print(f"   Description: {f['description']}")
                print(f"   Remediation: {f['remediation']}")

        print('\n' + '=' * 70)
        print('Scan Complete!')
        print('=' * 70 + '\n')


def highest_severity(results: Dict) -> Optional[str]:
    found = [s for s, n in IAMSecurityAnalyzer.severity_counts(results).items() if n]
    return max(found, key=SEVERITY_ORDER.get) if found else None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description='AWS IAM Security Analyzer: find IAM misconfigurations and '
                    'privilege escalation paths (read-only).')
    parser.add_argument('--profile', help='AWS profile name', default=None)
    parser.add_argument('--region', help='AWS region (IAM is global)', default='us-east-1')
    parser.add_argument('--output', help='Write JSON results to this file', default=None)
    parser.add_argument('--redact', action='store_true',
                        help='Mask account IDs, ARNs, IAM names and key IDs in all output')
    parser.add_argument('--keep-names', action='append', default=[], metavar='PREFIX',
                        help='With --redact, keep IAM names starting with PREFIX readable '
                             '(for example lab-); can be repeated')
    parser.add_argument('--unused-days', type=int, default=45,
                        help='Flag credentials unused for more than N days (default: 45)')
    parser.add_argument('--key-max-age', type=int, default=90,
                        help='Flag access keys older than N days (default: 90)')
    parser.add_argument('--fail-on', choices=['critical', 'high', 'medium', 'low'],
                        help='Exit with code 2 if any finding is at or above this severity')
    args = parser.parse_args(argv)

    try:
        analyzer = IAMSecurityAnalyzer(
            profile_name=args.profile, region=args.region, redact=args.redact,
            unused_days=args.unused_days, key_max_age=args.key_max_age,
            keep_prefixes=tuple(args.keep_names))
        results = analyzer.run_all_checks()
        analyzer.print_results(results)

        if args.output:
            with open(args.output, 'w') as fh:
                json.dump(results, fh, indent=2, default=str)
            print(f'✅ Results saved to {args.output}')
            if not args.redact:
                print('⚠️  The file contains real account identifiers. '
                      'Use --redact before sharing it.')
    except Exception as e:
        print(f'\n❌ Error: {e}')
        return 1

    if args.fail_on:
        worst = highest_severity(results)
        if worst and SEVERITY_ORDER[worst] >= SEVERITY_ORDER[args.fail_on.upper()]:
            print(f'⛔ Found {worst} findings (threshold: {args.fail_on.upper()})')
            return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
