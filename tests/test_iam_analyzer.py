"""
Unit tests for the IAM Security Analyzer. No AWS account or credentials are
needed: AWS calls go to small in-memory fakes.

Run with:  python3 -m pytest -q
"""

import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import iam_analyzer as ia  # noqa: E402

ADMIN_DOC = {'Version': '2012-10-17',
             'Statement': [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}]}


def allow(actions, resource='*', **extra):
    return dict({'Effect': 'Allow', 'Action': actions, 'Resource': resource}, **extra)


# ---------------------------------------------------------------------------
# Action matching
# ---------------------------------------------------------------------------

def test_wildcards_and_case_are_handled():
    assert ia.action_matches('iam:Put*', 'iam:PutUserPolicy')
    assert ia.action_matches('IAM:putuserpolicy', 'iam:PutUserPolicy')
    assert ia.action_matches('*', 'lambda:CreateFunction')
    assert ia.action_matches('iam:*', 'iam:PassRole')
    assert not ia.action_matches('iam:Get*', 'iam:PutUserPolicy')
    assert not ia.action_matches('iam:PassRole', 'iam:PassRoles')


def test_not_action_grants_everything_else():
    # Shape of the AWS-managed PowerUserAccess policy
    statements = [{'Effect': 'Allow', 'NotAction': ['iam:*', 'organizations:*'],
                   'Resource': '*'}]
    assert ia.is_action_allowed('lambda:CreateFunction', statements)
    assert not ia.is_action_allowed('iam:PassRole', statements)


def test_unconditional_deny_wins_but_conditional_deny_is_ignored():
    statements = [allow('iam:*'), {'Effect': 'Deny', 'Action': 'iam:PutUserPolicy',
                                   'Resource': '*'}]
    assert not ia.is_action_allowed('iam:PutUserPolicy', statements)
    assert ia.is_action_allowed('iam:AttachUserPolicy', statements)

    conditional = [allow('iam:*'), {'Effect': 'Deny', 'Action': 'iam:*', 'Resource': '*',
                                    'Condition': {'Bool': {'aws:MultiFactorAuthPresent': 'false'}}}]
    assert ia.is_action_allowed('iam:PutUserPolicy', conditional)


# ---------------------------------------------------------------------------
# Escalation paths and admin detection
# ---------------------------------------------------------------------------

def test_wildcard_action_finds_put_policy_paths():
    names = {n for n, _ in ia.detect_escalation_paths([allow('iam:Put*')])}
    assert {'put_user_policy', 'put_group_policy', 'put_role_policy'} <= names
    assert 'attach_user_policy' not in names


def test_pass_role_lambda_needs_all_three_actions():
    partial = [allow(['iam:PassRole', 'lambda:CreateFunction'])]
    assert 'pass_role_lambda' not in {n for n, _ in ia.detect_escalation_paths(partial)}

    full = [allow(['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'])]
    assert 'pass_role_lambda' in {n for n, _ in ia.detect_escalation_paths(full)}


def test_read_only_permissions_have_no_paths():
    assert ia.detect_escalation_paths([allow(['iam:Get*', 'iam:List*', 's3:Get*'])]) == []


def test_full_admin_detection():
    assert ia.has_full_admin(ia.statements_of(ADMIN_DOC))
    assert not ia.has_full_admin([allow('*', Condition={'Bool': {'aws:SecureTransport': 'true'}})])
    assert not ia.has_full_admin([allow('*'), {'Effect': 'Deny', 'Action': 'iam:*',
                                               'Resource': '*'}])
    assert not ia.has_full_admin([allow('s3:*')])


def test_url_encoded_policy_documents_are_parsed():
    encoded = '%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%7D%7D'
    assert ia.statements_of(encoded) == [{'Effect': 'Allow', 'Action': '*'}]


# ---------------------------------------------------------------------------
# Wildcard policy check
# ---------------------------------------------------------------------------

def test_policy_wildcard_issues():
    assert ia.policy_wildcard_issues(ia.statements_of(ADMIN_DOC))[0] == 'HIGH'
    assert ia.policy_wildcard_issues([allow('s3:*')])[0] == 'MEDIUM'
    assert ia.policy_wildcard_issues([{'Effect': 'Allow', 'NotAction': 'iam:*',
                                       'Resource': '*'}])[0] == 'MEDIUM'
    # Partial wildcards like s3:Get* are normal and not flagged
    assert ia.policy_wildcard_issues([allow('s3:Get*')]) == (None, [])
    # Deny statements are never "overly permissive"
    assert ia.policy_wildcard_issues([{'Effect': 'Deny', 'Action': '*',
                                       'Resource': '*'}]) == (None, [])


# ---------------------------------------------------------------------------
# Credential report
# ---------------------------------------------------------------------------

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def report_row(user, **fields):
    row = {'user': user, 'user_creation_time': '2025-01-01T00:00:00+00:00',
           'password_enabled': 'false', 'password_last_used': 'N/A', 'mfa_active': 'false',
           'access_key_1_active': 'false', 'access_key_1_last_rotated': 'N/A',
           'access_key_1_last_used_date': 'N/A', 'access_key_2_active': 'false',
           'access_key_2_last_rotated': 'N/A', 'access_key_2_last_used_date': 'N/A'}
    row.update(fields)
    return row


def test_credential_report_findings():
    rows = [
        report_row('<root_account>', password_enabled='not_supported', mfa_active='false'),
        report_row('console-no-mfa', password_enabled='true',
                   password_last_used='2026-11-30T00:00:00+00:00'),
        report_row('stale-key', access_key_1_active='true',
                   access_key_1_last_rotated='2026-10-01T00:00:00+00:00',
                   access_key_1_last_used_date='2026-08-01T00:00:00+00:00'),
        report_row('old-key', access_key_1_active='true',
                   access_key_1_last_rotated='2026-01-01T00:00:00+00:00',
                   access_key_1_last_used_date='2026-11-30T00:00:00+00:00'),
        report_row('new-key', access_key_2_active='true',
                   access_key_2_last_rotated='2026-11-25T00:00:00+00:00'),
        report_row('inactive-key', access_key_1_active='false',
                   access_key_1_last_rotated='2020-01-01T00:00:00+00:00'),
    ]
    mfa, creds = ia.analyze_credential_report(rows, NOW, unused_days=45, key_max_age=90)

    assert [f['issue'] for f in mfa] == ['User console-no-mfa has console access without MFA']
    issues = {f['issue']: f['severity'] for f in creds}
    assert issues == {
        'Access key 1 for stale-key unused for 122 days': 'MEDIUM',
        'Access key 1 for old-key not rotated in 334 days': 'MEDIUM',
        'Access key 2 for new-key has never been used': 'LOW',
    }


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def test_redactor_masks_identifiers_consistently():
    r = ia.Redactor(enabled=True)
    r.register('user', 'admin')
    r.register('user', 'superadmin')
    r.register('role', 'DeployRole')

    text = r.text('User superadmin and admin; arn:aws:iam::123456789012:role/DeployRole; '
                  'key AKIAIOSFODNN7EXAMPLE; arn:aws:iam::210987654321:user/someone-else')
    assert 'user-2 and user-1' in text  # no partial replacement of "admin" in "superadmin"
    assert 'arn:aws:iam::111122223333:role/role-1' in text
    assert 'AKIAXXXXXXXXEXAMPLE' in text
    assert 'arn:aws:iam::111122223333:user/redacted' in text
    for secret in ('123456789012', '210987654321', 'AKIAIOSFODNN7EXAMPLE',
                   'superadmin', 'DeployRole', 'someone-else'):
        assert secret not in text


def test_redactor_keep_prefixes_stay_readable():
    r = ia.Redactor(enabled=True, keep_prefixes=('lab-',))
    r.register('user', 'lab-dev')
    r.register('user', 'real-admin')
    text = r.text('lab-dev real-admin arn:aws:iam::123456789012:user/lab-dev')
    assert text == 'lab-dev user-1 arn:aws:iam::111122223333:user/lab-dev'


def test_redactor_disabled_changes_nothing():
    r = ia.Redactor(enabled=False)
    r.register('user', 'alice')
    assert r.text('alice 123456789012') == 'alice 123456789012'


# ---------------------------------------------------------------------------
# End to end with fake AWS clients
# ---------------------------------------------------------------------------

class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self):
        return iter(self.pages)


class FakeIAM:
    def __init__(self, pages, summary, report_rows):
        self.pages = pages
        self.summary = summary
        header = list(report_rows[0].keys())
        lines = [','.join(header)] + [','.join(row[h] for h in header) for row in report_rows]
        self.report = '\n'.join(lines).encode()

    def get_paginator(self, name):
        assert name == 'get_account_authorization_details'
        return FakePaginator(self.pages)

    def get_account_summary(self):
        return {'SummaryMap': self.summary}

    def generate_credential_report(self):
        return {'State': 'COMPLETE'}

    def get_credential_report(self):
        return {'Content': self.report,
                'GeneratedTime': datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc)}


class FakeSTS:
    def get_caller_identity(self):
        return {'Account': '123456789012', 'UserId': 'AIDAEXAMPLE',
                'Arn': 'arn:aws:iam::123456789012:user/alice-admin'}


ADMIN_ARN = 'arn:aws:iam::aws:policy/AdministratorAccess'

# Two pages, to prove results are combined across pagination
PAGES = [
    {
        'UserDetailList': [
            {'UserName': 'alice-admin', 'GroupList': [],
             'AttachedManagedPolicies': [{'PolicyName': 'AdministratorAccess',
                                          'PolicyArn': ADMIN_ARN}]},
            {'UserName': 'bob-dev', 'GroupList': ['developers'],
             'UserPolicyList': [{'PolicyName': 'bob-s3',
                                 'PolicyDocument': {'Statement': [allow('s3:*')]}}]},
        ],
        'GroupDetailList': [],
        'RoleDetailList': [],
        'Policies': [{'PolicyName': 'AdministratorAccess', 'Arn': ADMIN_ARN,
                      'PolicyVersionList': [{'IsDefaultVersion': True, 'Document': ADMIN_DOC}]}],
    },
    {
        'UserDetailList': [],
        'GroupDetailList': [
            {'GroupName': 'developers',
             'GroupPolicyList': [{'PolicyName': 'dev-iam',
                                  'PolicyDocument': {'Statement': [allow('iam:Attach*')]}}]},
        ],
        'RoleDetailList': [
            {'RoleName': 'AWSServiceRoleForSupport', 'Path': '/aws-service-role/support/',
             'AttachedManagedPolicies': [{'PolicyName': 'AdministratorAccess',
                                          'PolicyArn': ADMIN_ARN}]},
            {'RoleName': 'ci-deployer', 'Path': '/',
             'AssumeRolePolicyDocument': {'Statement': [
                 {'Effect': 'Allow', 'Principal': {'AWS': 'arn:aws:iam::123456789012:root'},
                  'Action': 'sts:AssumeRole'}]},
             'RolePolicyList': [{'PolicyName': 'deploy', 'PolicyDocument': {'Statement': [
                 allow(['iam:PassRole', 'cloudformation:CreateStack'])]}}]},
        ],
        'Policies': [],
    },
]

REPORT = [
    report_row('<root_account>', password_enabled='not_supported'),
    report_row('alice-admin', password_enabled='true', mfa_active='true',
               password_last_used='2026-12-01T00:00:00+00:00'),
    report_row('bob-dev'),
]


def run_fake(redact):
    iam = FakeIAM(PAGES, {'AccountAccessKeysPresent': 1, 'AccountMFAEnabled': 1}, REPORT)
    analyzer = ia.IAMSecurityAnalyzer(redact=redact, iam_client=iam, sts_client=FakeSTS())
    results = analyzer.run_all_checks()
    return {c['check']: c['findings'] for c in results['checks']}, results


def test_end_to_end_findings():
    checks, results = run_fake(redact=False)

    assert [f['issue'] for f in checks['root_account']] == ['Root account has access keys']

    admin_issues = [f['issue'] for f in checks['admin_principals']]
    assert admin_issues == ['User alice-admin has full administrator access']  # service role skipped

    escalation = {f['principal']: f for f in checks['privilege_escalation']}
    assert set(escalation) == {'bob-dev', 'ci-deployer'}  # admin user not double-reported
    # bob-dev gets iam:Attach* only through the "developers" group
    bob_paths = {p['name'] for p in escalation['bob-dev']['paths']}
    assert {'attach_user_policy', 'attach_group_policy', 'attach_role_policy'} == bob_paths
    assert escalation['bob-dev']['severity'] == 'CRITICAL'
    assert escalation['ci-deployer']['severity'] == 'HIGH'
    assert 'Trusted by: arn:aws:iam::123456789012:root' in escalation['ci-deployer']['notes']

    permissive = [f['issue'] for f in checks['overly_permissive_policies']]
    assert 'Policy bob-s3 (inline on user bob-dev) is overly permissive' in permissive

    assert ia.highest_severity(results) == 'CRITICAL'
    assert results['credential_report_generated'] == '2026-12-01T09:30:00+00:00'


def test_end_to_end_redaction_leaks_nothing():
    _, results = run_fake(redact=True)
    dumped = json.dumps(results)
    for secret in ('123456789012', 'alice-admin', 'bob-dev', 'ci-deployer',
                   'developers', 'bob-s3', 'dev-iam'):
        assert secret not in dumped, secret
    assert '111122223333' in dumped
    assert 'AdministratorAccess' in dumped  # public AWS-managed names are kept
