#!/usr/bin/env bash
# Creates the privilege escalation lab in the account behind $AWS_PROFILE. Use a sandbox account.
# No access keys, no passwords: nothing here can be signed in to.
set -euo pipefail
: "${AWS_PROFILE:?Set AWS_PROFILE to a sandbox account profile}"
export AWS_PAGER=""
ACCT=$(aws sts get-caller-identity --query Account --output text)
TAGS='Key=purpose,Value=medium-lab'

pol() { printf '{"Version":"2012-10-17","Statement":[%s]}' "$1"; }

# 1. Direct escalation: attach a managed policy to yourself
aws iam create-user --user-name lab-privesc-dev --tags $TAGS >/dev/null
aws iam put-user-policy --user-name lab-privesc-dev --policy-name lab-privesc-attach \
  --policy-document "$(pol '{"Effect":"Allow","Action":["iam:CreatePolicy","iam:AttachUserPolicy"],"Resource":"*"}')"

# 2. PassRole + Lambda, and the admin role it can pass
aws iam create-role --role-name lab-privesc-lambda-admin --tags $TAGS \
  --assume-role-policy-document "$(pol '{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}')" >/dev/null
aws iam attach-role-policy --role-name lab-privesc-lambda-admin \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam create-user --user-name lab-privesc-passrole --tags $TAGS >/dev/null
aws iam put-user-policy --user-name lab-privesc-passrole --policy-name lab-privesc-passrole \
  --policy-document "$(pol '{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction"],"Resource":"*"}')"

# 3. Escalation inherited from a group
aws iam create-group --group-name lab-privesc-developers >/dev/null
aws iam put-group-policy --group-name lab-privesc-developers --policy-name lab-privesc-iam-put \
  --policy-document "$(pol '{"Effect":"Allow","Action":"iam:Put*","Resource":"*"}')"
aws iam create-user --user-name lab-privesc-groupie --tags $TAGS >/dev/null
aws iam add-user-to-group --user-name lab-privesc-groupie --group-name lab-privesc-developers

# 4. Service-wide wildcard
aws iam create-user --user-name lab-privesc-s3wild --tags $TAGS >/dev/null
aws iam put-user-policy --user-name lab-privesc-s3wild --policy-name lab-privesc-s3-all \
  --policy-document "$(pol '{"Effect":"Allow","Action":"s3:*","Resource":"*"}')"

# 5. A CI role that can deploy stacks as any role
aws iam create-role --role-name lab-privesc-ci-deployer --tags $TAGS \
  --assume-role-policy-document "$(pol '{"Effect":"Allow","Principal":{"Service":"codebuild.amazonaws.com"},"Action":"sts:AssumeRole"}')" >/dev/null
aws iam put-role-policy --role-name lab-privesc-ci-deployer --policy-name lab-privesc-deploy \
  --policy-document "$(pol '{"Effect":"Allow","Action":["iam:PassRole","cloudformation:CreateStack"],"Resource":"*"}')"

# 6. The FIX: PassRole scoped to one role and one service (a known false positive)
aws iam create-user --user-name lab-privesc-scoped --tags $TAGS >/dev/null
aws iam put-user-policy --user-name lab-privesc-scoped --policy-name lab-privesc-scoped-passrole \
  --policy-document "$(pol '{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::'"$ACCT"':role/lab-privesc-app-role","Condition":{"StringEquals":{"iam:PassedToService":"lambda.amazonaws.com"}}},{"Effect":"Allow","Action":["lambda:CreateFunction","lambda:InvokeFunction"],"Resource":"*"}')"

echo "Created. Lab users:"
aws iam list-users --query "Users[?starts_with(UserName,'lab-privesc-')].UserName" --output text
echo "Lab roles:"
aws iam list-roles --query "Roles[?starts_with(RoleName,'lab-privesc-')].RoleName" --output text
