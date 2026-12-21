#!/usr/bin/env bash
# Removes every lab-privesc-* user, group and role. Safe to re-run.
set -uo pipefail
: "${AWS_PROFILE:?Set AWS_PROFILE to a sandbox account profile}"
export AWS_PAGER=""

for u in $(aws iam list-users --query "Users[?starts_with(UserName,'lab-privesc-')].UserName" --output text); do
  for g in $(aws iam list-groups-for-user --user-name "$u" --query 'Groups[].GroupName' --output text); do
    aws iam remove-user-from-group --user-name "$u" --group-name "$g"; done
  for p in $(aws iam list-user-policies --user-name "$u" --query PolicyNames --output text); do
    aws iam delete-user-policy --user-name "$u" --policy-name "$p"; done
  for a in $(aws iam list-attached-user-policies --user-name "$u" --query 'AttachedPolicies[].PolicyArn' --output text); do
    aws iam detach-user-policy --user-name "$u" --policy-arn "$a"; done
  aws iam delete-user --user-name "$u" && echo "deleted user $u"
done

for g in $(aws iam list-groups --query "Groups[?starts_with(GroupName,'lab-privesc-')].GroupName" --output text); do
  for p in $(aws iam list-group-policies --group-name "$g" --query PolicyNames --output text); do
    aws iam delete-group-policy --group-name "$g" --policy-name "$p"; done
  aws iam delete-group --group-name "$g" && echo "deleted group $g"
done

for r in $(aws iam list-roles --query "Roles[?starts_with(RoleName,'lab-privesc-')].RoleName" --output text); do
  for p in $(aws iam list-role-policies --role-name "$r" --query PolicyNames --output text); do
    aws iam delete-role-policy --role-name "$r" --policy-name "$p"; done
  for a in $(aws iam list-attached-role-policies --role-name "$r" --query 'AttachedPolicies[].PolicyArn' --output text); do
    aws iam detach-role-policy --role-name "$r" --policy-arn "$a"; done
  aws iam delete-role --role-name "$r" && echo "deleted role $r"
done

echo "Remaining lab resources (should be empty):"
aws iam list-users  --query "Users[?starts_with(UserName,'lab-privesc-')].UserName"  --output text
aws iam list-groups --query "Groups[?starts_with(GroupName,'lab-privesc-')].GroupName" --output text
aws iam list-roles  --query "Roles[?starts_with(RoleName,'lab-privesc-')].RoleName"  --output text
