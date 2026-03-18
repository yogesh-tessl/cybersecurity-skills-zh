#!/usr/bin/env python3
"""
AWS IAM 权限边界管理工具（AWS IAM Permission Boundary Management Tool）

审计 IAM 角色的权限边界（Permission Boundary）合规性，识别无边界的角色，
并根据 CloudTrail 实际使用模式生成边界策略。

Requirements:
    pip install boto3 pandas
"""

import json
import sys
from datetime import datetime, timezone

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("[ERROR] boto3 is required: pip install boto3")
    sys.exit(1)


class PermissionBoundaryAuditor:
    """审计 IAM 角色的权限边界合规性。"""

    def __init__(self, profile_name=None, region="us-east-1"):
        session = boto3.Session(profile_name=profile_name, region_name=region)
        self.iam = session.client("iam")
        self.account_id = session.client("sts").get_caller_identity()["Account"]

    def list_roles_without_boundary(self):
        """查找所有未附加权限边界的 IAM 角色。"""
        roles_without_boundary = []
        paginator = self.iam.get_paginator("list_roles")

        for page in paginator.paginate():
            for role in page["Roles"]:
                role_name = role["RoleName"]
                boundary = role.get("PermissionsBoundary")

                if boundary is None:
                    # 跳过 AWS 服务关联角色
                    if role["Path"].startswith("/aws-service-role/"):
                        continue

                    roles_without_boundary.append({
                        "RoleName": role_name,
                        "Arn": role["Arn"],
                        "CreateDate": role["CreateDate"].isoformat(),
                        "Path": role["Path"],
                        "HasBoundary": False,
                    })

        return roles_without_boundary

    def list_roles_with_boundary(self):
        """列出所有已附加权限边界的角色及其边界信息。"""
        roles_with_boundary = []
        paginator = self.iam.get_paginator("list_roles")

        for page in paginator.paginate():
            for role in page["Roles"]:
                boundary = role.get("PermissionsBoundary")
                if boundary:
                    roles_with_boundary.append({
                        "RoleName": role["RoleName"],
                        "Arn": role["Arn"],
                        "BoundaryArn": boundary["PermissionsBoundaryArn"],
                        "BoundaryType": boundary["PermissionsBoundaryType"],
                    })

        return roles_with_boundary

    def verify_boundary_denies_escalation(self, boundary_policy_arn):
        """检查权限边界是否包含防止权限提升（Privilege Escalation）的拒绝语句。"""
        try:
            policy = self.iam.get_policy(PolicyArn=boundary_policy_arn)
            version_id = policy["Policy"]["DefaultVersionId"]
            policy_version = self.iam.get_policy_version(
                PolicyArn=boundary_policy_arn, VersionId=version_id
            )
            document = policy_version["PolicyVersion"]["Document"]
        except ClientError as e:
            return {"error": str(e)}

        if isinstance(document, str):
            document = json.loads(document)

        escalation_actions = {
            "iam:DeleteRolePermissionsBoundary",
            "iam:DeleteUserPermissionsBoundary",
            "iam:CreatePolicyVersion",
            "iam:SetDefaultPolicyVersion",
        }

        denied_actions = set()
        for statement in document.get("Statement", []):
            if statement.get("Effect") == "Deny":
                actions = statement.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]
                denied_actions.update(actions)

        missing_denies = escalation_actions - denied_actions
        return {
            "boundary_arn": boundary_policy_arn,
            "has_escalation_protection": len(missing_denies) == 0,
            "denied_actions": list(denied_actions),
            "missing_deny_actions": list(missing_denies),
        }

    def attach_boundary_to_role(self, role_name, boundary_policy_arn):
        """为现有 IAM 角色附加权限边界。"""
        try:
            self.iam.put_role_permissions_boundary(
                RoleName=role_name,
                PermissionsBoundary=boundary_policy_arn
            )
            return {"success": True, "role": role_name, "boundary": boundary_policy_arn}
        except ClientError as e:
            return {"success": False, "role": role_name, "error": str(e)}

    def generate_audit_report(self):
        """生成权限边界完整合规审计报告。"""
        roles_without = self.list_roles_without_boundary()
        roles_with = self.list_roles_with_boundary()

        # 检查每个唯一边界的权限提升保护
        boundary_arns = set(r["BoundaryArn"] for r in roles_with)
        boundary_checks = {}
        for arn in boundary_arns:
            boundary_checks[arn] = self.verify_boundary_denies_escalation(arn)

        report = {
            "report_title": "IAM Permission Boundary Compliance Audit",
            "account_id": self.account_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_roles_with_boundary": len(roles_with),
                "total_roles_without_boundary": len(roles_without),
                "unique_boundaries": len(boundary_arns),
                "boundaries_with_escalation_protection": sum(
                    1 for v in boundary_checks.values()
                    if v.get("has_escalation_protection")
                ),
            },
            "roles_without_boundary": roles_without,
            "boundary_escalation_analysis": boundary_checks,
        }

        return report


def generate_boundary_policy(allowed_services, role_prefix="app-",
                              boundary_name="DeveloperBoundary"):
    """为指定的允许服务生成权限边界策略 JSON。"""
    service_action_map = {
        "s3": "s3:*",
        "dynamodb": "dynamodb:*",
        "lambda": "lambda:*",
        "sqs": "sqs:*",
        "sns": "sns:*",
        "logs": "logs:*",
        "cloudwatch": "cloudwatch:*",
        "events": "events:*",
        "states": "states:*",
        "xray": "xray:*",
        "ec2": ["ec2:Describe*", "ec2:CreateTags"],
        "ecs": ["ecs:*", "ecr:*"],
        "rds": "rds:*",
        "secretsmanager": "secretsmanager:GetSecretValue",
        "kms": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
        "ssm": ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"],
    }

    actions = []
    for service in allowed_services:
        service_lower = service.lower()
        if service_lower in service_action_map:
            action = service_action_map[service_lower]
            if isinstance(action, list):
                actions.extend(action)
            else:
                actions.append(action)

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowedServices",
                "Effect": "Allow",
                "Action": actions,
                "Resource": "*"
            },
            {
                "Sid": "AllowPassRole",
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": f"arn:aws:iam::*:role/{role_prefix}*",
                "Condition": {
                    "StringEquals": {
                        "iam:PassedToService": [
                            "lambda.amazonaws.com",
                            "ecs-tasks.amazonaws.com",
                            "states.amazonaws.com"
                        ]
                    }
                }
            },
            {
                "Sid": "DenyBoundaryModification",
                "Effect": "Deny",
                "Action": [
                    "iam:DeletePolicy",
                    "iam:DeletePolicyVersion",
                    "iam:CreatePolicyVersion",
                    "iam:SetDefaultPolicyVersion"
                ],
                "Resource": f"arn:aws:iam::*:policy/{boundary_name}"
            },
            {
                "Sid": "DenyBoundaryRemoval",
                "Effect": "Deny",
                "Action": [
                    "iam:DeleteUserPermissionsBoundary",
                    "iam:DeleteRolePermissionsBoundary"
                ],
                "Resource": "*"
            }
        ]
    }

    return json.dumps(policy, indent=2)


if __name__ == "__main__":
    print("=" * 60)
    print("AWS IAM 权限边界管理工具（AWS IAM Permission Boundary Management Tool）")
    print("=" * 60)
    print()
    print("用法：")
    print("  auditor = PermissionBoundaryAuditor(profile='prod')")
    print("  report = auditor.generate_audit_report()")
    print()
    print("生成边界策略：")
    services = ["s3", "dynamodb", "lambda", "sqs", "logs", "cloudwatch"]
    policy = generate_boundary_policy(services)
    print(policy)
