#!/usr/bin/env python3
"""使用 boto3 策略分析检测 AWS IAM 权限提升路径。"""

import json
import argparse
from datetime import datetime
from collections import defaultdict

try:
    import boto3
    HAS_BOTO3 = True
except ImportError:
    HAS_BOTO3 = False

ESCALATION_COMBOS = [
    {"name": "CreatePolicyVersion", "permissions": ["iam:CreatePolicyVersion"],
     "description": "创建具有提升权限的新策略版本", "severity": "critical"},
    {"name": "SetDefaultPolicyVersion", "permissions": ["iam:SetDefaultPolicyVersion"],
     "description": "将之前创建的宽松策略版本设置为默认", "severity": "critical"},
    {"name": "PassRole+Lambda", "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
     "description": "将特权角色传递给 Lambda 并调用它", "severity": "critical"},
    {"name": "PassRole+EC2", "permissions": ["iam:PassRole", "ec2:RunInstances"],
     "description": "启动带有特权实例配置文件的 EC2", "severity": "critical"},
    {"name": "PassRole+CloudFormation", "permissions": ["iam:PassRole", "cloudformation:CreateStack"],
     "description": "使用特权角色部署 CloudFormation 栈", "severity": "high"},
    {"name": "AttachUserPolicy", "permissions": ["iam:AttachUserPolicy"],
     "description": "将 AdministratorAccess 附加到自身用户", "severity": "critical"},
    {"name": "AttachGroupPolicy", "permissions": ["iam:AttachGroupPolicy"],
     "description": "将 AdministratorAccess 附加到自身组", "severity": "critical"},
    {"name": "AttachRolePolicy", "permissions": ["iam:AttachRolePolicy"],
     "description": "将提升策略附加到可假设角色", "severity": "high"},
    {"name": "PutUserPolicy", "permissions": ["iam:PutUserPolicy"],
     "description": "为自身用户添加内联策略", "severity": "critical"},
    {"name": "PutGroupPolicy", "permissions": ["iam:PutGroupPolicy"],
     "description": "为自身组添加内联策略", "severity": "high"},
    {"name": "AssumeRole", "permissions": ["sts:AssumeRole"],
     "description": "假设具有更高权限的角色", "severity": "medium"},
    {"name": "PassRole+SageMaker", "permissions": ["iam:PassRole", "sagemaker:CreateNotebookInstance"],
     "description": "创建带特权角色的 SageMaker 笔记本实例", "severity": "high"},
    {"name": "UpdateAssumeRolePolicy", "permissions": ["iam:UpdateAssumeRolePolicy"],
     "description": "修改信任策略以假设特权角色", "severity": "critical"},
    {"name": "PassRole+SSM", "permissions": ["iam:PassRole", "ssm:SendCommand"],
     "description": "通过 SSM 使用特权角色在 EC2 上执行命令", "severity": "critical"},
]


def get_account_authorization(profile=None):
    """通过 boto3 下载完整的 IAM 授权详情。"""
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    iam = session.client("iam")
    paginator = iam.get_paginator("get_account_authorization_details")
    details = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    for page in paginator.paginate():
        details["UserDetailList"].extend(page.get("UserDetailList", []))
        details["GroupDetailList"].extend(page.get("GroupDetailList", []))
        details["RoleDetailList"].extend(page.get("RoleDetailList", []))
        details["Policies"].extend(page.get("Policies", []))
    return details


def extract_policy_actions(policy_document):
    """从策略文档中提取所有操作。"""
    actions = set()
    if isinstance(policy_document, str):
        policy_document = json.loads(policy_document)
    for statement in policy_document.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue
        stmt_actions = statement.get("Action", [])
        if isinstance(stmt_actions, str):
            stmt_actions = [stmt_actions]
        for action in stmt_actions:
            actions.add(action.lower())
        resource = statement.get("Resource", "")
        if resource == "*" or (isinstance(resource, list) and "*" in resource):
            actions.add("__wildcard_resource__")
    return actions


def check_escalation_paths(actions):
    """检查一组操作是否包含已知的权限提升组合。"""
    findings = []
    has_wildcard = "iam:*" in actions or "*" in actions
    for combo in ESCALATION_COMBOS:
        required = {p.lower() for p in combo["permissions"]}
        if has_wildcard or required.issubset(actions):
            findings.append({
                "escalation_path": combo["name"],
                "required_permissions": combo["permissions"],
                "description": combo["description"],
                "severity": combo["severity"],
            })
    return findings


def analyze_wildcard_policies(actions):
    """标记危险的通配符操作模式。"""
    dangerous_wildcards = []
    wildcard_patterns = [a for a in actions if a.endswith(":*") or a == "*"]
    dangerous_services = {"iam:*", "sts:*", "lambda:*", "ec2:*", "s3:*", "cloudformation:*", "*"}
    for wp in wildcard_patterns:
        if wp in dangerous_services:
            dangerous_wildcards.append({
                "action": wp, "severity": "critical" if wp in {"iam:*", "*"} else "high",
                "finding": f"通配符操作 {wp} 授予广泛访问权限",
            })
    return dangerous_wildcards


def analyze_account(auth_details):
    """分析所有主体的提升路径。"""
    findings = []
    for user in auth_details.get("UserDetailList", []):
        all_actions = set()
        for policy in user.get("UserPolicyList", []):
            all_actions.update(extract_policy_actions(policy.get("PolicyDocument", {})))
        for policy in user.get("AttachedManagedPolicies", []):
            arn = policy.get("PolicyArn", "")
            for p in auth_details.get("Policies", []):
                if p.get("Arn") == arn:
                    for ver in p.get("PolicyVersionList", []):
                        if ver.get("IsDefaultVersion"):
                            all_actions.update(extract_policy_actions(ver.get("Document", {})))
        escalations = check_escalation_paths(all_actions)
        wildcards = analyze_wildcard_policies(all_actions)
        if escalations or wildcards:
            findings.append({
                "principal_type": "User", "principal_name": user.get("UserName"),
                "arn": user.get("Arn"), "escalation_paths": escalations,
                "wildcard_findings": wildcards,
            })
    for role in auth_details.get("RoleDetailList", []):
        all_actions = set()
        for policy in role.get("RolePolicyList", []):
            all_actions.update(extract_policy_actions(policy.get("PolicyDocument", {})))
        for policy in role.get("AttachedManagedPolicies", []):
            arn = policy.get("PolicyArn", "")
            for p in auth_details.get("Policies", []):
                if p.get("Arn") == arn:
                    for ver in p.get("PolicyVersionList", []):
                        if ver.get("IsDefaultVersion"):
                            all_actions.update(extract_policy_actions(ver.get("Document", {})))
        escalations = check_escalation_paths(all_actions)
        wildcards = analyze_wildcard_policies(all_actions)
        if escalations or wildcards:
            findings.append({
                "principal_type": "Role", "principal_name": role.get("RoleName"),
                "arn": role.get("Arn"), "escalation_paths": escalations,
                "wildcard_findings": wildcards,
            })
    return findings


def generate_report(findings, source):
    """生成权限提升分析报告。"""
    severity_counts = defaultdict(int)
    for f in findings:
        for esc in f.get("escalation_paths", []):
            severity_counts[esc["severity"]] += 1
        for wc in f.get("wildcard_findings", []):
            severity_counts[wc["severity"]] += 1
    return {
        "report_time": datetime.utcnow().isoformat(),
        "source": source,
        "total_principals_with_findings": len(findings),
        "severity_summary": dict(severity_counts),
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description="AWS IAM 权限提升检测器")
    parser.add_argument("--profile", help="AWS CLI 配置文件名")
    parser.add_argument("--input-file", help="预先下载的授权详情 JSON")
    parser.add_argument("--output", default="iam_escalation_report.json")
    args = parser.parse_args()

    if args.input_file:
        with open(args.input_file) as f:
            auth_details = json.load(f)
        source = args.input_file
    elif HAS_BOTO3:
        auth_details = get_account_authorization(args.profile)
        source = f"live-account (profile={args.profile or 'default'})"
    else:
        print("[!] 未安装 boto3 且未提供 --input-file")
        return

    findings = analyze_account(auth_details)
    report = generate_report(findings, source)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 已分析 {len(auth_details.get('UserDetailList', []))} 个用户，"
          f"{len(auth_details.get('RoleDetailList', []))} 个角色")
    print(f"[+] 发现 {len(findings)} 个具有提升路径的主体")
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
