#!/usr/bin/env python3
"""
使用 Pacu 进行 AWS 渗透测试的代理 — 仅限已授权测试
自动化 Pacu 模块执行，用于 AWS 安全评估，包括 IAM 枚举、权限提升扫描和凭据测试。

警告：仅在已批准的 AWS 账户上明确书面授权后使用。
"""

import json
import subprocess
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError


def run_pacu_module(module_name: str, session_name: str = "pentest", args: str = "") -> dict:
    """通过子进程执行 Pacu 模块。"""
    cmd = ["pacu", "--session", session_name, "--module-name", module_name]
    if args:
        cmd.extend(["--module-args", args])

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        return {
            "module": module_name,
            "success": result.returncode == 0,
            "output": result.stdout[-2000:] if result.stdout else "",
            "error": result.stderr[-500:] if result.stderr else "",
        }
    except subprocess.TimeoutExpired:
        return {"module": module_name, "success": False, "error": "模块超时（300秒）"}
    except FileNotFoundError:
        return {"module": module_name, "success": False, "error": "Pacu 未安装。请运行: pip install pacu"}


def enumerate_iam_with_boto(profile: str = None) -> dict:
    """当 Pacu 不可用时，使用 boto3 进行 IAM 枚举备用方案。"""
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    iam = session.client("iam")
    sts = session.client("sts")

    identity = sts.get_caller_identity()
    result = {
        "identity": {
            "account": identity["Account"],
            "arn": identity["Arn"],
        },
        "users": [],
        "roles": [],
        "policies": [],
    }

    try:
        for page in iam.get_paginator("list_users").paginate():
            for user in page["Users"]:
                attached = iam.list_attached_user_policies(UserName=user["UserName"])
                result["users"].append({
                    "username": user["UserName"],
                    "arn": user["Arn"],
                    "policies": [p["PolicyArn"] for p in attached["AttachedPolicies"]],
                })
    except ClientError as e:
        result["users_error"] = str(e)

    try:
        for page in iam.get_paginator("list_roles").paginate():
            for role in page["Roles"]:
                result["roles"].append({
                    "name": role["RoleName"],
                    "arn": role["Arn"],
                    "trust_policy": role.get("AssumeRolePolicyDocument", {}),
                })
    except ClientError as e:
        result["roles_error"] = str(e)

    return result


def scan_privilege_escalation(iam_data: dict) -> list[dict]:
    """从 IAM 枚举数据中识别权限提升路径。"""
    escalation_vectors = []
    dangerous_actions = {
        "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
        "iam:AttachUserPolicy", "iam:AttachRolePolicy",
        "iam:PutUserPolicy", "iam:PutRolePolicy",
        "iam:AddUserToGroup", "iam:UpdateAssumeRolePolicy",
        "iam:PassRole", "iam:CreateLoginProfile",
        "lambda:CreateFunction", "lambda:UpdateFunctionCode",
    }

    iam_client = boto3.client("iam")

    for user in iam_data.get("users", []):
        user_dangerous = []
        for policy_arn in user.get("policies", []):
            try:
                policy = iam_client.get_policy(PolicyArn=policy_arn)
                version = iam_client.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=policy["Policy"]["DefaultVersionId"],
                )
                doc = version["PolicyVersion"]["Document"]
                for stmt in doc.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions = stmt.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    for action in actions:
                        if action == "*" or action in dangerous_actions:
                            user_dangerous.append({"action": action, "policy": policy_arn})
            except ClientError:
                continue

        if user_dangerous:
            escalation_vectors.append({
                "principal": user["username"],
                "type": "user",
                "vectors": user_dangerous,
                "risk": "CRITICAL" if any(v["action"] == "*" for v in user_dangerous) else "HIGH",
            })

    return escalation_vectors


def test_credential_access(region: str = "us-east-1") -> dict:
    """测试当前凭据可以访问哪些服务。"""
    services_to_test = [
        ("sts", "get_caller_identity", {}),
        ("s3", "list_buckets", {}),
        ("ec2", "describe_instances", {}),
        ("iam", "list_users", {}),
        ("lambda", "list_functions", {}),
        ("secretsmanager", "list_secrets", {}),
        ("ssm", "describe_parameters", {}),
    ]

    accessible = []
    denied = []

    for service, method, kwargs in services_to_test:
        try:
            client = boto3.client(service, region_name=region)
            getattr(client, method)(**kwargs)
            accessible.append(service)
        except ClientError as e:
            if e.response["Error"]["Code"] in ("AccessDenied", "AccessDeniedException", "UnauthorizedAccess"):
                denied.append(service)
            else:
                accessible.append(service)
        except Exception:
            denied.append(service)

    return {"accessible_services": accessible, "denied_services": denied}


def generate_report(iam_data: dict, escalation: list, access: dict, pacu_results: list) -> str:
    """生成 Pacu 渗透测试报告。"""
    lines = [
        "AWS 渗透测试（PACU）报告 — 仅限已授权测试",
        "=" * 65,
        f"账户: {iam_data.get('identity', {}).get('account', 'N/A')}",
        f"身份: {iam_data.get('identity', {}).get('arn', 'N/A')}",
        f"日期: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "服务访问:",
        f"  可访问: {', '.join(access.get('accessible_services', []))}",
        f"  被拒绝: {', '.join(access.get('denied_services', []))}",
        "",
        f"IAM 枚举:",
        f"  发现用户数: {len(iam_data.get('users', []))}",
        f"  发现角色数: {len(iam_data.get('roles', []))}",
        "",
        f"权限提升向量: {len(escalation)}",
        "-" * 40,
    ]

    for esc in escalation:
        lines.append(f"  [{esc['risk']}] {esc['principal']} ({esc['type']})")
        for v in esc["vectors"][:5]:
            lines.append(f"    - {v['action']} 通过 {v['policy']}")

    if pacu_results:
        lines.extend(["", "PACU 模块结果:"])
        for pr in pacu_results:
            status = "成功" if pr["success"] else "失败"
            lines.append(f"  [{status}] {pr['module']}")

    return "\n".join(lines)


if __name__ == "__main__":
    print("[!] 使用 PACU 进行 AWS 渗透测试 — 仅限已授权测试\n")

    region = sys.argv[1] if len(sys.argv) > 1 else "us-east-1"
    session_name = sys.argv[2] if len(sys.argv) > 2 else "pentest"

    print("[*] 测试凭据访问范围...")
    access = test_credential_access(region)

    print("[*] 枚举 IAM...")
    iam_data = enumerate_iam_with_boto()

    print("[*] 扫描权限提升向量...")
    escalation = scan_privilege_escalation(iam_data)

    pacu_results = []
    pacu_modules = [
        "iam__enum_users_roles_policies_groups",
        "iam__privesc_scan",
        "ec2__enum",
        "s3__enum",
        "lambda__enum",
    ]
    for module in pacu_modules:
        print(f"[*] 运行 Pacu 模块: {module}")
        result = run_pacu_module(module, session_name)
        pacu_results.append(result)

    report = generate_report(iam_data, escalation, access, pacu_results)
    print(report)

    output = f"pacu_pentest_{datetime.now(timezone.utc).strftime('%Y%m%d')}.json"
    with open(output, "w") as f:
        json.dump({"iam": iam_data, "escalation": escalation, "access": access,
                    "pacu_results": pacu_results}, f, indent=2, default=str)
    print(f"\n[*] 结果已保存到 {output}")
