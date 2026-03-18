#!/usr/bin/env python3
"""
GCP 组织策略约束管理脚本

自动化审计、部署和监控跨 GCP 组织层级的组织策略（Organization Policy）。
"""

import json
import subprocess
import sys
from datetime import datetime


SECURITY_CONSTRAINTS = {
    "compute.vmExternalIpAccess": {
        "type": "list",
        "action": "deny_all",
        "description": "拒绝虚拟机使用外部 IP 地址"
    },
    "compute.requireOsLogin": {
        "type": "boolean",
        "enforced": True,
        "description": "要求通过 OS Login 进行 SSH 访问"
    },
    "compute.disableSerialPortAccess": {
        "type": "boolean",
        "enforced": True,
        "description": "禁用虚拟机串口访问"
    },
    "iam.disableServiceAccountKeyCreation": {
        "type": "boolean",
        "enforced": True,
        "description": "禁止创建服务账号密钥"
    },
    "storage.uniformBucketLevelAccess": {
        "type": "boolean",
        "enforced": True,
        "description": "强制启用统一存储桶级别访问"
    },
    "sql.restrictPublicIp": {
        "type": "boolean",
        "enforced": True,
        "description": "限制 Cloud SQL 的公网 IP"
    },
    "gcp.resourceLocations": {
        "type": "list",
        "action": "allow",
        "values": ["in:us-locations", "in:eu-locations"],
        "description": "将资源位置限制为美国和欧盟"
    },
    "compute.disableNestedVirtualization": {
        "type": "boolean",
        "enforced": True,
        "description": "禁用嵌套虚拟化"
    }
}


def run_gcloud(args):
    """执行 gcloud 命令并返回输出。"""
    cmd = ["gcloud"] + args + ["--format=json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return None, result.stderr
    try:
        return json.loads(result.stdout) if result.stdout.strip() else {}, None
    except json.JSONDecodeError:
        return result.stdout, None


def audit_org_policies(org_id):
    """审计当前组织策略并识别缺口。"""
    print(f"[*] 正在审计组织 {org_id} 的策略")

    results, err = run_gcloud([
        "org-policies", "list",
        f"--organization={org_id}"
    ])

    if err:
        print(f"[!] 列出策略时出错：{err}")
        return None

    active_constraints = set()
    if isinstance(results, list):
        for policy in results:
            constraint = policy.get("constraint", "")
            active_constraints.add(constraint.replace("constraints/", ""))

    print(f"\n[+] 已激活的组织策略数：{len(active_constraints)}")

    # 与推荐基线进行对比
    missing = []
    present = []
    for constraint in SECURITY_CONSTRAINTS:
        if constraint in active_constraints:
            present.append(constraint)
            print(f"  [OK] {constraint}：{SECURITY_CONSTRAINTS[constraint]['description']}")
        else:
            missing.append(constraint)
            print(f"  [缺失] {constraint}：{SECURITY_CONSTRAINTS[constraint]['description']}")

    return {
        "active": list(active_constraints),
        "baseline_present": present,
        "baseline_missing": missing,
        "compliance_score": len(present) / len(SECURITY_CONSTRAINTS) * 100
    }


def generate_policy_yaml(constraint_name, config, dry_run=False):
    """为约束生成 YAML 策略定义。"""
    import yaml

    policy = {"constraint": f"constraints/{constraint_name}"}

    if config["type"] == "boolean":
        policy["booleanPolicy"] = {"enforced": config["enforced"]}
    elif config["type"] == "list":
        if config.get("action") == "deny_all":
            policy["listPolicy"] = {"allValues": "DENY"}
        elif config.get("action") == "allow":
            policy["listPolicy"] = {"allowedValues": config["values"]}

    if dry_run:
        policy["dryRunSpec"] = True

    return yaml.dump(policy, default_flow_style=False)


def deploy_baseline_policies(org_id, dry_run=True):
    """部署基线组织策略。"""
    mode = "演练模式" if dry_run else "强制执行模式"
    print(f"\n[*] 以 {mode} 为组织 {org_id} 部署基线策略")

    for constraint, config in SECURITY_CONSTRAINTS.items():
        print(f"\n  正在部署：{constraint}")
        print(f"  说明：{config['description']}")

        # 生成策略文件
        import tempfile
        policy_yaml = generate_policy_yaml(constraint, config, dry_run)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", delete=False, prefix=f"policy_{constraint}_"
        ) as f:
            f.write(policy_yaml)
            policy_file = f.name

        # 应用策略
        _, err = run_gcloud([
            "org-policies", "set-policy",
            f"--organization={org_id}",
            policy_file
        ])

        if err:
            print(f"  [失败] 应用 {constraint} 时出错：{err}")
        else:
            print(f"  [OK] 成功应用 {constraint}")


def check_policy_violations(org_id, constraint_name):
    """检查违反特定策略的资源。"""
    print(f"\n[*] 正在检查 {constraint_name} 的违规情况")

    results, err = run_gcloud([
        "asset", "search-all-resources",
        f"--scope=organizations/{org_id}",
        f"--query=policy:constraints/{constraint_name}"
    ])

    if err:
        print(f"[!] 检查违规时出错：{err}")
        return []

    if isinstance(results, list):
        print(f"[+] 发现 {len(results)} 个可能受影响的资源")
        for resource in results[:10]:
            print(f"  - {resource.get('name', '未知')}")
        return results

    return []


def generate_compliance_report(audit_results, org_id):
    """生成组织策略合规报告。"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report = f"""
{'='*60}
GCP 组织策略合规报告
组织：{org_id}
生成时间：{timestamp}
{'='*60}

合规得分：{audit_results['compliance_score']:.1f}%

已存在的基线策略（{len(audit_results['baseline_present'])} 项）：
"""
    for p in audit_results['baseline_present']:
        report += f"  [通过] {p}\n"

    report += f"\n缺失的基线策略（{len(audit_results['baseline_missing'])} 项）：\n"
    for m in audit_results['baseline_missing']:
        report += f"  [失败] {m} - {SECURITY_CONSTRAINTS[m]['description']}\n"

    report += f"\n已激活策略总数：{len(audit_results['active'])}\n"
    report += f"\n建议：{'合规' if audit_results['compliance_score'] >= 80 else '需要修复'}\n"

    return report


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="GCP 组织策略管理")
    parser.add_argument("--org-id", required=True, help="GCP 组织 ID")
    parser.add_argument("--audit", action="store_true", help="审计现有策略")
    parser.add_argument("--deploy", action="store_true", help="部署基线策略")
    parser.add_argument("--dry-run", action="store_true", default=True, help="以演练模式部署")
    parser.add_argument("--enforce", action="store_true", help="以强制执行模式部署")
    parser.add_argument("--check-violations", type=str, help="检查特定约束的违规情况")

    args = parser.parse_args()

    if args.audit:
        results = audit_org_policies(args.org_id)
        if results:
            report = generate_compliance_report(results, args.org_id)
            print(report)

    if args.deploy:
        dry_run = not args.enforce
        deploy_baseline_policies(args.org_id, dry_run=dry_run)

    if args.check_violations:
        check_policy_violations(args.org_id, args.check_violations)
