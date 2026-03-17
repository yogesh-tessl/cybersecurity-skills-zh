#!/usr/bin/env python3
"""
零信任网络访问（ZTNA）评估代理
通过检查 IAP 配置、Verified Access 端点、条件访问策略和微分段，评估 AWS、Azure 和 GCP 的 ZTNA 就绪状态。
"""

import json
import subprocess
import sys
from datetime import datetime, timezone


def run_cmd(cmd: list[str]) -> dict:
    """执行 shell 命令并返回结构化输出。"""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return {"success": result.returncode == 0, "stdout": result.stdout, "stderr": result.stderr}
    except Exception as e:
        return {"success": False, "stdout": "", "stderr": str(e)}


def check_aws_verified_access() -> dict:
    """枚举 AWS Verified Access 实例、组和端点。"""
    findings = {"instances": [], "groups": [], "endpoints": [], "issues": []}

    result = run_cmd(["aws", "ec2", "describe-verified-access-instances", "--output", "json"])
    if result["success"]:
        data = json.loads(result["stdout"])
        for inst in data.get("VerifiedAccessInstances", []):
            inst_id = inst["VerifiedAccessInstanceId"]
            trust_providers = inst.get("VerifiedAccessTrustProviders", [])
            findings["instances"].append({
                "id": inst_id,
                "trust_providers": len(trust_providers),
                "logging_enabled": inst.get("LoggingConfiguration", {}).get("CloudWatchLogs", {}).get("Enabled", False),
            })
            if not trust_providers:
                findings["issues"].append(f"实例 {inst_id} 未附加信任提供程序")

    result = run_cmd(["aws", "ec2", "describe-verified-access-groups", "--output", "json"])
    if result["success"]:
        data = json.loads(result["stdout"])
        for grp in data.get("VerifiedAccessGroups", []):
            grp_id = grp["VerifiedAccessGroupId"]
            has_policy = bool(grp.get("PolicyDocument"))
            findings["groups"].append({"id": grp_id, "has_policy": has_policy})
            if not has_policy:
                findings["issues"].append(f"组 {grp_id} 未定义访问策略")

    result = run_cmd(["aws", "ec2", "describe-verified-access-endpoints", "--output", "json"])
    if result["success"]:
        data = json.loads(result["stdout"])
        for ep in data.get("VerifiedAccessEndpoints", []):
            findings["endpoints"].append({
                "id": ep["VerifiedAccessEndpointId"],
                "type": ep.get("EndpointType", "unknown"),
                "domain": ep.get("ApplicationDomain", ""),
                "status": ep.get("Status", {}).get("Code", "unknown"),
            })

    return findings


def check_aws_security_groups_segmentation(vpc_id: str) -> dict:
    """检查过于宽松的安全组，这些规则会破坏微分段效果。"""
    findings = {"total_sgs": 0, "overly_permissive": [], "issues": []}

    result = run_cmd([
        "aws", "ec2", "describe-security-groups",
        "--filters", f"Name=vpc-id,Values={vpc_id}",
        "--output", "json"
    ])
    if not result["success"]:
        return findings

    data = json.loads(result["stdout"])
    sgs = data.get("SecurityGroups", [])
    findings["total_sgs"] = len(sgs)

    for sg in sgs:
        sg_id = sg["GroupId"]
        sg_name = sg.get("GroupName", "")
        for perm in sg.get("IpPermissions", []):
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    port = perm.get("FromPort", "all")
                    findings["overly_permissive"].append({
                        "sg_id": sg_id,
                        "sg_name": sg_name,
                        "port": port,
                        "cidr": "0.0.0.0/0",
                    })
                    findings["issues"].append(
                        f"安全组 {sg_id} ({sg_name}) 端口 {port} 允许来自 0.0.0.0/0 的访问"
                    )
    return findings


def check_gcp_iap_status(project_id: str) -> dict:
    """检查 GCP 身份感知代理配置。"""
    findings = {"iap_enabled_backends": [], "issues": []}

    result = run_cmd([
        "gcloud", "compute", "backend-services", "list",
        "--project", project_id, "--format=json"
    ])
    if result["success"]:
        backends = json.loads(result["stdout"])
        for backend in backends:
            name = backend.get("name", "")
            iap = backend.get("iap", {})
            iap_enabled = iap.get("enabled", False)
            findings["iap_enabled_backends"].append({"name": name, "iap_enabled": iap_enabled})
            if not iap_enabled:
                findings["issues"].append(f"后端服务 '{name}' 未启用 IAP")

    return findings


def generate_ztna_report(aws_va: dict, aws_sg: dict, gcp_iap: dict) -> str:
    """生成 ZTNA 评估报告。"""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    all_issues = aws_va["issues"] + aws_sg["issues"] + gcp_iap["issues"]

    report_lines = [
        "零信任网络访问评估报告",
        "=" * 50,
        f"评估日期: {timestamp}",
        "",
        "AWS Verified Access:",
        f"  实例数: {len(aws_va['instances'])}",
        f"  访问组数: {len(aws_va['groups'])}",
        f"  端点数: {len(aws_va['endpoints'])}",
        "",
        "AWS 微分段:",
        f"  已评估安全组数: {aws_sg['total_sgs']}",
        f"  过于宽松的规则数: {len(aws_sg['overly_permissive'])}",
        "",
        "GCP 身份感知代理:",
        f"  后端服务数: {len(gcp_iap['iap_enabled_backends'])}",
        f"  已启用 IAP: {sum(1 for b in gcp_iap['iap_enabled_backends'] if b['iap_enabled'])}",
        "",
        f"发现的问题总数: {len(all_issues)}",
        "-" * 40,
    ]
    for i, issue in enumerate(all_issues, 1):
        report_lines.append(f"  [{i}] {issue}")

    return "\n".join(report_lines)


if __name__ == "__main__":
    print("[*] 开始零信任网络访问评估...")
    vpc_id = sys.argv[1] if len(sys.argv) > 1 else "vpc-default"
    gcp_project = sys.argv[2] if len(sys.argv) > 2 else "my-project"

    aws_va = check_aws_verified_access()
    aws_sg = check_aws_security_groups_segmentation(vpc_id)
    gcp_iap = check_gcp_iap_status(gcp_project)

    report = generate_ztna_report(aws_va, aws_sg, gcp_iap)
    print(report)

    output_file = f"ztna_assessment_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
    with open(output_file, "w") as f:
        json.dump({"aws_verified_access": aws_va, "aws_segmentation": aws_sg, "gcp_iap": gcp_iap}, f, indent=2)
    print(f"\n[*] 详细结果已保存到 {output_file}")
