#!/usr/bin/env python3
"""使用 azure-mgmt-storage SDK 审计 Azure 存储账户的安全错误配置。"""

import argparse
import json
import os
import sys
from datetime import datetime


def get_storage_client():
    """使用 DefaultAzureCredential 初始化 StorageManagementClient。"""
    try:
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.storage import StorageManagementClient
    except ImportError:
        print("请安装所需包: pip install azure-mgmt-storage azure-identity", file=sys.stderr)
        sys.exit(1)

    subscription_id = os.environ.get("AZURE_SUBSCRIPTION_ID")
    if not subscription_id:
        print("请设置 AZURE_SUBSCRIPTION_ID 环境变量", file=sys.stderr)
        sys.exit(1)

    credential = DefaultAzureCredential()
    return StorageManagementClient(credential=credential, subscription_id=subscription_id)


def audit_storage_account(client, account):
    """审计单个存储账户的错误配置。"""
    findings = []
    resource_group = account.id.split("/")[4]
    account_name = account.name

    # 检查公开 blob 访问
    if account.allow_blob_public_access is True:
        findings.append({
            "check": "public_blob_access",
            "severity": "Critical",
            "message": f"存储账户 '{account_name}' 允许公开 blob 访问",
            "remediation": "在存储账户上将 allow_blob_public_access 设置为 false"
        })

    # 检查仅 HTTPS 强制执行
    if account.enable_https_traffic_only is False:
        findings.append({
            "check": "https_enforcement",
            "severity": "High",
            "message": f"存储账户 '{account_name}' 允许 HTTP 流量",
            "remediation": "在存储账户设置中启用"需要安全传输""
        })

    # 检查最低 TLS 版本
    min_tls = getattr(account, "minimum_tls_version", None)
    if min_tls and min_tls in ("TLS1_0", "TLS1_1"):
        findings.append({
            "check": "minimum_tls_version",
            "severity": "High",
            "message": f"存储账户 '{account_name}' 允许 {min_tls}（应为 TLS1_2）",
            "remediation": "将最低 TLS 版本设置为 TLS1_2"
        })

    # 检查静态加密
    encryption = account.encryption
    if encryption:
        if not getattr(encryption.services, "blob", None) or not encryption.services.blob.enabled:
            findings.append({
                "check": "blob_encryption",
                "severity": "High",
                "message": f"存储账户 '{account_name}' 未启用 blob 加密",
                "remediation": "为 blob 启用 Azure 存储服务加密"
            })
        if not getattr(encryption.services, "file", None) or not encryption.services.file.enabled:
            findings.append({
                "check": "file_encryption",
                "severity": "Medium",
                "message": f"存储账户 '{account_name}' 未启用文件加密",
                "remediation": "为文件启用 Azure 存储服务加密"
            })
    else:
        findings.append({
            "check": "encryption_missing",
            "severity": "Critical",
            "message": f"存储账户 '{account_name}' 没有加密配置",
            "remediation": "启用 Azure 存储服务加密"
        })

    # 检查网络规则 - 默认操作
    network_rules = account.network_rule_set
    if network_rules and network_rules.default_action == "Allow":
        findings.append({
            "check": "network_default_allow",
            "severity": "High",
            "message": f"存储账户 '{account_name}' 允许来自所有网络的访问",
            "remediation": "将网络默认操作设置为拒绝，并添加特定的虚拟网络/IP 规则"
        })

    # 检查基础设施加密（双重加密）
    if encryption and not getattr(encryption, "require_infrastructure_encryption", False):
        findings.append({
            "check": "infrastructure_encryption",
            "severity": "Low",
            "message": f"存储账户 '{account_name}' 未使用基础设施加密（双重加密）",
            "remediation": "启用基础设施加密以获得额外保护"
        })

    # 检查密钥来源 - 首选客户管理的密钥
    if encryption and getattr(encryption, "key_source", None) == "Microsoft.Storage":
        findings.append({
            "check": "customer_managed_keys",
            "severity": "Low",
            "message": f"存储账户 '{account_name}' 使用 Microsoft 管理的密钥而不是客户管理的密钥",
            "remediation": "通过 Azure Key Vault 配置客户管理的密钥以增强控制"
        })

    return {
        "account_name": account_name,
        "resource_group": resource_group,
        "location": account.location,
        "sku": account.sku.name if account.sku else "unknown",
        "kind": account.kind,
        "findings": findings,
        "finding_count": len(findings)
    }


def audit_blob_containers(client, account):
    """检查 blob 容器的个别公开访问设置。"""
    resource_group = account.id.split("/")[4]
    container_findings = []

    try:
        containers = client.blob_containers.list(
            resource_group_name=resource_group,
            account_name=account.name
        )
        for container in containers:
            public_access = getattr(container, "public_access", None)
            if public_access and public_access != "None":
                container_findings.append({
                    "container_name": container.name,
                    "public_access_level": str(public_access),
                    "severity": "Critical",
                    "message": f"容器 '{container.name}' 的公开访问级别为: {public_access}",
                    "remediation": "将容器公开访问级别设置为 'None'（私有）"
                })
    except Exception as e:
        container_findings.append({
            "error": f"无法列出 {account.name} 的容器: {str(e)}"
        })

    return container_findings


def run_audit(args):
    """运行完整的存储账户审计。"""
    client = get_storage_client()
    results = {
        "scan_time": datetime.utcnow().isoformat() + "Z",
        "subscription_id": os.environ.get("AZURE_SUBSCRIPTION_ID", ""),
        "accounts": [],
        "summary": {
            "total_accounts": 0,
            "accounts_with_findings": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        }
    }

    accounts = list(client.storage_accounts.list())
    results["summary"]["total_accounts"] = len(accounts)

    for account in accounts:
        account_result = audit_storage_account(client, account)

        if args.check_containers:
            container_findings = audit_blob_containers(client, account)
            account_result["container_findings"] = container_findings

        results["accounts"].append(account_result)

        if account_result["finding_count"] > 0:
            results["summary"]["accounts_with_findings"] += 1

        for finding in account_result["findings"]:
            severity = finding.get("severity", "").lower()
            if severity in results["summary"]:
                results["summary"][severity] += 1

    return results


def main():
    parser = argparse.ArgumentParser(
        description="审计 Azure 存储账户的安全错误配置"
    )
    parser.add_argument(
        "--check-containers", action="store_true",
        help="同时检查单个 blob 容器的公开访问设置"
    )
    parser.add_argument(
        "--output", "-o", default="-",
        help="输出文件路径（默认: 标准输出）"
    )
    parser.add_argument(
        "--severity-filter", choices=["critical", "high", "medium", "low"],
        help="仅显示此严重级别或更高级别的发现"
    )
    args = parser.parse_args()

    results = run_audit(args)

    if args.severity_filter:
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        min_severity = severity_order[args.severity_filter]
        for account in results["accounts"]:
            account["findings"] = [
                f for f in account["findings"]
                if severity_order.get(f.get("severity", "").lower(), 0) >= min_severity
            ]
            account["finding_count"] = len(account["findings"])

    output_json = json.dumps(results, indent=2)

    if args.output == "-":
        print(output_json)
    else:
        with open(args.output, "w") as f:
            f.write(output_json)
        print(f"审计报告已写入 {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
