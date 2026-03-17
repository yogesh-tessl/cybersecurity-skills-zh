#!/usr/bin/env python3
"""用于部署和管理蜜标以实现入侵检测的 Agent。"""

import os
import json
import uuid
import hashlib
import argparse
from datetime import datetime

import requests


def create_dns_canarytoken(email, memo, webhook_url=None):
    """通过 Canarytokens.org API 创建 DNS 金丝雀令牌。"""
    data = {
        "type": "dns",
        "email": email,
        "memo": memo,
    }
    if webhook_url:
        data["webhook_url"] = webhook_url
    resp = requests.post("https://canarytokens.org/generate", data=data, timeout=15)
    resp.raise_for_status()
    return resp.json()


def create_web_bug_token(email, memo, webhook_url=None):
    """创建 Web 信标（图像信标）金丝雀令牌。"""
    data = {
        "type": "web_image",
        "email": email,
        "memo": memo,
    }
    if webhook_url:
        data["webhook_url"] = webhook_url
    resp = requests.post("https://canarytokens.org/generate", data=data, timeout=15)
    resp.raise_for_status()
    return resp.json()


def create_aws_key_token(email, memo, webhook_url=None):
    """创建 AWS 凭据金丝雀令牌。"""
    data = {
        "type": "aws_keys",
        "email": email,
        "memo": memo,
    }
    if webhook_url:
        data["webhook_url"] = webhook_url
    resp = requests.post("https://canarytokens.org/generate", data=data, timeout=15)
    resp.raise_for_status()
    return resp.json()


def generate_honeytoken_id():
    """生成唯一的蜜标标识符。"""
    return f"HT-{uuid.uuid4().hex[:12].upper()}"


def deploy_aws_credential_token(target_path, canary_key_id, canary_secret):
    """将伪造的 AWS 凭据文件作为蜜标进行部署。"""
    content = (
        "[default]\n"
        f"aws_access_key_id = {canary_key_id}\n"
        f"aws_secret_access_key = {canary_secret}\n"
        "region = us-east-1\n"
    )
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    with open(target_path, "w") as f:
        f.write(content)
    return {
        "type": "aws_credentials",
        "path": target_path,
        "token_id": generate_honeytoken_id(),
        "deployed_at": datetime.utcnow().isoformat(),
    }


def deploy_database_honeytoken(db_connection_string, table_name="users"):
    """生成 SQL 语句，向数据库中插入蜜标记录。"""
    token_id = generate_honeytoken_id()
    fake_users = [
        {
            "username": "svc_backup_admin",
            "email": f"{token_id}@canary.internal",
            "role": "admin",
            "api_key": hashlib.sha256(token_id.encode()).hexdigest()[:40],
        },
        {
            "username": "emergency_break_glass",
            "email": f"bg-{token_id}@canary.internal",
            "role": "superadmin",
            "api_key": hashlib.sha256(f"bg-{token_id}".encode()).hexdigest()[:40],
        },
    ]
    sql_statements = []
    for user in fake_users:
        sql = (
            f"INSERT INTO {table_name} (username, email, role, api_key) "
            f"VALUES ('{user['username']}', '{user['email']}', "
            f"'{user['role']}', '{user['api_key']}');"
        )
        sql_statements.append(sql)
    return {"token_id": token_id, "sql_statements": sql_statements, "records": fake_users}


def deploy_dns_token_in_config(config_path, dns_hostname, key_name="backup_server"):
    """将 DNS 金丝雀令牌嵌入配置文件。"""
    config_entry = f"{key_name} = {dns_hostname}\n"
    with open(config_path, "a") as f:
        f.write(f"\n# 备份配置\n{config_entry}")
    return {
        "type": "dns_config",
        "config_path": config_path,
        "dns_hostname": dns_hostname,
        "deployed_at": datetime.utcnow().isoformat(),
    }


def create_deployment_plan(target_environment):
    """为环境创建蜜标部署计划。"""
    plan = {
        "environment": target_environment,
        "tokens": [
            {"type": "aws_credentials", "location": "/opt/backup/.aws/credentials",
             "description": "备份目录中的伪造 AWS 凭据"},
            {"type": "dns", "location": "/etc/app/config.yml",
             "description": "应用配置中的 DNS 金丝雀"},
            {"type": "database", "location": "用户表",
             "description": "蜜标管理员账户"},
            {"type": "web_bug", "location": "内部 Wiki",
             "description": "敏感文档中的图像信标"},
            {"type": "dns", "location": "/root/.ssh/config",
             "description": "SSH 配置中的 DNS 金丝雀"},
        ],
    }
    return plan


def check_token_alerts(webhook_log_path):
    """解析 Webhook 日志以检查蜜标触发告警。"""
    if not os.path.exists(webhook_log_path):
        return []
    with open(webhook_log_path) as f:
        logs = json.load(f)
    alerts = []
    for entry in logs:
        if entry.get("type") == "canarytoken_triggered":
            alerts.append({
                "token_memo": entry.get("memo", ""),
                "source_ip": entry.get("src_ip", ""),
                "triggered_at": entry.get("time", ""),
                "token_type": entry.get("token_type", ""),
            })
    return alerts


def main():
    parser = argparse.ArgumentParser(description="蜜标部署 Agent")
    parser.add_argument("--email", default=os.getenv("CANARY_EMAIL", "soc@company.com"))
    parser.add_argument("--webhook", default=os.getenv("CANARY_WEBHOOK"))
    parser.add_argument("--output", default="honeytoken_report.json")
    parser.add_argument("--action", choices=[
        "create_dns", "create_aws", "create_web", "plan", "full_deploy"
    ], default="plan")
    args = parser.parse_args()

    report = {"generated_at": datetime.utcnow().isoformat(), "tokens": {}}

    if args.action == "plan":
        plan = create_deployment_plan("production")
        report["deployment_plan"] = plan
        print(f"[+] 部署计划：{len(plan['tokens'])} 个令牌")

    if args.action in ("create_dns", "full_deploy"):
        token = create_dns_canarytoken(args.email, "生产蜜标", args.webhook)
        report["tokens"]["dns"] = token
        print(f"[+] DNS 金丝雀令牌已创建")

    if args.action in ("create_aws", "full_deploy"):
        token = create_aws_key_token(args.email, "AWS 凭据蜜标", args.webhook)
        report["tokens"]["aws"] = token
        print(f"[+] AWS 凭据令牌已创建")

    if args.action in ("create_web", "full_deploy"):
        token = create_web_bug_token(args.email, "Web 信标蜜标", args.webhook)
        report["tokens"]["web_bug"] = token
        print(f"[+] Web 信标令牌已创建")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
