#!/usr/bin/env python3
"""Splunk SOAR（Phantom）自动化 Agent，用于剧本管理。"""

import json
import sys
import argparse
from datetime import datetime

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("请安装 requests：pip install requests")
    sys.exit(1)


class SplunkSOARClient:
    """Splunk SOAR（Phantom）REST API 客户端。"""

    def __init__(self, base_url, auth_token, verify_ssl=False):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "ph-auth-token": auth_token,
            "Content-Type": "application/json",
        })
        self.session.verify = verify_ssl

    def _get(self, endpoint, params=None):
        resp = self.session.get(f"{self.base_url}/rest{endpoint}", params=params)
        resp.raise_for_status()
        return resp.json()

    def _post(self, endpoint, data=None):
        resp = self.session.post(f"{self.base_url}/rest{endpoint}", json=data)
        resp.raise_for_status()
        return resp.json()

    def list_playbooks(self, page_size=50):
        """列出所有已配置的剧本。"""
        return self._get("/playbook", params={"page_size": page_size})

    def get_playbook(self, playbook_id):
        """获取特定剧本的详情。"""
        return self._get(f"/playbook/{playbook_id}")

    def run_playbook(self, playbook_id, container_id, scope="all"):
        """对容器执行剧本。"""
        return self._post("/playbook_run", data={
            "playbook_id": playbook_id,
            "container_id": container_id,
            "scope": scope,
        })

    def list_containers(self, label=None, status=None, page_size=50):
        """列出容器（事件/告警）。"""
        params = {"page_size": page_size, "sort": "id", "order": "desc"}
        if label:
            params["_filter_label"] = f'"{label}"'
        if status:
            params["_filter_status"] = f'"{status}"'
        return self._get("/container", params=params)

    def create_container(self, name, label, severity, description=""):
        """为事件创建新容器。"""
        return self._post("/container", data={
            "name": name, "label": label,
            "severity": severity, "description": description,
            "status": "new",
        })

    def add_artifact(self, container_id, name, cef_data, label="event"):
        """向容器添加构件（IOC）。"""
        return self._post("/artifact", data={
            "container_id": container_id,
            "name": name,
            "label": label,
            "cef": cef_data,
            "severity": "medium",
        })

    def list_apps(self):
        """列出已安装的应用（连接器）。"""
        return self._get("/app")

    def list_assets(self):
        """列出已配置的资产。"""
        return self._get("/asset")

    def get_action_results(self, action_run_id):
        """获取动作执行的结果。"""
        return self._get(f"/action_run/{action_run_id}")

    def run_action(self, action_name, app_id, asset_id, parameters, container_id):
        """通过应用连接器运行动作。"""
        return self._post("/action_run", data={
            "action": action_name,
            "app_id": app_id,
            "asset_id": asset_id,
            "container_id": container_id,
            "parameters": [parameters],
        })

    def get_system_info(self):
        """获取 SOAR 系统信息。"""
        return self._get("/system_info")

    def list_users(self):
        """列出 SOAR 用户。"""
        return self._get("/ph_user")


def create_phishing_response_playbook_data():
    """生成钓鱼响应剧本配置。"""
    return {
        "name": "钓鱼邮件调查和响应",
        "description": "自动化钓鱼邮件分诊和响应",
        "steps": [
            {"action": "file_reputation", "app": "VirusTotal",
             "description": "对附件哈希进行 VT 检查"},
            {"action": "url_reputation", "app": "VirusTotal",
             "description": "对邮件中的 URL 进行 VT 检查"},
            {"action": "domain_reputation", "app": "VirusTotal",
             "description": "检查发件人域名信誉"},
            {"action": "whois_domain", "app": "WHOIS",
             "description": "对发件人域名进行 WHOIS 查询"},
            {"action": "hunt_email", "app": "Exchange",
             "description": "跨邮箱搜索相同邮件"},
            {"action": "decision_gate", "type": "prompt",
             "description": "分析师审查富化信息并做出决策"},
            {"action": "quarantine_email", "app": "Exchange",
             "description": "从所有邮箱隔离邮件"},
            {"action": "block_sender", "app": "Firewall",
             "description": "在邮件网关封锁发件人 IP/域名"},
            {"action": "create_ticket", "app": "ServiceNow",
             "description": "创建事件工单用于跟踪"},
        ],
    }


def create_malware_containment_playbook_data():
    """生成恶意软件遏制剧本配置。"""
    return {
        "name": "恶意软件遏制和修复",
        "steps": [
            {"action": "get_process_info", "app": "CrowdStrike",
             "description": "从 EDR 获取进程详情"},
            {"action": "file_reputation", "app": "VirusTotal",
             "description": "检查文件哈希信誉"},
            {"action": "detonate_file", "app": "Sandbox",
             "description": "未知文件在沙箱中引爆"},
            {"action": "decision_gate", "type": "prompt",
             "description": "分析师批准遏制"},
            {"action": "contain_device", "app": "CrowdStrike",
             "description": "网络隔离端点"},
            {"action": "disable_user", "app": "ActiveDirectory",
             "description": "禁用被攻陷的用户账户"},
            {"action": "create_ticket", "app": "ServiceNow",
             "description": "创建 P1 事件工单"},
        ],
    }


def run_soar_audit(client):
    """执行 SOAR 平台审计。"""
    print(f"\n{'='*60}")
    print(f"  SPLUNK SOAR（PHANTOM）审计")
    print(f"  生成时间：{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    try:
        sys_info = client.get_system_info()
        print(f"--- 系统信息 ---")
        print(f"  版本：{sys_info.get('version', 'N/A')}")
        print(f"  构建：{sys_info.get('build', 'N/A')}")
    except Exception as e:
        print(f"  系统信息不可用：{e}")

    playbooks = client.list_playbooks()
    pb_data = playbooks.get("data", [])
    print(f"\n--- 剧本（{len(pb_data)} 个）---")
    for pb in pb_data[:15]:
        status = "活跃" if pb.get("active") else "未启用"
        print(f"  [{status}] {pb.get('name', 'N/A')}（ID：{pb.get('id')}）")

    apps = client.list_apps()
    app_data = apps.get("data", [])
    print(f"\n--- 已安装应用（{len(app_data)} 个）---")
    for app in app_data[:15]:
        print(f"  {app.get('name', 'N/A')} v{app.get('app_version', 'N/A')}")

    assets = client.list_assets()
    asset_data = assets.get("data", [])
    print(f"\n--- 已配置资产（{len(asset_data)} 个）---")
    for asset in asset_data[:10]:
        print(f"  {asset.get('name', 'N/A')} -> {asset.get('product_name', 'N/A')}")

    containers = client.list_containers(status="open")
    ct_data = containers.get("data", [])
    print(f"\n--- 开放容器（{len(ct_data)} 个）---")
    for ct in ct_data[:10]:
        print(f"  [{ct.get('severity', 'N/A')}] {ct.get('name', 'N/A')}（状态：{ct.get('status')}）")

    print(f"\n--- 剧本模板 ---")
    phishing = create_phishing_response_playbook_data()
    print(f"  {phishing['name']}：{len(phishing['steps'])} 个步骤")
    malware = create_malware_containment_playbook_data()
    print(f"  {malware['name']}：{len(malware['steps'])} 个步骤")

    print(f"\n{'='*60}\n")
    return {"playbooks": len(pb_data), "apps": len(app_data), "containers": len(ct_data)}


def main():
    parser = argparse.ArgumentParser(description="Splunk SOAR 自动化 Agent")
    parser.add_argument("--url", required=True, help="SOAR 实例 URL")
    parser.add_argument("--token", required=True, help="SOAR 认证 Token")
    parser.add_argument("--audit", action="store_true", help="执行 SOAR 审计")
    parser.add_argument("--list-playbooks", action="store_true", help="列出所有剧本")
    parser.add_argument("--run-playbook", nargs=2, metavar=("PB_ID", "CONTAINER_ID"),
                        help="对容器运行剧本")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    client = SplunkSOARClient(args.url, args.token)

    if args.audit:
        report = run_soar_audit(client)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
    elif args.list_playbooks:
        pb = client.list_playbooks()
        for p in pb.get("data", []):
            print(f"  [{p.get('id')}] {p.get('name')}")
    elif args.run_playbook:
        result = client.run_playbook(int(args.run_playbook[0]), int(args.run_playbook[1]))
        print(json.dumps(result, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
