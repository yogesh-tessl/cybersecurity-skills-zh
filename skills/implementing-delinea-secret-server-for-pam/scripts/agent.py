#!/usr/bin/env python3
"""用于特权凭据管理的 Delinea Secret Server PAM 代理。"""

import json
import sys
import argparse
from datetime import datetime

try:
    import requests
except ImportError:
    print("请安装 requests：pip install requests")
    sys.exit(1)


class SecretServerClient:
    """Delinea Secret Server REST API 客户端。"""

    def __init__(self, base_url, username, password, domain=None):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.token = self._authenticate(username, password, domain)
        self.session.headers.update({"Authorization": f"Bearer {self.token}"})

    def _authenticate(self, username, password, domain):
        """认证并获取 OAuth2 Bearer 令牌。"""
        url = f"{self.base_url}/oauth2/token"
        data = {"grant_type": "password", "username": username, "password": password}
        if domain:
            data["domain"] = domain
        resp = self.session.post(url, data=data)
        resp.raise_for_status()
        return resp.json()["access_token"]

    def search_secrets(self, search_text=None, folder_id=None, secret_template_id=None):
        """使用可选过滤器搜索密钥。"""
        params = {}
        if search_text:
            params["filter.searchText"] = search_text
        if folder_id:
            params["filter.folderId"] = folder_id
        if secret_template_id:
            params["filter.secretTemplateId"] = secret_template_id
        resp = self.session.get(f"{self.base_url}/api/v1/secrets", params=params)
        resp.raise_for_status()
        return resp.json().get("records", [])

    def get_secret(self, secret_id):
        """按 ID 获取密钥。"""
        resp = self.session.get(f"{self.base_url}/api/v1/secrets/{secret_id}")
        resp.raise_for_status()
        return resp.json()

    def create_secret(self, name, template_id, folder_id, fields):
        """在库中创建新密钥。"""
        items = [{"fieldId": fid, "itemValue": val} for fid, val in fields.items()]
        data = {"name": name, "secretTemplateId": template_id,
                "folderId": folder_id, "items": items}
        resp = self.session.post(f"{self.base_url}/api/v1/secrets", json=data)
        resp.raise_for_status()
        return resp.json()

    def get_secret_templates(self):
        """列出可用的密钥模板。"""
        resp = self.session.get(f"{self.base_url}/api/v1/secret-templates")
        resp.raise_for_status()
        return resp.json().get("records", [])

    def get_folders(self, parent_id=None):
        """列出文件夹，可选按父文件夹过滤。"""
        params = {}
        if parent_id:
            params["filter.parentFolderId"] = parent_id
        resp = self.session.get(f"{self.base_url}/api/v1/folders", params=params)
        resp.raise_for_status()
        return resp.json().get("records", [])

    def rotate_secret_password(self, secret_id):
        """触发密钥的密码轮换（远程密码更改）。"""
        resp = self.session.post(
            f"{self.base_url}/api/v1/secrets/{secret_id}/change-password")
        resp.raise_for_status()
        return resp.json()

    def get_secret_audit(self, secret_id):
        """获取特定密钥的审计跟踪。"""
        resp = self.session.get(f"{self.base_url}/api/v1/secrets/{secret_id}/audits")
        resp.raise_for_status()
        return resp.json().get("records", [])

    def checkout_secret(self, secret_id):
        """检出密钥以独占访问。"""
        resp = self.session.post(
            f"{self.base_url}/api/v1/secrets/{secret_id}/check-out")
        resp.raise_for_status()
        return resp.json()

    def checkin_secret(self, secret_id):
        """归还之前已检出的密钥。"""
        resp = self.session.post(
            f"{self.base_url}/api/v1/secrets/{secret_id}/check-in")
        resp.raise_for_status()
        return resp.json()

    def get_users(self):
        """列出所有用户。"""
        resp = self.session.get(f"{self.base_url}/api/v1/users")
        resp.raise_for_status()
        return resp.json().get("records", [])

    def get_roles(self):
        """列出所有角色。"""
        resp = self.session.get(f"{self.base_url}/api/v1/roles")
        resp.raise_for_status()
        return resp.json().get("records", [])


def run_pam_audit(client):
    """运行 PAM 安全审计。"""
    print(f"\n{'='*60}")
    print(f"  DELINEA SECRET SERVER PAM 审计")
    print(f"  生成时间：{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    templates = client.get_secret_templates()
    print(f"--- 密钥模板（{len(templates)}）---")
    for t in templates[:10]:
        print(f"  [{t['id']}] {t['name']}")

    folders = client.get_folders()
    print(f"\n--- 文件夹（{len(folders)}）---")
    for f in folders[:10]:
        print(f"  [{f['id']}] {f['folderName']}")

    secrets = client.search_secrets()
    print(f"\n--- 密钥（{len(secrets)}）---")
    for s in secrets[:10]:
        print(f"  [{s['id']}] {s['name']}（模板：{s.get('secretTemplateName', 'N/A')}）")

    users = client.get_users()
    print(f"\n--- 用户（{len(users)}）---")
    for u in users[:10]:
        print(f"  [{u['id']}] {u.get('userName', 'N/A')} - 已启用：{u.get('isDisabled', True)}")

    roles = client.get_roles()
    print(f"\n--- 角色（{len(roles)}）---")
    for r in roles[:10]:
        print(f"  [{r['id']}] {r['name']}")

    print(f"\n{'='*60}\n")
    return {"templates": len(templates), "folders": len(folders),
            "secrets": len(secrets), "users": len(users), "roles": len(roles)}


def main():
    parser = argparse.ArgumentParser(description="Delinea Secret Server PAM 代理")
    parser.add_argument("--url", required=True, help="Secret Server 基础 URL")
    parser.add_argument("--username", required=True, help="用户名")
    parser.add_argument("--password", required=True, help="密码")
    parser.add_argument("--domain", help="AD 域（可选）")
    parser.add_argument("--audit", action="store_true", help="运行 PAM 审计")
    parser.add_argument("--search", help="按关键词搜索密钥")
    parser.add_argument("--rotate", type=int, help="轮换指定密钥 ID 的密码")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    client = SecretServerClient(args.url, args.username, args.password, args.domain)

    if args.audit:
        report = run_pam_audit(client)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2)
    elif args.search:
        results = client.search_secrets(search_text=args.search)
        for s in results:
            print(f"  [{s['id']}] {s['name']}")
    elif args.rotate:
        result = client.rotate_secret_password(args.rotate)
        print(json.dumps(result, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
