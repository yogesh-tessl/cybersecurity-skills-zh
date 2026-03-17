#!/usr/bin/env python3
"""使用 Duo Admin API 的 Duo MFA 配置和审计代理。"""

import json
import sys
import argparse
import hmac
import hashlib
import time
import email.utils
import urllib.parse
from datetime import datetime

try:
    import requests
except ImportError:
    print("安装依赖：pip install requests")
    sys.exit(1)


class DuoAdminClient:
    """用于 MFA 管理的 Duo Admin API 客户端。"""

    def __init__(self, ikey, skey, host):
        self.ikey = ikey
        self.skey = skey
        self.host = host

    def _sign(self, method, path, params):
        now = email.utils.formatdate()
        canon = [now, method.upper(), self.host.lower(), path]
        body = urllib.parse.urlencode(sorted(params.items()))
        canon.append(body)
        canon_str = "\n".join(canon)
        sig = hmac.new(self.skey.encode(), canon_str.encode(), hashlib.sha1).hexdigest()
        auth = f"{self.ikey}:{sig}"
        import base64
        return {"Date": now, "Authorization": f"Basic {base64.b64encode(auth.encode()).decode()}"}

    def _get(self, endpoint, params=None):
        params = params or {}
        headers = self._sign("GET", endpoint, params)
        resp = requests.get(f"https://{self.host}{endpoint}",
                            headers=headers, params=params)
        resp.raise_for_status()
        return resp.json()

    def list_users(self):
        return self._get("/admin/v1/users")

    def get_user(self, user_id):
        return self._get(f"/admin/v1/users/{user_id}")

    def list_auth_logs(self, mintime=None):
        params = {}
        if mintime:
            params["mintime"] = str(int(mintime))
        return self._get("/admin/v2/logs/authentication", params)

    def get_info_summary(self):
        return self._get("/admin/v1/info/summary")


def audit_mfa_coverage(users_data):
    """审计 MFA 注册覆盖率。"""
    users = users_data.get("response", [])
    total = len(users)
    enrolled = sum(1 for u in users if u.get("status") == "active" and u.get("phones"))
    bypass = sum(1 for u in users if u.get("status") == "bypass")
    disabled = sum(1 for u in users if u.get("status") == "disabled")
    no_device = [u["username"] for u in users if not u.get("phones") and u.get("status") == "active"]
    return {
        "total_users": total,
        "enrolled": enrolled,
        "bypass_mode": bypass,
        "disabled": disabled,
        "no_device": no_device[:20],
        "enrollment_rate": round(enrolled / max(total, 1) * 100, 1),
        "findings": [
            {"severity": "HIGH", "issue": f"{bypass} 个用户处于绕过模式"} if bypass else None,
            {"severity": "MEDIUM", "issue": f"{len(no_device)} 个用户没有 MFA 设备"} if no_device else None,
        ],
    }


def analyze_auth_logs(logs_data):
    """分析认证日志中的异常情况。"""
    logs = logs_data.get("response", {}).get("authlogs", [])
    denied = [l for l in logs if l.get("result") == "denied"]
    fraud = [l for l in logs if l.get("result") == "fraud"]
    return {
        "total_authentications": len(logs),
        "denied": len(denied),
        "fraud_reported": len(fraud),
        "top_denied_users": list(set(l.get("user", {}).get("name", "") for l in denied[:10])),
    }


def run_audit(ikey, skey, host):
    """执行 Duo MFA 审计。"""
    client = DuoAdminClient(ikey, skey, host)
    print(f"\n{'='*60}")
    print(f"  DUO MFA 配置审计")
    print(f"  主机：{host}")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    summary = client.get_info_summary()
    info = summary.get("response", {})
    print(f"--- 账户概要 ---")
    print(f"  用户数：{info.get('user_count', 0)}")
    print(f"  集成数：{info.get('integration_count', 0)}")

    users = client.list_users()
    coverage = audit_mfa_coverage(users)
    print(f"\n--- MFA 覆盖率 ---")
    print(f"  注册率：{coverage['enrollment_rate']}%")
    print(f"  绕过模式：{coverage['bypass_mode']}")
    print(f"  无设备：{len(coverage['no_device'])}")

    return {"summary": info, "coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description="Duo MFA 审计代理")
    parser.add_argument("--ikey", required=True, help="Duo 集成密钥")
    parser.add_argument("--skey", required=True, help="Duo 密钥")
    parser.add_argument("--host", required=True, help="Duo API 主机名")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_audit(args.ikey, args.skey, args.host)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
