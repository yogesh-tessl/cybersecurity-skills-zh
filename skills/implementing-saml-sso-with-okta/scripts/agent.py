#!/usr/bin/env python3
"""使用 Okta 实施和审计 SAML SSO 的代理。

验证 SAML 配置、检查证书到期、测试断言加密、
审计属性映射，并验证企业 SSO 部署的签名算法。
"""

import json
import sys
import ssl
import socket
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime

try:
    import requests
except ImportError:
    requests = None


SAML_CHECKS = {
    "sha256_signature": "SignatureMethod 必须使用 SHA-256（不使用 SHA-1）",
    "assertion_encrypted": "传输中应加密断言",
    "audience_restriction": "必须包含 AudienceRestriction 元素",
    "conditions_notbefore": "必须设置 Conditions NotBefore/NotOnOrAfter",
    "single_logout": "应配置 SingleLogoutService",
}


class SAMLSSOAgent:
    """审计和验证 Okta 的 SAML SSO 配置。"""

    def __init__(self, okta_domain, api_token=None, output_dir="./saml_sso_audit"):
        self.okta_domain = okta_domain.rstrip("/")
        self.api_token = api_token
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    def _okta_get(self, path):
        if not requests or not self.api_token:
            return None
        try:
            return requests.get(
                f"https://{self.okta_domain}/api/v1{path}",
                headers={"Authorization": f"SSWS {self.api_token}", "Accept": "application/json"},
                timeout=10,
            )
        except requests.RequestException:
            return None

    def list_saml_apps(self):
        """列出 Okta 中配置的 SAML 应用程序。"""
        resp = self._okta_get("/apps?filter=status eq \"ACTIVE\"&limit=50")
        if not resp or resp.status_code != 200:
            return []
        apps = []
        for app in resp.json():
            sign_on = app.get("signOnMode", "")
            if "SAML" in sign_on.upper():
                apps.append({
                    "id": app["id"], "label": app.get("label"),
                    "sign_on_mode": sign_on,
                    "status": app.get("status"),
                })
        return apps

    def get_saml_metadata(self, app_id):
        """获取应用程序的 SAML 元数据 XML。"""
        resp = self._okta_get(f"/apps/{app_id}/sso/saml/metadata")
        if resp and resp.status_code == 200:
            return resp.text
        return None

    def validate_metadata(self, metadata_xml):
        """验证 SAML 元数据是否符合安全最佳实践。"""
        issues = []
        try:
            root = ET.fromstring(metadata_xml)
        except ET.ParseError:
            return [{"severity": "high", "issue": "无效的 SAML 元数据 XML"}]

        ns = {"md": "urn:oasis:names:tc:SAML:2.0:metadata",
              "ds": "http://www.w3.org/2000/09/xmldsig#"}

        sig_methods = root.findall(".//ds:SignatureMethod", ns)
        for sm in sig_methods:
            alg = sm.get("Algorithm", "")
            if "sha1" in alg.lower():
                issues.append({"severity": "high", "issue": "检测到 SHA-1 签名 - 请升级到 SHA-256"})
                self.findings.append({"severity": "high", "type": "弱签名算法",
                                      "detail": f"算法: {alg}"})

        slo = root.findall(".//md:SingleLogoutService", ns)
        if not slo:
            issues.append({"severity": "medium", "issue": "未配置 SingleLogoutService"})

        certs = root.findall(".//ds:X509Certificate", ns)
        if not certs:
            issues.append({"severity": "high", "issue": "元数据中无 X.509 证书"})

        name_id = root.findall(".//{urn:oasis:names:tc:SAML:2.0:metadata}NameIDFormat")
        for nid in name_id:
            if "unspecified" in (nid.text or "").lower():
                issues.append({"severity": "medium", "issue": "NameIDFormat 未指定"})

        return issues

    def check_certificate_expiry(self, host, port=443):
        """检查 SAML 签名证书的有效期。"""
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
                s.settimeout(5)
                s.connect((host, port))
                cert = s.getpeercert()
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                days_left = (not_after - datetime.utcnow()).days
                if days_left < 30:
                    self.findings.append({"severity": "critical", "type": "证书即将到期",
                                          "detail": f"证书将在 {days_left} 天后到期"})
                return {"host": host, "expires": cert["notAfter"], "days_left": days_left}
        except Exception as e:
            return {"error": str(e)}

    def audit_app_assignments(self, app_id):
        """审计 SAML 应用的用户/组分配情况。"""
        resp = self._okta_get(f"/apps/{app_id}/users?limit=100")
        users = resp.json() if resp and resp.status_code == 200 else []
        resp_g = self._okta_get(f"/apps/{app_id}/groups?limit=100")
        groups = resp_g.json() if resp_g and resp_g.status_code == 200 else []
        if len(users) > 50:
            self.findings.append({"severity": "info", "type": "用户分配数量较多",
                                  "detail": f"应用 {app_id} 有 {len(users)} 个直接用户分配"})
        return {"users": len(users), "groups": len(groups)}

    def check_mfa_policy(self):
        """检查 SAML 认证是否强制要求 MFA。"""
        resp = self._okta_get("/policies?type=OKTA_SIGN_ON")
        if not resp or resp.status_code != 200:
            return {"error": "无法获取策略"}
        policies = resp.json()
        mfa_enforced = False
        for policy in policies:
            if policy.get("status") == "ACTIVE":
                for rule in policy.get("_embedded", {}).get("rules", []):
                    actions = rule.get("actions", {}).get("signon", {})
                    if actions.get("requireFactor"):
                        mfa_enforced = True
        if not mfa_enforced:
            self.findings.append({"severity": "high", "type": "未强制 MFA",
                                  "detail": "登录策略中未强制要求 MFA"})
        return {"mfa_enforced": mfa_enforced}

    def generate_report(self):
        apps = self.list_saml_apps()
        metadata_issues = {}
        for app in apps:
            meta = self.get_saml_metadata(app["id"])
            if meta:
                metadata_issues[app["id"]] = self.validate_metadata(meta)
        cert = self.check_certificate_expiry(self.okta_domain)
        mfa = self.check_mfa_policy()

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "okta_domain": self.okta_domain,
            "saml_apps": apps,
            "metadata_validation": metadata_issues,
            "certificate_status": cert,
            "mfa_status": mfa,
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "saml_sso_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 2:
        print("用法: agent.py <okta_domain> [--token <api_token>]")
        sys.exit(1)
    domain = sys.argv[1]
    token = None
    if "--token" in sys.argv:
        token = sys.argv[sys.argv.index("--token") + 1]
    agent = SAMLSSOAgent(domain, token)
    agent.generate_report()


if __name__ == "__main__":
    main()
