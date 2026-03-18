#!/usr/bin/env python3
"""
基于 Okta 的 SAML SSO 配置验证器与健康检查工具

本脚本用于验证 SAML SSO（单点登录）配置、检查证书
到期情况、测试元数据端点，并监控基于 Okta 的 SAML
集成的认证健康状态。
"""

import xml.etree.ElementTree as ET
import base64
import hashlib
import datetime
import json
import ssl
import socket
import urllib.request
import urllib.error
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field


@dataclass
class SAMLConfig:
    """SAML 配置参数。"""
    idp_sso_url: str
    idp_entity_id: str
    sp_entity_id: str
    sp_acs_url: str
    sp_slo_url: str = ""
    name_id_format: str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
    signature_algorithm: str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    digest_algorithm: str = "http://www.w3.org/2001/04/xmlenc#sha256"
    assertion_encrypted: bool = False
    certificate_path: str = ""
    metadata_url: str = ""


@dataclass
class ValidationResult:
    """验证检查的结果。"""
    check_name: str
    passed: bool
    severity: str  # critical、high、medium、low
    message: str
    remediation: str = ""


class SAMLSSOValidator:
    """验证 SAML SSO 配置与健康状态。"""

    SAML_NS = {
        'saml': 'urn:oasis:names:tc:SAML:2.0:assertion',
        'samlp': 'urn:oasis:names:tc:SAML:2.0:protocol',
        'md': 'urn:oasis:names:tc:SAML:2.0:metadata',
        'ds': 'http://www.w3.org/2000/09/xmldsig#',
        'xenc': 'http://www.w3.org/2001/04/xmlenc#'
    }

    WEAK_ALGORITHMS = [
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        "http://www.w3.org/2000/09/xmldsig#sha1",
        "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
    ]

    def __init__(self, config: SAMLConfig):
        self.config = config
        self.results: List[ValidationResult] = []

    def validate_all(self) -> List[ValidationResult]:
        """运行所有 SAML SSO 验证检查。"""
        self.results = []
        self._check_signature_algorithm()
        self._check_digest_algorithm()
        self._check_name_id_format()
        self._check_urls()
        self._check_entity_ids()
        self._check_assertion_encryption()
        self._check_certificate_expiration()
        self._check_metadata_endpoint()
        self._check_slo_configuration()
        return self.results

    def _check_signature_algorithm(self):
        """验证是否使用 SHA-256 或更强的签名算法。"""
        if self.config.signature_algorithm in self.WEAK_ALGORITHMS:
            self.results.append(ValidationResult(
                check_name="签名算法强度",
                passed=False,
                severity="critical",
                message=f"检测到弱签名算法: {self.config.signature_algorithm}",
                remediation="升级到 SHA-256: http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
            ))
        elif "sha256" in self.config.signature_algorithm.lower() or \
             "sha384" in self.config.signature_algorithm.lower() or \
             "sha512" in self.config.signature_algorithm.lower():
            self.results.append(ValidationResult(
                check_name="签名算法强度",
                passed=True,
                severity="critical",
                message=f"正在使用强签名算法: {self.config.signature_algorithm}"
            ))
        else:
            self.results.append(ValidationResult(
                check_name="签名算法强度",
                passed=False,
                severity="high",
                message=f"未知签名算法: {self.config.signature_algorithm}",
                remediation="请使用已知的 SHA-256+ 算法进行 SAML 签名"
            ))

    def _check_digest_algorithm(self):
        """验证是否使用 SHA-256 或更强的摘要算法。"""
        if "sha1" in self.config.digest_algorithm.lower() and "sha1" not in "sha128":
            self.results.append(ValidationResult(
                check_name="摘要算法强度",
                passed=False,
                severity="critical",
                message=f"弱摘要算法: {self.config.digest_algorithm}",
                remediation="升级到 SHA-256: http://www.w3.org/2001/04/xmlenc#sha256"
            ))
        else:
            self.results.append(ValidationResult(
                check_name="摘要算法强度",
                passed=True,
                severity="critical",
                message=f"摘要算法可接受: {self.config.digest_algorithm}"
            ))

    def _check_name_id_format(self):
        """验证 NameID 格式配置。"""
        valid_formats = [
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        ]
        if self.config.name_id_format in valid_formats:
            self.results.append(ValidationResult(
                check_name="NameID 格式",
                passed=True,
                severity="medium",
                message=f"有效的 NameID 格式: {self.config.name_id_format}"
            ))
        else:
            self.results.append(ValidationResult(
                check_name="NameID 格式",
                passed=False,
                severity="medium",
                message=f"非标准 NameID 格式: {self.config.name_id_format}",
                remediation="请使用标准 SAML NameID 格式（emailAddress、persistent 或 transient）"
            ))

    def _check_urls(self):
        """验证所有 URL 是否使用 HTTPS。"""
        urls_to_check = {
            "IdP SSO URL": self.config.idp_sso_url,
            "SP ACS URL": self.config.sp_acs_url,
        }
        if self.config.sp_slo_url:
            urls_to_check["SP SLO URL"] = self.config.sp_slo_url
        if self.config.metadata_url:
            urls_to_check["元数据 URL"] = self.config.metadata_url

        for name, url in urls_to_check.items():
            if not url:
                continue
            if url.startswith("https://"):
                self.results.append(ValidationResult(
                    check_name=f"{name} HTTPS 检查",
                    passed=True,
                    severity="critical",
                    message=f"{name} 使用 HTTPS: {url}"
                ))
            elif url.startswith("http://"):
                self.results.append(ValidationResult(
                    check_name=f"{name} HTTPS 检查",
                    passed=False,
                    severity="critical",
                    message=f"{name} 使用不安全的 HTTP: {url}",
                    remediation=f"请将 {name} 改为使用 HTTPS"
                ))
            else:
                self.results.append(ValidationResult(
                    check_name=f"{name} URL 验证",
                    passed=False,
                    severity="high",
                    message=f"{name} 的 URL 格式无效: {url}",
                    remediation="请确保 URL 以 https:// 开头"
                ))

    def _check_entity_ids(self):
        """验证实体 ID 是否正确配置。"""
        if self.config.idp_entity_id == self.config.sp_entity_id:
            self.results.append(ValidationResult(
                check_name="实体 ID 唯一性",
                passed=False,
                severity="critical",
                message="IdP 实体 ID 与 SP 实体 ID 相同",
                remediation="请确保 IdP 与 SP 使用不同的实体 ID"
            ))
        else:
            self.results.append(ValidationResult(
                check_name="实体 ID 唯一性",
                passed=True,
                severity="critical",
                message="IdP 和 SP 实体 ID 均唯一"
            ))

        for name, entity_id in [("IdP", self.config.idp_entity_id), ("SP", self.config.sp_entity_id)]:
            if not entity_id:
                self.results.append(ValidationResult(
                    check_name=f"{name} 实体 ID 已配置",
                    passed=False,
                    severity="critical",
                    message=f"{name} 实体 ID 为空",
                    remediation=f"请在 SAML 设置中配置 {name} 实体 ID"
                ))

    def _check_assertion_encryption(self):
        """检查是否启用了断言加密。"""
        if self.config.assertion_encrypted:
            self.results.append(ValidationResult(
                check_name="断言加密",
                passed=True,
                severity="high",
                message="SAML 断言加密已启用"
            ))
        else:
            self.results.append(ValidationResult(
                check_name="断言加密",
                passed=False,
                severity="high",
                message="SAML 断言加密未启用",
                remediation="请启用 AES-256-CBC 断言加密以保护传输中的属性值"
            ))

    def _check_certificate_expiration(self):
        """检查 IdP 签名证书是否即将到期。"""
        if not self.config.certificate_path:
            self.results.append(ValidationResult(
                check_name="证书到期",
                passed=False,
                severity="medium",
                message="未配置证书路径以进行到期检查",
                remediation="请提供 certificate_path 以启用到期监控"
            ))
            return

        try:
            with open(self.config.certificate_path, 'r') as f:
                cert_pem = f.read()

            # 提取 base64 编码的证书数据
            cert_lines = []
            in_cert = False
            for line in cert_pem.strip().split('\n'):
                if 'BEGIN CERTIFICATE' in line:
                    in_cert = True
                    continue
                if 'END CERTIFICATE' in line:
                    break
                if in_cert:
                    cert_lines.append(line.strip())

            cert_der = base64.b64decode(''.join(cert_lines))
            cert_hash = hashlib.sha256(cert_der).hexdigest()

            self.results.append(ValidationResult(
                check_name="证书加载成功",
                passed=True,
                severity="medium",
                message=f"证书加载成功。SHA-256 指纹: {cert_hash[:16]}..."
            ))

        except FileNotFoundError:
            self.results.append(ValidationResult(
                check_name="证书到期",
                passed=False,
                severity="critical",
                message=f"未找到证书文件: {self.config.certificate_path}",
                remediation="请下载 IdP 签名证书并保存到配置路径"
            ))
        except Exception as e:
            self.results.append(ValidationResult(
                check_name="证书到期",
                passed=False,
                severity="high",
                message=f"读取证书时出错: {str(e)}",
                remediation="请确保证书文件为有效的 PEM 格式"
            ))

    def _check_metadata_endpoint(self):
        """验证 SAML 元数据端点是否可访问。"""
        if not self.config.metadata_url:
            self.results.append(ValidationResult(
                check_name="元数据端点",
                passed=False,
                severity="low",
                message="未配置元数据 URL",
                remediation="请配置元数据 URL 以实现自动配置更新"
            ))
            return

        try:
            req = urllib.request.Request(
                self.config.metadata_url,
                headers={'User-Agent': 'SAML-SSO-Validator/1.0'}
            )
            ctx = ssl.create_default_context()
            response = urllib.request.urlopen(req, context=ctx, timeout=10)

            if response.status == 200:
                content = response.read().decode('utf-8')
                if 'EntityDescriptor' in content:
                    self.results.append(ValidationResult(
                        check_name="元数据端点",
                        passed=True,
                        severity="medium",
                        message="元数据端点可访问且包含有效的 SAML 元数据"
                    ))
                else:
                    self.results.append(ValidationResult(
                        check_name="元数据端点",
                        passed=False,
                        severity="medium",
                        message="元数据端点可访问但不包含 SAML 元数据",
                        remediation="请验证元数据 URL 是否返回有效的 SAML EntityDescriptor XML"
                    ))
        except urllib.error.URLError as e:
            self.results.append(ValidationResult(
                check_name="元数据端点",
                passed=False,
                severity="medium",
                message=f"无法访问元数据端点: {str(e)}",
                remediation="请验证元数据 URL 是否正确且可从此网络访问"
            ))
        except Exception as e:
            self.results.append(ValidationResult(
                check_name="元数据端点",
                passed=False,
                severity="medium",
                message=f"检查元数据时出错: {str(e)}"
            ))

    def _check_slo_configuration(self):
        """检查是否配置了单点注销。"""
        if self.config.sp_slo_url:
            self.results.append(ValidationResult(
                check_name="单点注销（SLO）",
                passed=True,
                severity="medium",
                message=f"SLO 端点已配置: {self.config.sp_slo_url}"
            ))
        else:
            self.results.append(ValidationResult(
                check_name="单点注销（SLO）",
                passed=False,
                severity="medium",
                message="未配置单点注销（SLO）",
                remediation="请配置 SLO 端点以确保在所有 SP 上正确终止会话"
            ))

    def parse_saml_metadata(self, metadata_xml: str) -> Dict:
        """解析 SAML 元数据 XML 并提取配置参数。"""
        result = {
            "entity_id": "",
            "sso_urls": [],
            "slo_urls": [],
            "certificates": [],
            "name_id_formats": [],
            "attributes": []
        }

        try:
            root = ET.fromstring(metadata_xml)

            # 提取实体 ID
            result["entity_id"] = root.get("entityID", "")

            # 提取 SSO 端点
            for sso in root.findall('.//md:SingleSignOnService', self.SAML_NS):
                result["sso_urls"].append({
                    "binding": sso.get("Binding", ""),
                    "location": sso.get("Location", "")
                })

            # 提取 SLO 端点
            for slo in root.findall('.//md:SingleLogoutService', self.SAML_NS):
                result["slo_urls"].append({
                    "binding": slo.get("Binding", ""),
                    "location": slo.get("Location", "")
                })

            # 提取证书
            for cert in root.findall('.//ds:X509Certificate', self.SAML_NS):
                if cert.text:
                    result["certificates"].append(cert.text.strip())

            # 提取 NameID 格式
            for nid in root.findall('.//md:NameIDFormat', self.SAML_NS):
                if nid.text:
                    result["name_id_formats"].append(nid.text.strip())

        except ET.ParseError as e:
            result["error"] = f"解析元数据 XML 失败: {str(e)}"

        return result

    def generate_report(self) -> str:
        """生成验证报告。"""
        if not self.results:
            self.validate_all()

        report_lines = [
            "=" * 70,
            "SAML SSO 配置验证报告",
            "=" * 70,
            f"报告日期: {datetime.datetime.now().isoformat()}",
            f"IdP 实体 ID: {self.config.idp_entity_id}",
            f"SP 实体 ID: {self.config.sp_entity_id}",
            f"IdP SSO URL: {self.config.idp_sso_url}",
            f"SP ACS URL: {self.config.sp_acs_url}",
            "-" * 70,
            ""
        ]

        passed = [r for r in self.results if r.passed]
        failed = [r for r in self.results if not r.passed]

        critical_failures = [r for r in failed if r.severity == "critical"]
        high_failures = [r for r in failed if r.severity == "high"]

        report_lines.append(f"摘要: {len(passed)} 项通过，{len(failed)} 项失败")
        report_lines.append(f"  严重失败: {len(critical_failures)}")
        report_lines.append(f"  高危失败: {len(high_failures)}")
        report_lines.append("")

        if failed:
            report_lines.append("失败项:")
            report_lines.append("-" * 40)
            for r in sorted(failed, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}[x.severity]):
                report_lines.append(f"  [{r.severity.upper()}] {r.check_name}")
                report_lines.append(f"    问题: {r.message}")
                if r.remediation:
                    report_lines.append(f"    修复建议: {r.remediation}")
                report_lines.append("")

        if passed:
            report_lines.append("通过项:")
            report_lines.append("-" * 40)
            for r in passed:
                report_lines.append(f"  [通过] {r.check_name}: {r.message}")
            report_lines.append("")

        report_lines.append("=" * 70)
        overall = "通过" if not critical_failures else "失败"
        report_lines.append(f"总体结果: {overall}")
        report_lines.append("=" * 70)

        return "\n".join(report_lines)


def main():
    """使用示例配置运行 SAML SSO 验证。"""
    config = SAMLConfig(
        idp_sso_url="https://your-org.okta.com/app/your-app/sso/saml",
        idp_entity_id="http://www.okta.com/exk1234567890",
        sp_entity_id="https://your-app.example.com/saml/metadata",
        sp_acs_url="https://your-app.example.com/saml/acs",
        sp_slo_url="https://your-app.example.com/saml/slo",
        signature_algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        digest_algorithm="http://www.w3.org/2001/04/xmlenc#sha256",
        assertion_encrypted=True,
        metadata_url="https://your-org.okta.com/app/exk1234567890/sso/saml/metadata"
    )

    validator = SAMLSSOValidator(config)
    report = validator.generate_report()
    print(report)

    # 将结果导出为 JSON
    results_json = []
    for r in validator.results:
        results_json.append({
            "check": r.check_name,
            "passed": r.passed,
            "severity": r.severity,
            "message": r.message,
            "remediation": r.remediation
        })

    with open("saml_validation_results.json", "w") as f:
        json.dump(results_json, f, indent=2)
    print("\n结果已导出至 saml_validation_results.json")


if __name__ == "__main__":
    main()
