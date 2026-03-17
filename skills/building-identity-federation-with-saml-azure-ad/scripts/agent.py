#!/usr/bin/env python3
"""SAML Azure AD 联合代理 - 配置并验证与 Azure AD 的 SAML SSO。"""

import json
import logging
import argparse
import xml.etree.ElementTree as ET
from datetime import datetime

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def fetch_federation_metadata(tenant_id):
    """获取 Azure AD SAML 联合元数据。"""
    url = f"https://login.microsoftonline.com/{tenant_id}/federationmetadata/2007-06/federationmetadata.xml"
    resp = requests.get(url, timeout=15)
    resp.raise_for_status()
    logger.info("已获取租户 %s 的联合元数据", tenant_id)
    return resp.text


def parse_metadata(xml_text):
    """解析 SAML 联合元数据 XML。"""
    ns = {"md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#"}
    root = ET.fromstring(xml_text)
    idp_desc = root.find(".//md:IDPSSODescriptor", ns)
    sso_services = []
    if idp_desc is not None:
        for sso in idp_desc.findall("md:SingleSignOnService", ns):
            sso_services.append({"binding": sso.get("Binding"), "location": sso.get("Location")})
    certs = []
    for cert_elem in root.findall(".//ds:X509Certificate", ns):
        if cert_elem.text:
            certs.append(cert_elem.text.strip()[:100] + "...")
    entity_id = root.get("entityID", "")
    return {"entity_id": entity_id, "sso_services": sso_services, "certificates": certs}


def generate_sp_metadata(entity_id, acs_url, slo_url=None):
    """生成服务提供商 SAML 元数据。"""
    metadata = {
        "entityID": entity_id,
        "assertionConsumerService": {"binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", "location": acs_url},
        "nameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    }
    if slo_url:
        metadata["singleLogoutService"] = {"binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", "location": slo_url}
    return metadata


def validate_configuration(idp_metadata, sp_config):
    """验证 SAML 联合配置。"""
    findings = []
    if not idp_metadata.get("sso_services"):
        findings.append({"issue": "IdP 元数据中无 SSO 服务", "severity": "critical"})
    if not idp_metadata.get("certificates"):
        findings.append({"issue": "元数据中无签名证书", "severity": "critical"})
    if not sp_config.get("assertionConsumerService", {}).get("location", "").startswith("https://"):
        findings.append({"issue": "ACS URL 未使用 HTTPS", "severity": "high"})
    http_redirect = any("HTTP-Redirect" in s.get("binding", "") for s in idp_metadata.get("sso_services", []))
    http_post = any("HTTP-POST" in s.get("binding", "") for s in idp_metadata.get("sso_services", []))
    if not http_post:
        findings.append({"issue": "HTTP-POST 绑定不可用", "severity": "medium"})
    return {"valid": len([f for f in findings if f["severity"] == "critical"]) == 0, "findings": findings}


def generate_report(idp_metadata, sp_config, validation):
    """生成 SAML 联合报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "idp_metadata": idp_metadata,
        "sp_configuration": sp_config,
        "validation": validation,
    }
    status = "有效" if validation["valid"] else "无效"
    print(f"SAML 报告：{status}，{len(validation['findings'])} 个发现项")
    return report


def main():
    parser = argparse.ArgumentParser(description="SAML Azure AD 联合代理")
    parser.add_argument("--tenant-id", required=True, help="Azure AD 租户 ID")
    parser.add_argument("--sp-entity-id", required=True, help="服务提供商实体 ID")
    parser.add_argument("--acs-url", required=True, help="断言使用者服务 URL")
    parser.add_argument("--slo-url", help="单点注销 URL")
    parser.add_argument("--output", default="saml_report.json")
    args = parser.parse_args()

    xml_text = fetch_federation_metadata(args.tenant_id)
    idp_metadata = parse_metadata(xml_text)
    sp_config = generate_sp_metadata(args.sp_entity_id, args.acs_url, args.slo_url)
    validation = validate_configuration(idp_metadata, sp_config)

    report = generate_report(idp_metadata, sp_config, validation)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()
