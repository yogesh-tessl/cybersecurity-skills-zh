#!/usr/bin/env python3
"""IOC 去毒（Defanging）与共享流水线 Agent - 对 IOC 进行去毒、富化并以 STIX 格式共享。"""

import json
import logging
import argparse
import os
import re
from datetime import datetime

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

IOC_PATTERNS = {
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"),
    "url": re.compile(r"https?://[^\s\"'<>]+"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "email": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
}

EXCLUSION_DOMAINS = {"example.com", "example.org", "example.net", "localhost", "schema.org",
                     "w3.org", "microsoft.com", "google.com", "github.com"}


def extract_iocs(text):
    """从原始文本中提取失陷指标（IOC）。"""
    results = {}
    for ioc_type, pattern in IOC_PATTERNS.items():
        matches = set(pattern.findall(text))
        if ioc_type == "domain":
            matches = {m for m in matches if m.split(".")[-1] not in {"py", "js", "json", "xml", "yml"}
                       and m not in EXCLUSION_DOMAINS and not any(excl in m for excl in EXCLUSION_DOMAINS)}
        results[ioc_type] = list(matches)
    logger.info("已提取 IOC：%s", {k: len(v) for k, v in results.items()})
    return results


def defang_ioc(value, ioc_type):
    """对 IOC 进行去毒（Defang）处理，用于安全共享。"""
    if ioc_type == "ipv4":
        return value.replace(".", "[.]")
    elif ioc_type in ("domain", "email"):
        return value.replace(".", "[.]")
    elif ioc_type == "url":
        return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
    return value


def refang_ioc(value, ioc_type):
    """将去毒后的 IOC 还原（Refang）为原始形式。"""
    if ioc_type in ("ipv4", "domain", "email"):
        return value.replace("[.]", ".")
    elif ioc_type == "url":
        return value.replace("hxxp://", "http://").replace("hxxps://", "https://").replace("[.]", ".")
    return value


def enrich_ioc(value, ioc_type, vt_key=None, abuseipdb_key=None):
    """从 VirusTotal 和 AbuseIPDB 富化（Enrich）IOC 威胁情报。"""
    vt_key = vt_key or os.environ.get("VT_API_KEY", "")
    abuseipdb_key = abuseipdb_key or os.environ.get("ABUSEIPDB_KEY", "")
    enrichment = {"value": value, "type": ioc_type, "sources": []}
    if ioc_type in ("md5", "sha256") and vt_key:
        try:
            resp = requests.get(f"https://www.virustotal.com/api/v3/files/{value}",
                                headers={"x-apikey": vt_key}, timeout=10)
            if resp.status_code == 200:
                data = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                enrichment["vt_malicious"] = data.get("malicious", 0)
                enrichment["sources"].append("virustotal")
        except requests.RequestException:
            pass
    elif ioc_type == "ipv4" and abuseipdb_key:
        try:
            resp = requests.get("https://api.abuseipdb.com/api/v2/check",
                                params={"ipAddress": value, "maxAgeInDays": 90},
                                headers={"Key": abuseipdb_key, "Accept": "application/json"}, timeout=10)
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                enrichment["abuse_score"] = data.get("abuseConfidenceScore", 0)
                enrichment["sources"].append("abuseipdb")
        except requests.RequestException:
            pass
    return enrichment


def to_stix_bundle(iocs):
    """将 IOC 转换为 STIX 2.1 Bundle 以供共享。"""
    objects = []
    stix_type_map = {"ipv4": "ipv4-addr", "domain": "domain-name", "url": "url",
                     "md5": "file", "sha256": "file", "email": "email-addr"}
    for ioc_type, values in iocs.items():
        for value in values:
            stype = stix_type_map.get(ioc_type)
            if not stype:
                continue
            indicator = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{hash(value) % (10**12):012d}",
                "created": datetime.utcnow().isoformat() + "Z",
                "pattern_type": "stix",
                "pattern": f"[{stype}:value = '{value}']" if stype != "file"
                           else f"[file:hashes.'{ioc_type.upper()}' = '{value}']",
                "valid_from": datetime.utcnow().isoformat() + "Z",
                "labels": ["malicious-activity"],
            }
            objects.append(indicator)
    bundle = {"type": "bundle", "id": f"bundle--{hash(str(iocs)) % (10**12):012d}",
              "objects": objects}
    logger.info("已创建包含 %d 个指标的 STIX Bundle", len(objects))
    return bundle


def defang_all(iocs):
    """对所有提取的 IOC 进行去毒处理。"""
    defanged = {}
    for ioc_type, values in iocs.items():
        defanged[ioc_type] = [{"original": v, "defanged": defang_ioc(v, ioc_type)} for v in values]
    return defanged


def generate_report(iocs, defanged, stix_bundle):
    """生成 IOC 共享流水线报告。"""
    total = sum(len(v) for v in iocs.values())
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "total_iocs": total,
        "by_type": {k: len(v) for k, v in iocs.items()},
        "defanged_iocs": defanged,
        "stix_indicator_count": len(stix_bundle.get("objects", [])),
        "stix_bundle": stix_bundle,
    }
    print(f"IOC 流水线报告：提取 {total} 个 IOC，生成 {len(stix_bundle.get('objects', []))} 个 STIX 指标")
    return report


def main():
    parser = argparse.ArgumentParser(description="IOC 去毒与共享流水线")
    parser.add_argument("--input-file", required=True, help="包含 IOC 的文本文件")
    parser.add_argument("--enrich", action="store_true", help="使用威胁情报富化 IOC")
    parser.add_argument("--vt-key", default=os.environ.get("VT_API_KEY", ""), help="VirusTotal API 密钥")
    parser.add_argument("--abuseipdb-key", default=os.environ.get("ABUSEIPDB_KEY", ""), help="AbuseIPDB API 密钥")
    parser.add_argument("--output", default="ioc_pipeline_report.json")
    args = parser.parse_args()

    with open(args.input_file) as f:
        text = f.read()

    iocs = extract_iocs(text)
    defanged = defang_all(iocs)
    stix_bundle = to_stix_bundle(iocs)

    if args.enrich:
        enrichments = []
        for ioc_type, values in iocs.items():
            for value in values[:10]:
                enrichments.append(enrich_ioc(value, ioc_type, args.vt_key, args.abuseipdb_key))
        logger.info("已富化 %d 个 IOC", len(enrichments))

    report = generate_report(iocs, defanged, stix_bundle)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存到 %s", args.output)


if __name__ == "__main__":
    main()
