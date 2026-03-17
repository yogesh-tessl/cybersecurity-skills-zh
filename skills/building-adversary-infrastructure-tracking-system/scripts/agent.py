#!/usr/bin/env python3
"""对手基础设施追踪代理 - 利用被动 DNS 和证书透明度追踪威胁行为者基础设施。"""

import json
import logging
import argparse
from datetime import datetime
from collections import defaultdict

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def query_crtsh(domain):
    """查询 crt.sh 证书透明度获取域名证书。"""
    resp = requests.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=30)
    resp.raise_for_status()
    certs = resp.json()
    logger.info("crt.sh: 为 %s 找到 %d 个证书", domain, len(certs))
    return certs


def query_urlhaus(ioc, ioc_type="host"):
    """查询 URLhaus 获取恶意 URL 托管信息。"""
    resp = requests.post("https://urlhaus-api.abuse.ch/v1/host/", data={ioc_type: ioc}, timeout=15)
    resp.raise_for_status()
    return resp.json()


def query_threatfox(ioc):
    """查询 ThreatFox 获取 IOC 情报。"""
    resp = requests.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_ioc", "search_term": ioc}, timeout=15)
    resp.raise_for_status()
    return resp.json()


def pivot_on_certificate(cert_data):
    """基于证书数据枢纽发现相关基础设施。"""
    related_domains = set()
    issuers = defaultdict(list)
    for cert in cert_data:
        name_value = cert.get("name_value", "")
        for domain in name_value.split("\n"):
            domain = domain.strip().lstrip("*.")
            if domain:
                related_domains.add(domain)
        issuer = cert.get("issuer_name", "")
        issuers[issuer].append(cert.get("serial_number", ""))
    return {"related_domains": sorted(related_domains), "issuers": {k: len(v) for k, v in issuers.items()}}


def build_infrastructure_map(seed_iocs, ioc_types):
    """从种子 IOC 构建基础设施地图。"""
    infra_map = {"nodes": [], "edges": [], "iocs": {}}
    for ioc, itype in zip(seed_iocs, ioc_types):
        node = {"ioc": ioc, "type": itype, "sources": []}
        if itype == "domain":
            try:
                certs = query_crtsh(ioc)
                pivot = pivot_on_certificate(certs)
                node["ct_domains"] = pivot["related_domains"][:20]
                node["sources"].append("crt.sh")
                # 添加证书共享关系边
                for related in pivot["related_domains"][:5]:
                    infra_map["edges"].append({"from": ioc, "to": related, "relation": "shared_certificate"})
            except requests.RequestException as e:
                node["ct_error"] = str(e)
        try:
            urlhaus = query_urlhaus(ioc, "host" if itype == "domain" else "host")
            if urlhaus.get("query_status") == "ok" and urlhaus.get("urls"):
                node["urlhaus_urls"] = len(urlhaus.get("urls", []))
                node["sources"].append("urlhaus")
        except requests.RequestException:
            pass
        try:
            tf = query_threatfox(ioc)
            if tf.get("query_status") == "ok" and tf.get("data"):
                node["threatfox_hits"] = len(tf["data"])
                node["sources"].append("threatfox")
        except requests.RequestException:
            pass
        infra_map["nodes"].append(node)
        infra_map["iocs"][ioc] = node
    return infra_map


def generate_report(infra_map, seed_iocs):
    """生成基础设施追踪报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "seed_iocs": seed_iocs,
        "nodes_discovered": len(infra_map["nodes"]),
        "edges_discovered": len(infra_map["edges"]),
        "infrastructure_map": infra_map,
    }
    print(f"基础设施报告: {len(infra_map['nodes'])} 个节点, {len(infra_map['edges'])} 条边")
    return report


def main():
    parser = argparse.ArgumentParser(description="对手基础设施追踪代理")
    parser.add_argument("--iocs", nargs="+", required=True, help="种子 IOC（域名/IP）")
    parser.add_argument("--types", nargs="+", required=True, help="IOC 类型（domain/ip）")
    parser.add_argument("--output", default="infra_tracking_report.json", help="输出文件路径")
    args = parser.parse_args()

    infra_map = build_infrastructure_map(args.iocs, args.types)
    report = generate_report(infra_map, args.iocs)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    logger.info("报告已保存到 %s", args.output)


if __name__ == "__main__":
    main()
