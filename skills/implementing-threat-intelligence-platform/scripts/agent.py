#!/usr/bin/env python3
"""威胁情报平台 Agent - 通过 PyMISP 管理 MISP 事件、IOC 摄入和富化。"""

import json
import logging
import argparse
from datetime import datetime

import requests
from pymisp import PyMISP, MISPEvent, MISPAttribute, MISPTag

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def connect_misp(url, key, ssl=True):
    """通过 PyMISP 连接到 MISP 实例。"""
    misp = PyMISP(url, key, ssl=ssl)
    logger.info("已连接到 %s 的 MISP", url)
    return misp


def create_threat_event(misp, info, threat_level=2, distribution=1, analysis=0, tags=None):
    """为威胁活动创建新的 MISP 事件。"""
    event = MISPEvent()
    event.info = info
    event.threat_level_id = threat_level
    event.distribution = distribution
    event.analysis = analysis
    if tags:
        for tag_name in tags:
            tag = MISPTag()
            tag.name = tag_name
            event.add_tag(tag)
    result = misp.add_event(event, pythonify=True)
    logger.info("已创建 MISP 事件：%s（ID：%s）", info, result.id)
    return result


def add_iocs_to_event(misp, event_id, iocs):
    """向现有 MISP 事件添加 IOC 属性。"""
    type_map = {
        "ipv4": "ip-dst",
        "domain": "domain",
        "url": "url",
        "sha256": "sha256",
        "md5": "md5",
        "email": "email-src",
    }
    added = 0
    for ioc in iocs:
        ioc_type = type_map.get(ioc["type"], ioc["type"])
        attr = MISPAttribute()
        attr.type = ioc_type
        attr.value = ioc["value"]
        attr.to_ids = ioc.get("to_ids", True)
        attr.comment = ioc.get("comment", "")
        attr.category = ioc.get("category", "网络活动")
        misp.add_attribute(event_id, attr, pythonify=True)
        added += 1
    logger.info("已向事件 %s 添加 %d 个 IOC", event_id, added)
    return added


def ingest_urlhaus_feed(misp, event_id):
    """从 URLhaus 摄入最近的恶意 URL 到 MISP 事件。"""
    url = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/50/"
    resp = requests.post(url, timeout=30)
    data = resp.json()
    iocs = []
    for entry in data.get("urls", []):
        iocs.append({
            "type": "url",
            "value": entry["url"],
            "comment": f"URLhaus：{entry.get('threat', 'unknown')}",
            "to_ids": True,
            "category": "网络活动",
        })
    if iocs:
        add_iocs_to_event(misp, event_id, iocs)
    logger.info("已从 URLhaus 摄入 %d 个 URL", len(iocs))
    return len(iocs)


def ingest_feodotracker_feed(misp, event_id):
    """从 Feodo Tracker 摄入 C2 IP 到 MISP 事件。"""
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    resp = requests.get(url, timeout=30)
    iocs = []
    for entry in resp.json():
        iocs.append({
            "type": "ipv4",
            "value": entry["ip_address"],
            "comment": f"Feodo：{entry.get('malware', 'unknown')} 端口 {entry.get('port', '')}",
            "to_ids": True,
            "category": "网络活动",
        })
    if iocs:
        add_iocs_to_event(misp, event_id, iocs)
    logger.info("已从 Feodo Tracker 摄入 %d 个 C2 IP", len(iocs))
    return len(iocs)


def enrich_ip_virustotal(ip_address, api_key):
    """通过 VirusTotal API v3 富化 IP 地址。"""
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    resp = requests.get(url, headers={"x-apikey": api_key}, timeout=30)
    if resp.status_code == 200:
        attrs = resp.json()["data"]["attributes"]
        return {
            "ip": ip_address,
            "malicious": attrs.get("last_analysis_stats", {}).get("malicious", 0),
            "as_owner": attrs.get("as_owner", ""),
            "country": attrs.get("country", ""),
        }
    return {"ip": ip_address, "error": resp.status_code}


def enrich_event_iocs(misp, event_id, vt_api_key):
    """通过 VirusTotal 富化 MISP 事件中的所有 IP 属性。"""
    event = misp.get_event(event_id, pythonify=True)
    enriched = 0
    for attr in event.attributes:
        if attr.type == "ip-dst" and vt_api_key:
            vt_data = enrich_ip_virustotal(attr.value, vt_api_key)
            if vt_data.get("malicious", 0) > 0:
                attr.comment = f"{attr.comment} | VT：{vt_data['malicious']} 个恶意检测"
                misp.update_attribute(attr, pythonify=True)
                enriched += 1
    logger.info("已通过 VirusTotal 富化 %d 个属性", enriched)
    return enriched


def tag_with_mitre(misp, event_id, techniques):
    """用 MITRE ATT&CK 技术标识符标记 MISP 事件。"""
    event = misp.get_event(event_id, pythonify=True)
    for technique in techniques:
        tag = MISPTag()
        tag.name = f"misp-galaxy:mitre-attack-pattern=\"{technique}\""
        event.add_tag(tag)
    misp.update_event(event, pythonify=True)
    logger.info("已为事件 %s 标记 %d 个 MITRE 技术", event_id, len(techniques))


def search_correlated_events(misp, attribute_value):
    """在 MISP 中搜索包含特定属性值的事件。"""
    results = misp.search(value=attribute_value, pythonify=True)
    events = []
    for event in results:
        events.append({
            "event_id": event.id,
            "info": event.info,
            "date": str(event.date),
            "threat_level": event.threat_level_id,
        })
    logger.info("为 %s 找到 %d 个关联事件", attribute_value, len(events))
    return events


def export_stix_bundle(misp, event_id, output_path):
    """将 MISP 事件导出为 STIX 2.1 Bundle。"""
    stix_data = misp.get_stix_event(event_id)
    with open(output_path, "w") as f:
        json.dump(stix_data, f, indent=2)
    logger.info("已将事件 %s 的 STIX Bundle 导出至 %s", event_id, output_path)


def generate_report(event_id, feed_counts, enriched, correlations):
    """生成 TI 平台操作报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "event_id": event_id,
        "feed_ingestion": feed_counts,
        "enriched_attributes": enriched,
        "correlations_found": len(correlations),
    }
    total_iocs = sum(feed_counts.values())
    print(f"TI 平台报告：事件 {event_id}，已摄入 {total_iocs} 个 IOC，已富化 {enriched} 个")
    return report


def main():
    parser = argparse.ArgumentParser(description="威胁情报平台 Agent")
    parser.add_argument("--misp-url", required=True, help="MISP 实例 URL")
    parser.add_argument("--misp-key", required=True, help="MISP API 密钥")
    parser.add_argument("--event-info", default="自动化 TI Feed 摄入")
    parser.add_argument("--ingest-feeds", action="store_true")
    parser.add_argument("--vt-key", help="VirusTotal API 密钥用于富化")
    parser.add_argument("--no-ssl", action="store_true")
    parser.add_argument("--output", default="misp_report.json")
    args = parser.parse_args()

    misp = connect_misp(args.misp_url, args.misp_key, ssl=not args.no_ssl)
    event = create_threat_event(misp, args.event_info, tags=["tlp:green", "type:osint"])
    event_id = event.id

    feed_counts = {}
    if args.ingest_feeds:
        feed_counts["urlhaus"] = ingest_urlhaus_feed(misp, event_id)
        feed_counts["feodotracker"] = ingest_feodotracker_feed(misp, event_id)

    enriched = 0
    if args.vt_key:
        enriched = enrich_event_iocs(misp, event_id, args.vt_key)

    report = generate_report(event_id, feed_counts, enriched, [])
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()
