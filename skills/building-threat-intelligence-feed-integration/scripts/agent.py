#!/usr/bin/env python3
"""威胁情报源集成代理 - 接入 STIX/TAXII 和开源 TI 源。"""

import json
import logging
import argparse
import hashlib
from datetime import datetime, timedelta

import requests
from taxii2client.v21 import Server, Collection
from stix2 import Indicator, Bundle, parse

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def ingest_taxii_feed(taxii_url, collection_url, username, password, hours_back=24):
    """从 TAXII 2.1 服务器集合接入指标。"""
    added_after = (datetime.utcnow() - timedelta(hours=hours_back)).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z"
    )
    collection = Collection(collection_url, user=username, password=password)
    response = collection.get_objects(added_after=added_after, type=["indicator"])
    indicators = []
    for obj in response.get("objects", []):
        indicator = parse(obj)
        indicators.append({
            "id": str(indicator.id),
            "pattern": indicator.pattern,
            "valid_from": str(indicator.valid_from),
            "source": "taxii",
        })
    logger.info("从 TAXII 源接入了 %d 个指标", len(indicators))
    return indicators


def ingest_urlhaus_feed():
    """从 Abuse.ch URLhaus 接入近期恶意 URL。"""
    url = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/"
    resp = requests.post(url, timeout=30)
    data = resp.json()
    indicators = []
    for entry in data.get("urls", []):
        indicators.append({
            "type": "url",
            "value": entry["url"],
            "threat": entry.get("threat", "unknown"),
            "status": entry.get("url_status", "unknown"),
            "tags": entry.get("tags", []),
            "source": "urlhaus",
        })
    logger.info("从 URLhaus 接入了 %d 条 URL", len(indicators))
    return indicators


def ingest_feodotracker():
    """从 Abuse.ch Feodo Tracker 接入 C2 IP 封锁列表。"""
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    resp = requests.get(url, timeout=30)
    indicators = []
    for entry in resp.json():
        indicators.append({
            "type": "ipv4",
            "value": entry["ip_address"],
            "port": entry.get("port"),
            "malware": entry.get("malware", "unknown"),
            "first_seen": entry.get("first_seen"),
            "source": "feodotracker",
        })
    logger.info("从 Feodo Tracker 接入了 %d 个 C2 IP", len(indicators))
    return indicators


def normalize_to_stix(indicators):
    """将原始指标转换为 STIX 2.1 Indicator 对象。"""
    pattern_map = {
        "ipv4": lambda v: f"[ipv4-addr:value = '{v}']",
        "domain": lambda v: f"[domain-name:value = '{v}']",
        "url": lambda v: f"[url:value = '{v}']",
        "sha256": lambda v: f"[file:hashes.'SHA-256' = '{v}']",
    }
    stix_objects = []
    for ioc in indicators:
        ioc_type = ioc.get("type", "url")
        pattern_fn = pattern_map.get(ioc_type, pattern_map["url"])
        stix_ind = Indicator(
            name=f"{ioc_type}: {ioc['value']}",
            pattern=pattern_fn(ioc["value"]),
            pattern_type="stix",
            valid_from=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            labels=[ioc.get("source", "unknown")],
        )
        stix_objects.append(stix_ind)
    logger.info("已将 %d 个指标规范化为 STIX 2.1", len(stix_objects))
    return stix_objects


def deduplicate(indicators):
    """通过 type:value 哈希对跨源指标进行去重。"""
    seen = set()
    unique = []
    for ioc in indicators:
        key = hashlib.sha256(f"{ioc.get('type', '')}:{ioc['value']}".encode()).hexdigest()
        if key not in seen:
            seen.add(key)
            unique.append(ioc)
    logger.info("去重结果：%d -> %d 个唯一指标", len(indicators), len(unique))
    return unique


def export_stix_bundle(stix_objects, output_path):
    """将 STIX 2.1 bundle 导出为 JSON 文件。"""
    bundle = Bundle(objects=stix_objects)
    with open(output_path, "w") as f:
        f.write(bundle.serialize(pretty=True))
    logger.info("STIX bundle 已导出至 %s（%d 个指标）", output_path, len(stix_objects))


def push_to_splunk_ti(splunk_url, session_key, indicators):
    """将指标推送至 Splunk ES 威胁情报框架。"""
    headers = {"Authorization": f"Splunk {session_key}"}
    pushed = 0
    for ioc in indicators:
        data = {"ip": ioc["value"], "description": f"{ioc.get('source')}: {ioc['value']}"}
        resp = requests.post(
            f"{splunk_url}/services/data/threat_intel/item/ip_intel",
            headers=headers, data=data, verify=False,
        )
        if resp.status_code == 201:
            pushed += 1
    logger.info("已向 Splunk TI 推送 %d 个指标", pushed)


def main():
    parser = argparse.ArgumentParser(description="威胁情报源集成代理")
    parser.add_argument("--taxii-url", help="TAXII 2.1 服务器 URL")
    parser.add_argument("--taxii-collection", help="TAXII 集合 URL")
    parser.add_argument("--taxii-user", help="TAXII 用户名")
    parser.add_argument("--taxii-pass", help="TAXII 密码")
    parser.add_argument("--urlhaus", action="store_true", help="接入 URLhaus 源")
    parser.add_argument("--feodo", action="store_true", help="接入 Feodo Tracker 源")
    parser.add_argument("--output", default="ti_bundle.json", help="STIX bundle 输出路径")
    args = parser.parse_args()

    all_indicators = []

    if args.taxii_url and args.taxii_collection:
        taxii_iocs = ingest_taxii_feed(
            args.taxii_url, args.taxii_collection, args.taxii_user, args.taxii_pass
        )
        all_indicators.extend(taxii_iocs)

    if args.urlhaus:
        all_indicators.extend(ingest_urlhaus_feed())

    if args.feodo:
        all_indicators.extend(ingest_feodotracker())

    unique = deduplicate(all_indicators)
    stix_objects = normalize_to_stix(unique)
    export_stix_bundle(stix_objects, args.output)
    logger.info("源集成完成：共 %d 个指标", len(unique))


if __name__ == "__main__":
    main()
