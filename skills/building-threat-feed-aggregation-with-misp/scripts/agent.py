#!/usr/bin/env python3
"""威胁情报（Threat Intelligence）Feed 聚合 Agent - 使用 MISP 聚合并关联威胁情报 Feed。"""

import json
import logging
import argparse
from datetime import datetime, timedelta
from collections import defaultdict

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def misp_request(url, key, endpoint, method="GET", data=None):
    """发起经过认证的 MISP API 请求。"""
    headers = {"Authorization": key, "Accept": "application/json", "Content-Type": "application/json"}
    full_url = f"{url}/{endpoint}"
    try:
        if method == "GET":
            resp = requests.get(full_url, headers=headers, timeout=30, verify=False)
        else:
            resp = requests.post(full_url, headers=headers, json=data or {}, timeout=30, verify=False)
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException as e:
        logger.error("MISP 请求失败：%s", e)
        return {"error": str(e)}


def list_feeds(url, key):
    """列出已配置的 MISP Feed。"""
    data = misp_request(url, key, "feeds/index", method="POST")
    feeds = data if isinstance(data, list) else data.get("Feed", [])
    result = []
    for feed in feeds:
        f = feed.get("Feed", feed) if isinstance(feed, dict) and "Feed" in feed else feed
        result.append({"id": f.get("id"), "name": f.get("name"), "provider": f.get("provider"),
                       "url": f.get("url"), "enabled": f.get("enabled"), "source_format": f.get("source_format"),
                       "caching_enabled": f.get("caching_enabled")})
    logger.info("已找到 %d 个已配置的 Feed", len(result))
    return result


def fetch_feed_data(url, key, feed_id):
    """获取并缓存指定 Feed 的数据。"""
    result = misp_request(url, key, f"feeds/cacheFeeds/{feed_id}", method="POST")
    logger.info("已缓存 Feed %s", feed_id)
    return result


def search_attributes(url, key, attr_type=None, value=None, last_days=30):
    """跨所有事件搜索 MISP 属性。"""
    search_body = {"returnFormat": "json", "limit": 1000, "last": f"{last_days}d"}
    if attr_type:
        search_body["type"] = attr_type
    if value:
        search_body["value"] = value
    data = misp_request(url, key, "attributes/restSearch", method="POST", data=search_body)
    attributes = data.get("response", {}).get("Attribute", [])
    logger.info("已找到 %d 个属性（类型=%s，近 %d 天）", len(attributes), attr_type, last_days)
    return attributes


def aggregate_feed_statistics(url, key, last_days=30):
    """汇总所有 Feed 的统计数据。"""
    events_data = misp_request(url, key, "events/restSearch", method="POST",
                                data={"returnFormat": "json", "limit": 500, "last": f"{last_days}d"})
    events = events_data.get("response", [])
    stats = {"total_events": len(events), "by_threat_level": defaultdict(int),
             "by_org": defaultdict(int), "by_tag": defaultdict(int), "attribute_types": defaultdict(int)}
    threat_levels = {"1": "High", "2": "Medium", "3": "Low", "4": "Undefined"}
    for event_wrap in events:
        event = event_wrap.get("Event", event_wrap)
        tl = threat_levels.get(str(event.get("threat_level_id", 4)), "Undefined")
        stats["by_threat_level"][tl] += 1
        org = event.get("Orgc", {}).get("name", "Unknown")
        stats["by_org"][org] += 1
        for tag in event.get("Tag", []):
            stats["by_tag"][tag.get("name", "")] += 1
        for attr in event.get("Attribute", []):
            stats["attribute_types"][attr.get("type", "unknown")] += 1
    return {k: dict(v) if isinstance(v, defaultdict) else v for k, v in stats.items()}


def correlate_across_feeds(url, key, ioc_value):
    """在所有 Feed 事件中关联（Correlate）一个 IOC。"""
    data = misp_request(url, key, "attributes/restSearch", method="POST",
                        data={"returnFormat": "json", "value": ioc_value, "limit": 100})
    attributes = data.get("response", {}).get("Attribute", [])
    correlations = []
    seen_events = set()
    for attr in attributes:
        event_id = attr.get("event_id")
        if event_id not in seen_events:
            seen_events.add(event_id)
            correlations.append({"event_id": event_id, "type": attr.get("type"), "category": attr.get("category"),
                                 "comment": attr.get("comment", "")[:100]})
    logger.info("IOC '%s' 出现在 %d 个事件中", ioc_value, len(correlations))
    return correlations


def assess_feed_health(feeds):
    """评估已配置 Feed 的健康状态和覆盖情况。"""
    total = len(feeds)
    enabled = sum(1 for f in feeds if f.get("enabled"))
    cached = sum(1 for f in feeds if f.get("caching_enabled"))
    return {"total_feeds": total, "enabled": enabled, "disabled": total - enabled,
            "caching_enabled": cached, "health_score": round(enabled / total * 100, 1) if total else 0}


def generate_report(feeds, stats, feed_health):
    """生成威胁情报 Feed 聚合报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "feed_inventory": feeds,
        "feed_health": feed_health,
        "aggregated_statistics": stats,
    }
    print(f"FEED 报告：{feed_health['total_feeds']} 个 Feed，{feed_health['enabled']} 个已启用，"
          f"{stats.get('total_events', 0)} 个事件")
    return report


def main():
    parser = argparse.ArgumentParser(description="使用 MISP 聚合威胁情报 Feed")
    parser.add_argument("--url", required=True, help="MISP 实例 URL")
    parser.add_argument("--key", required=True, help="MISP API 密钥")
    parser.add_argument("--days", type=int, default=30, help="回溯天数")
    parser.add_argument("--correlate", help="需要跨 Feed 关联的 IOC 值")
    parser.add_argument("--output", default="feed_aggregation_report.json")
    args = parser.parse_args()

    feeds = list_feeds(args.url, args.key)
    stats = aggregate_feed_statistics(args.url, args.key, args.days)
    feed_health = assess_feed_health(feeds)
    report = generate_report(feeds, stats, feed_health)
    if args.correlate:
        report["correlation_results"] = correlate_across_feeds(args.url, args.key, args.correlate)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存到 %s", args.output)


if __name__ == "__main__":
    main()
