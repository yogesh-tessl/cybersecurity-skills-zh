#!/usr/bin/env python3
"""使用 MISP/PyMISP 进行威胁情报收集的 Agent。

通过 PyMISP REST API 客户端连接 MISP 实例，收集、过滤和导出威胁情报，
包括事件、属性和推送。
"""

import sys
import json
import os
import datetime

try:
    from pymisp import PyMISP, MISPEvent, MISPAttribute
    HAS_PYMISP = True
except ImportError:
    HAS_PYMISP = False


def init_misp(url=None, key=None):
    """初始化 PyMISP 客户端。"""
    url = url or os.environ.get("MISP_URL", "https://misp.example.org")
    key = key or os.environ.get("MISP_API_KEY", "")
    if not HAS_PYMISP:
        return None
    return PyMISP(url, key, ssl=True)


def search_events(misp, tags=None, date_from=None, published=True, limit=50):
    """按标签和日期搜索 MISP 事件。"""
    if not misp:
        return {"error": "PyMISP 不可用"}
    kwargs = {"limit": limit, "published": published, "pythonify": True}
    if tags:
        kwargs["tags"] = tags
    if date_from:
        kwargs["date_from"] = date_from
    try:
        events = misp.search("events", **kwargs)
        return [
            {
                "id": e.id,
                "uuid": e.uuid,
                "info": e.info,
                "date": str(e.date),
                "threat_level": {1: "高", 2: "中", 3: "低", 4: "未定义"}.get(e.threat_level_id, "?"),
                "analysis": {0: "初始", 1: "进行中", 2: "已完成"}.get(e.analysis, "?"),
                "attribute_count": e.attribute_count,
                "org": e.Orgc.name if hasattr(e, "Orgc") and e.Orgc else "",
                "tags": [t.name for t in (e.tags or [])],
            }
            for e in events
        ]
    except Exception as e:
        return {"error": str(e)}


def extract_attributes(misp, event_id, attr_type=None):
    """从 MISP 事件中提取属性。"""
    if not misp:
        return {"error": "PyMISP 不可用"}
    try:
        kwargs = {"eventid": event_id, "pythonify": True}
        if attr_type:
            kwargs["type_attribute"] = attr_type
        attrs = misp.search("attributes", **kwargs)
        return [
            {
                "type": a.type,
                "value": a.value,
                "category": a.category,
                "to_ids": a.to_ids,
                "comment": a.comment or "",
                "timestamp": str(datetime.datetime.fromtimestamp(int(a.timestamp))),
            }
            for a in attrs
        ]
    except Exception as e:
        return {"error": str(e)}


def collect_iocs_by_type(misp, ioc_types, date_from=None, limit=500):
    """按属性类型过滤收集 IOC。"""
    if not misp:
        return {"error": "PyMISP 不可用"}
    results = {}
    for ioc_type in ioc_types:
        try:
            kwargs = {"type_attribute": ioc_type, "to_ids": True, "pythonify": True, "limit": limit}
            if date_from:
                kwargs["date_from"] = date_from
            attrs = misp.search("attributes", **kwargs)
            results[ioc_type] = [
                {"value": a.value, "event_id": a.event_id, "comment": a.comment or ""}
                for a in attrs
            ]
        except Exception as e:
            results[ioc_type] = {"error": str(e)}
    return results


def list_feeds(misp):
    """列出已配置的 MISP 推送。"""
    if not misp:
        return {"error": "PyMISP 不可用"}
    try:
        feeds = misp.feeds()
        return [
            {
                "id": f["Feed"]["id"],
                "name": f["Feed"]["name"],
                "provider": f["Feed"]["provider"],
                "url": f["Feed"]["url"],
                "enabled": f["Feed"]["enabled"],
                "source_format": f["Feed"]["source_format"],
            }
            for f in feeds
        ]
    except Exception as e:
        return {"error": str(e)}


def export_stix2(misp, event_id):
    """将 MISP 事件导出为 STIX 2.1 bundle。"""
    if not misp:
        return {"error": "PyMISP 不可用"}
    try:
        stix_data = misp.get_stix_event(event_id)
        return stix_data
    except Exception as e:
        return {"error": str(e)}


COMMON_IOC_TYPES = [
    "ip-dst", "ip-src", "domain", "hostname", "url",
    "md5", "sha1", "sha256", "email-src", "filename",
]


if __name__ == "__main__":
    print("=" * 60)
    print("使用 MISP 收集威胁情报")
    print("PyMISP REST 客户端、事件搜索、属性提取、推送管理")
    print("=" * 60)
    print("  PyMISP 可用: {}".format(HAS_PYMISP))

    misp = init_misp() if HAS_PYMISP else None

    if not misp:
        print("\n[演示] 无 MISP 连接。显示 IOC 类型和推送结构。")
        print("\n--- 常见 IOC 类型 ---")
        for t in COMMON_IOC_TYPES:
            print("  - {}".format(t))
        print("\n--- 使用说明 ---")
        print("  设置 MISP_URL 和 MISP_API_KEY 环境变量")
        print("  python agent.py")
    else:
        print("\n[*] 搜索近期事件...")
        events = search_events(misp, date_from="7d")
        if isinstance(events, list):
            print("  找到 {} 个事件".format(len(events)))
            for e in events[:5]:
                print("    [{}] {} ({} 个属性)".format(e["id"], e["info"][:60], e["attribute_count"]))
        else:
            print("  错误: {}".format(events))

        feeds = list_feeds(misp)
        if isinstance(feeds, list):
            print("\n--- 推送（共 {} 个）---".format(len(feeds)))
            for f in feeds[:10]:
                status = "已启用" if f["enabled"] else "已禁用"
                print("  [{}] {} ({})".format(f["id"], f["name"], status))

    print("\n" + json.dumps({"pymisp_available": HAS_PYMISP}, indent=2))
