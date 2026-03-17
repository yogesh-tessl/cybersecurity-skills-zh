#!/usr/bin/env python3
"""
STIX/TAXII 2.1 Feed 集成脚本

实现 TAXII 2.1 Feed 消费者，功能包括：
- 发现 TAXII 服务器 API 根和集合
- 轮询集合获取新 STIX 对象
- 解析和分类 STIX 2.1 对象
- 从指标中提取可操作的 IOC
- 导出为多种格式（JSON、CSV、STIX Bundle）

需求：
    pip install taxii2-client stix2 requests

用法：
    python process.py --server https://cti-taxii.mitre.org/taxii2/ --discover
    python process.py --server https://cti-taxii.mitre.org/taxii2/ --collection COLLECTION_ID --poll
    python process.py --server https://cti-taxii.mitre.org/taxii2/ --collection COLLECTION_ID --extract-iocs
"""

import argparse
import json
import csv
import sys
import re
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Optional

try:
    from taxii2client.v21 import Server, Collection, as_pages
except ImportError:
    print("错误：taxii2-client 未安装。请运行：pip install taxii2-client")
    sys.exit(1)

try:
    from stix2 import parse, MemoryStore, Filter
except ImportError:
    print("错误：stix2 未安装。请运行：pip install stix2")
    sys.exit(1)


class STIXTAXIIIntegrator:
    """STIX/TAXII 2.1 Feed 消费者和 IOC 提取器。"""

    def __init__(self, server_url: str, user: str = "", password: str = ""):
        self.server_url = server_url
        self.user = user
        self.password = password
        self.server = None
        self.stats = defaultdict(int)

    def discover(self) -> dict:
        """发现 TAXII 服务器 API 根和集合。"""
        self.server = Server(self.server_url, user=self.user, password=self.password)

        discovery = {
            "title": self.server.title,
            "description": getattr(self.server, "description", ""),
            "api_roots": [],
        }

        for api_root in self.server.api_roots:
            root_info = {
                "title": api_root.title,
                "url": api_root.url,
                "collections": [],
            }

            for collection in api_root.collections:
                root_info["collections"].append({
                    "id": collection.id,
                    "title": collection.title,
                    "description": getattr(collection, "description", ""),
                    "can_read": collection.can_read,
                    "can_write": collection.can_write,
                })
                self.stats["collections"] += 1

            discovery["api_roots"].append(root_info)

        self.stats["api_roots"] = len(discovery["api_roots"])
        return discovery

    def poll_collection(self, collection_url: str,
                        added_after: Optional[str] = None,
                        max_objects: int = 1000) -> list:
        """轮询 TAXII 集合获取 STIX 对象。"""
        collection = Collection(
            collection_url, user=self.user, password=self.password
        )

        all_objects = []
        kwargs = {}
        if added_after:
            kwargs["added_after"] = added_after

        try:
            for envelope in as_pages(
                collection.get_objects, per_request=100, **kwargs
            ):
                objects = envelope.get("objects", [])
                all_objects.extend(objects)
                self.stats["objects_fetched"] += len(objects)

                if len(all_objects) >= max_objects:
                    all_objects = all_objects[:max_objects]
                    break

        except Exception as e:
            print(f"[-] 轮询错误：{e}")

        # 按类型分类
        for obj in all_objects:
            self.stats[f"type_{obj.get('type', 'unknown')}"] += 1

        return all_objects

    def extract_indicators(self, objects: list) -> list:
        """从 STIX 对象中提取指标模式。"""
        indicators = []

        for obj in objects:
            if obj.get("type") != "indicator":
                continue

            pattern = obj.get("pattern", "")
            indicator = {
                "id": obj.get("id", ""),
                "name": obj.get("name", ""),
                "pattern": pattern,
                "pattern_type": obj.get("pattern_type", ""),
                "valid_from": obj.get("valid_from", ""),
                "valid_until": obj.get("valid_until", ""),
                "confidence": obj.get("confidence", 0),
                "indicator_types": obj.get("indicator_types", []),
                "labels": obj.get("labels", []),
                "created": obj.get("created", ""),
                "modified": obj.get("modified", ""),
            }

            # 解析模式以提取可观测值
            parsed = self._parse_stix_pattern(pattern)
            indicator["parsed_observables"] = parsed

            indicators.append(indicator)
            self.stats["indicators_extracted"] += 1

        return indicators

    def _parse_stix_pattern(self, pattern: str) -> list:
        """解析 STIX 模式以提取可观测值。"""
        observables = []

        # 匹配常见 STIX 模式
        ip_pattern = re.compile(
            r"ipv[46]-addr:value\s*=\s*'([^']+)'"
        )
        domain_pattern = re.compile(
            r"domain-name:value\s*=\s*'([^']+)'"
        )
        url_pattern = re.compile(
            r"url:value\s*=\s*'([^']+)'"
        )
        hash_pattern = re.compile(
            r"file:hashes\.'([^']+)'\s*=\s*'([^']+)'"
        )
        email_pattern = re.compile(
            r"email-addr:value\s*=\s*'([^']+)'"
        )

        for match in ip_pattern.finditer(pattern):
            observables.append({"type": "ip", "value": match.group(1)})

        for match in domain_pattern.finditer(pattern):
            observables.append({"type": "domain", "value": match.group(1)})

        for match in url_pattern.finditer(pattern):
            observables.append({"type": "url", "value": match.group(1)})

        for match in hash_pattern.finditer(pattern):
            observables.append({
                "type": f"hash-{match.group(1).lower()}",
                "value": match.group(2),
            })

        for match in email_pattern.finditer(pattern):
            observables.append({"type": "email", "value": match.group(1)})

        return observables

    def build_relationship_graph(self, objects: list) -> dict:
        """从 STIX 对象构建关系图。"""
        store = MemoryStore(stix_data=objects)
        relationships = store.query([Filter("type", "=", "relationship")])

        graph = {"nodes": {}, "edges": []}

        for obj in objects:
            if obj.get("type") not in ("relationship", "marking-definition"):
                graph["nodes"][obj.get("id")] = {
                    "type": obj.get("type"),
                    "name": obj.get("name", obj.get("value", obj.get("id"))),
                }

        for rel in relationships:
            graph["edges"].append({
                "source": rel.get("source_ref"),
                "target": rel.get("target_ref"),
                "type": rel.get("relationship_type"),
            })
            self.stats["relationships"] += 1

        return graph

    def export_iocs_csv(self, indicators: list, output_path: str):
        """将解析的 IOC 导出到 CSV。"""
        rows = []
        for ind in indicators:
            for obs in ind.get("parsed_observables", []):
                rows.append({
                    "indicator_id": ind["id"],
                    "indicator_name": ind["name"],
                    "observable_type": obs["type"],
                    "observable_value": obs["value"],
                    "confidence": ind["confidence"],
                    "valid_from": ind["valid_from"],
                    "valid_until": ind["valid_until"],
                })

        if rows:
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows(rows)
            print(f"[+] 已将 {len(rows)} 个 IOC 导出至 {output_path}")
        else:
            print("[-] 无 IOC 可导出")

    def print_stats(self):
        """打印集成统计信息。"""
        print("\n=== STIX/TAXII 集成统计 ===")
        for key, value in sorted(self.stats.items()):
            print(f"  {key.replace('_', ' ').title()}: {value}")
        print("===========================\n")


def main():
    parser = argparse.ArgumentParser(
        description="STIX/TAXII 2.1 Feed 集成工具"
    )
    parser.add_argument("--server", required=True, help="TAXII 服务器 URL")
    parser.add_argument("--user", default="", help="TAXII 用户名")
    parser.add_argument("--password", default="", help="TAXII 密码")
    parser.add_argument("--discover", action="store_true", help="发现服务器")
    parser.add_argument("--collection", help="要轮询的集合 ID 或 URL")
    parser.add_argument("--poll", action="store_true", help="轮询对象")
    parser.add_argument("--extract-iocs", action="store_true", help="提取 IOC")
    parser.add_argument("--added-after", help="过滤：此时间戳之后添加的")
    parser.add_argument("--max-objects", type=int, default=1000, help="最大对象数")
    parser.add_argument("--output", default="stix_output.json", help="输出文件")
    parser.add_argument("--csv-output", help="IOC 的 CSV 输出")

    args = parser.parse_args()
    integrator = STIXTAXIIIntegrator(args.server, args.user, args.password)

    if args.discover:
        discovery = integrator.discover()
        print(json.dumps(discovery, indent=2))
        with open(args.output, "w") as f:
            json.dump(discovery, f, indent=2)

    elif args.collection and (args.poll or args.extract_iocs):
        # 构建集合 URL
        if args.collection.startswith("http"):
            collection_url = args.collection
        else:
            collection_url = (
                f"{args.server.rstrip('/')}/stix/collections/{args.collection}/"
            )

        objects = integrator.poll_collection(
            collection_url,
            added_after=args.added_after,
            max_objects=args.max_objects,
        )
        print(f"[+] 已获取 {len(objects)} 个对象")

        if args.extract_iocs:
            indicators = integrator.extract_indicators(objects)
            print(f"[+] 已提取 {len(indicators)} 个指标")

            if args.csv_output:
                integrator.export_iocs_csv(indicators, args.csv_output)

            with open(args.output, "w") as f:
                json.dump(indicators, f, indent=2, default=str)
        else:
            with open(args.output, "w") as f:
                json.dump(objects, f, indent=2, default=str)

    integrator.print_stats()


if __name__ == "__main__":
    main()
