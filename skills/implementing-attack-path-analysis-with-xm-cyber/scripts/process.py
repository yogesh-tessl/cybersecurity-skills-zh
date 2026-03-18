#!/usr/bin/env python3
"""
攻击路径分析与关键节点优先级排序工具
（Attack Path Analysis and Choke Point Prioritization Tool）

处理暴露管理平台的攻击路径数据，识别并优先排序
需要修复的关键节点（Choke Point）。

Requirements:
    pip install pandas networkx matplotlib

Usage:
    python process.py analyze --input attack_paths.json --output choke_points.csv
    python process.py visualize --input attack_paths.json --output graph.png
    python process.py report --input attack_paths.json
"""

import argparse
import json
import sys
from collections import defaultdict

import networkx as nx
import pandas as pd


class AttackPathAnalyzer:
    """分析攻击路径并识别关键节点（Choke Point）。"""

    def __init__(self):
        self.graph = nx.DiGraph()
        self.critical_assets = set()
        self.choke_points = []

    def load_attack_paths(self, data):
        """将攻击路径数据加载为有向图。"""
        for path in data.get("attack_paths", []):
            nodes = path.get("nodes", [])
            for i in range(len(nodes) - 1):
                src = nodes[i]
                dst = nodes[i + 1]
                self.graph.add_node(src["id"], **src)
                self.graph.add_node(dst["id"], **dst)
                self.graph.add_edge(
                    src["id"], dst["id"],
                    technique=path.get("technique", "unknown"),
                    path_id=path.get("path_id", "")
                )

        for asset in data.get("critical_assets", []):
            self.critical_assets.add(asset["id"])
            if asset["id"] in self.graph:
                self.graph.nodes[asset["id"]]["is_critical"] = True
                self.graph.nodes[asset["id"]]["tier"] = asset.get("tier", 3)

        print(f"[+] 已加载 {self.graph.number_of_nodes()} 个节点，"
              f"{self.graph.number_of_edges()} 条边")
        print(f"    关键资产数：{len(self.critical_assets)}")

    def find_choke_points(self):
        """使用介数中心性（Betweenness Centrality）识别关键节点，
        并按到关键资产的路径数加权。"""
        betweenness = nx.betweenness_centrality(self.graph)

        node_path_counts = defaultdict(lambda: {"paths": 0, "assets": set()})

        for critical_asset in self.critical_assets:
            if critical_asset not in self.graph:
                continue
            for source in self.graph.nodes():
                if source == critical_asset:
                    continue
                if source in self.critical_assets:
                    continue
                try:
                    for path in nx.all_simple_paths(
                        self.graph, source, critical_asset, cutoff=8
                    ):
                        for node in path[1:-1]:
                            node_path_counts[node]["paths"] += 1
                            node_path_counts[node]["assets"].add(critical_asset)
                except nx.NetworkXNoPath:
                    continue

        self.choke_points = []
        for node_id, counts in node_path_counts.items():
            if counts["paths"] < 2:
                continue

            node_data = self.graph.nodes.get(node_id, {})
            self.choke_points.append({
                "entity_id": node_id,
                "entity_name": node_data.get("name", node_id),
                "entity_type": node_data.get("type", "unknown"),
                "exposure_category": node_data.get("exposure_category", "unknown"),
                "paths_through": counts["paths"],
                "critical_assets_at_risk": len(counts["assets"]),
                "assets_list": list(counts["assets"]),
                "betweenness_centrality": round(betweenness.get(node_id, 0), 4),
                "risk_score": round(
                    counts["paths"] * len(counts["assets"]) *
                    (1 + betweenness.get(node_id, 0)),
                    2
                ),
                "remediation": node_data.get("remediation", "Review and fix"),
                "fix_complexity": node_data.get("fix_complexity", "medium"),
            })

        self.choke_points.sort(key=lambda x: x["risk_score"], reverse=True)
        print(f"[+] 已识别 {len(self.choke_points)} 个关键节点")
        return self.choke_points

    def generate_remediation_plan(self):
        """根据关键节点生成优先级修复计划。"""
        if not self.choke_points:
            self.find_choke_points()

        plan = []
        for i, cp in enumerate(self.choke_points, 1):
            if cp["risk_score"] >= 100 or cp["critical_assets_at_risk"] >= 3:
                priority = "P1-Emergency"
                sla = "48 hours"
            elif cp["risk_score"] >= 50 or cp["critical_assets_at_risk"] >= 2:
                priority = "P2-Critical"
                sla = "7 days"
            elif cp["risk_score"] >= 20:
                priority = "P3-High"
                sla = "14 days"
            else:
                priority = "P4-Medium"
                sla = "30 days"

            plan.append({
                "rank": i,
                "entity": cp["entity_name"],
                "type": cp["entity_type"],
                "category": cp["exposure_category"],
                "paths_eliminated": cp["paths_through"],
                "assets_protected": cp["critical_assets_at_risk"],
                "risk_score": cp["risk_score"],
                "priority": priority,
                "sla": sla,
                "complexity": cp["fix_complexity"],
                "remediation": cp["remediation"],
            })

        return pd.DataFrame(plan)

    def print_summary(self):
        """输出分析摘要。"""
        if not self.choke_points:
            self.find_choke_points()

        total_nodes = self.graph.number_of_nodes()
        total_edges = self.graph.number_of_edges()
        total_choke = len(self.choke_points)

        print(f"\n{'=' * 70}")
        print("攻击路径分析摘要（ATTACK PATH ANALYSIS SUMMARY）")
        print(f"{'=' * 70}")
        print(f"实体总数：      {total_nodes}")
        print(f"攻击边总数：    {total_edges}")
        print(f"关键资产数：    {len(self.critical_assets)}")
        print(f"关键节点数：    {total_choke}")
        print(f"关键节点占比：  {total_choke / max(total_nodes, 1) * 100:.1f}%")

        if self.choke_points:
            print(f"\nTop 10 关键节点：")
            for i, cp in enumerate(self.choke_points[:10], 1):
                print(f"  {i}. {cp['entity_name']}")
                print(f"     类型：{cp['entity_type']} | "
                      f"类别：{cp['exposure_category']}")
                print(f"     路径数：{cp['paths_through']} | "
                      f"受影响资产数：{cp['critical_assets_at_risk']} | "
                      f"风险分：{cp['risk_score']}")

            categories = defaultdict(int)
            for cp in self.choke_points:
                categories[cp["exposure_category"]] += 1
            print(f"\n按类别统计的关键节点：")
            for cat, count in sorted(categories.items(),
                                     key=lambda x: x[1], reverse=True):
                print(f"  {cat}: {count}")


def main():
    parser = argparse.ArgumentParser(
        description="攻击路径分析与关键节点优先级排序（Attack Path Analysis and Choke Point Prioritization）"
    )
    subparsers = parser.add_subparsers(dest="command")

    analyze_p = subparsers.add_parser("analyze", help="分析攻击路径")
    analyze_p.add_argument("--input", required=True, help="攻击路径 JSON 文件")
    analyze_p.add_argument("--output", default="choke_points.csv")

    report_p = subparsers.add_parser("report", help="生成摘要报告")
    report_p.add_argument("--input", required=True, help="攻击路径 JSON 文件")

    plan_p = subparsers.add_parser("plan", help="生成修复计划")
    plan_p.add_argument("--input", required=True, help="攻击路径 JSON 文件")
    plan_p.add_argument("--output", default="remediation_plan.csv")

    args = parser.parse_args()
    analyzer = AttackPathAnalyzer()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    with open(args.input) as f:
        data = json.load(f)
    analyzer.load_attack_paths(data)

    if args.command == "analyze":
        choke_points = analyzer.find_choke_points()
        df = pd.DataFrame(choke_points)
        df.to_csv(args.output, index=False)
        print(f"[+] 关键节点已保存至 {args.output}")
        analyzer.print_summary()
    elif args.command == "report":
        analyzer.print_summary()
    elif args.command == "plan":
        plan_df = analyzer.generate_remediation_plan()
        plan_df.to_csv(args.output, index=False)
        print(plan_df.to_string(index=False))
        print(f"\n[+] 修复计划已保存至 {args.output}")


if __name__ == "__main__":
    main()
