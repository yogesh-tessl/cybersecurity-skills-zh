#!/usr/bin/env python3
"""
NIST CSF 2.0 成熟度评估自动化

自动化评估所有 6 个 CSF 功能的成熟度评分、
当前配置文件与目标配置文件之间的差距分析，
以及改进路线图生成。
"""

import json
import csv
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional

# CSF 2.0 类别结构
CSF_CATEGORIES = {
    "GV": {
        "name": "Govern",
        "categories": {
            "GV.OC": "组织背景（Organizational Context）",
            "GV.RM": "风险管理战略（Risk Management Strategy）",
            "GV.RR": "角色、职责和权限（Roles, Responsibilities, and Authorities）",
            "GV.PO": "政策（Policy）",
            "GV.OV": "监督（Oversight）",
            "GV.SC": "网络安全供应链风险管理（Cybersecurity Supply Chain Risk Management）",
        }
    },
    "ID": {
        "name": "Identify",
        "categories": {
            "ID.AM": "资产管理（Asset Management）",
            "ID.RA": "风险评估（Risk Assessment）",
            "ID.IM": "改进（Improvement）",
        }
    },
    "PR": {
        "name": "Protect",
        "categories": {
            "PR.AA": "身份管理、认证与访问控制（Identity Management, Authentication, and Access Control）",
            "PR.AT": "安全意识与培训（Awareness and Training）",
            "PR.DS": "数据安全（Data Security）",
            "PR.PS": "平台安全（Platform Security）",
            "PR.IR": "技术基础设施韧性（Technology Infrastructure Resilience）",
        }
    },
    "DE": {
        "name": "Detect",
        "categories": {
            "DE.CM": "持续监控（Continuous Monitoring）",
            "DE.AE": "不良事件分析（Adverse Event Analysis）",
        }
    },
    "RS": {
        "name": "Respond",
        "categories": {
            "RS.MA": "事件管理（Incident Management）",
            "RS.AN": "事件分析（Incident Analysis）",
            "RS.CO": "事件响应报告与沟通（Incident Response Reporting and Communication）",
            "RS.MI": "事件缓解（Incident Mitigation）",
        }
    },
    "RC": {
        "name": "Recover",
        "categories": {
            "RC.RP": "事件恢复计划执行（Incident Recovery Plan Execution）",
        }
    },
}

TIER_DESCRIPTIONS = {
    1: "部分（Partial）— 临时性、被动性，意识有限",
    2: "风险知情（Risk-Informed）— 已批准实践，应用不一致",
    3: "可重复（Repeatable）— 正式政策，一致实施",
    4: "自适应（Adaptive）— 持续改进，实时适应",
}


@dataclass
class CategoryAssessment:
    category_id: str
    category_name: str
    function_id: str
    current_tier: int
    target_tier: int
    evidence: str = ""
    strengths: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    recommendations: list = field(default_factory=list)

    @property
    def gap_size(self) -> int:
        return max(0, self.target_tier - self.current_tier)

    @property
    def gap_priority(self) -> str:
        gap = self.gap_size
        if gap >= 2:
            return "Critical"
        elif gap == 1 and self.target_tier >= 3:
            return "High"
        elif gap == 1:
            return "Medium"
        else:
            return "On Target"


@dataclass
class ImprovementInitiative:
    initiative_id: str
    category_id: str
    title: str
    description: str
    current_tier: int
    target_tier: int
    timeframe: str  # Quick Win, Medium-Term, Long-Term
    effort: str     # Low, Medium, High
    impact: str     # Low, Medium, High
    owner: str = ""
    estimated_cost: str = ""
    status: str = "Planned"


class NISTCSFAssessment:
    """执行 NIST CSF 2.0 成熟度评估。"""

    def __init__(self, output_dir: str = "./nist_csf_output",
                 organization: str = "Organization"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.organization = organization
        self.assessments: list[CategoryAssessment] = []
        self.initiatives: list[ImprovementInitiative] = []

    def assess_maturity(self, scores: list[dict]) -> list[CategoryAssessment]:
        """对照实施层级评估每个 CSF 类别。"""
        print("\n" + "=" * 70)
        print(f"NIST CSF 2.0 成熟度评估 - {self.organization}")
        print("=" * 70)

        for score_data in scores:
            assessment = CategoryAssessment(**score_data)
            self.assessments.append(assessment)

        # 按功能显示
        for func_id, func_info in CSF_CATEGORIES.items():
            func_assessments = [a for a in self.assessments if a.function_id == func_id]
            if not func_assessments:
                continue

            avg_current = sum(a.current_tier for a in func_assessments) / len(func_assessments)
            avg_target = sum(a.target_tier for a in func_assessments) / len(func_assessments)

            print(f"\n  {func_info['name']} ({func_id}) - 平均当前值：{avg_current:.1f} | 平均目标值：{avg_target:.1f}")
            print(f"  {'类别':<50} {'当前':>8} {'目标':>8} {'差距':>5} {'优先级':>10}")
            print(f"  {'-'*85}")

            for a in func_assessments:
                gap_indicator = f"+{a.gap_size}" if a.gap_size > 0 else "0"
                print(f"  {a.category_name:<50} {a.current_tier:>5}/4  {a.target_tier:>5}/4  {gap_indicator:>5} {a.gap_priority:>10}")

        # 整体摘要
        total_avg_current = sum(a.current_tier for a in self.assessments) / len(self.assessments)
        total_avg_target = sum(a.target_tier for a in self.assessments) / len(self.assessments)

        print(f"\n  {'='*85}")
        print(f"  整体平均当前层级：{total_avg_current:.2f}")
        print(f"  整体平均目标层级：{total_avg_target:.2f}")
        print(f"  整体差距：        {total_avg_target - total_avg_current:.2f}")

        # 层级分布
        tier_dist = {1: 0, 2: 0, 3: 0, 4: 0}
        for a in self.assessments:
            tier_dist[a.current_tier] += 1

        print(f"\n  当前层级分布：")
        for tier, count in tier_dist.items():
            bar = "#" * (count * 3)
            print(f"    层级 {tier}：{count:>3} 个类别 {bar}")

        # 保存评估结果
        report_path = self.output_dir / "maturity_assessment.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump({
                "organization": self.organization,
                "date": datetime.now().isoformat(),
                "overall_current": total_avg_current,
                "overall_target": total_avg_target,
                "assessments": [asdict(a) for a in self.assessments],
            }, f, indent=2, ensure_ascii=False)

        print(f"\n  评估结果已保存至：{report_path}")
        return self.assessments

    def generate_gap_analysis(self) -> dict:
        """生成当前配置文件与目标配置文件之间的差距分析。"""
        print("\n" + "=" * 70)
        print("差距分析")
        print("=" * 70)

        gaps = {
            "Critical": [],
            "High": [],
            "Medium": [],
            "On Target": [],
        }

        for a in self.assessments:
            gaps[a.gap_priority].append({
                "category": a.category_id,
                "name": a.category_name,
                "current": a.current_tier,
                "target": a.target_tier,
                "gap": a.gap_size,
                "gaps_detail": a.gaps,
                "recommendations": a.recommendations,
            })

        for priority in ["Critical", "High", "Medium", "On Target"]:
            items = gaps[priority]
            print(f"\n  {priority}（{len(items)} 个类别）：")
            for item in items:
                if priority != "On Target":
                    print(f"    {item['category']}：{item['name']}（层级 {item['current']} -> {item['target']}）")
                    for gap in item.get("gaps_detail", []):
                        print(f"      - {gap}")

        gap_path = self.output_dir / "gap_analysis.json"
        with open(gap_path, "w", encoding="utf-8") as f:
            json.dump(gaps, f, indent=2, ensure_ascii=False)

        print(f"\n  差距分析已保存至：{gap_path}")
        return gaps

    def create_roadmap(self, initiatives: list[dict]) -> list[ImprovementInitiative]:
        """创建包含优先级举措的改进路线图。"""
        print("\n" + "=" * 70)
        print("改进路线图")
        print("=" * 70)

        for init_data in initiatives:
            initiative = ImprovementInitiative(**init_data)
            self.initiatives.append(initiative)

        timeframes = {"Quick Win (0-3 months)": [], "Medium-Term (3-12 months)": [], "Long-Term (12-24 months)": []}
        for init in self.initiatives:
            timeframes.setdefault(init.timeframe, [])
            timeframes[init.timeframe].append(init)

        for tf, items in timeframes.items():
            print(f"\n  {tf}：")
            for item in items:
                print(f"    [{item.initiative_id}] {item.title}")
                print(f"      类别：{item.category_id} | 投入：{item.effort} | 影响：{item.impact}")
                if item.owner:
                    print(f"      负责人：{item.owner}")

        roadmap_path = self.output_dir / "improvement_roadmap.json"
        with open(roadmap_path, "w", encoding="utf-8") as f:
            json.dump([asdict(i) for i in self.initiatives], f, indent=2, ensure_ascii=False)

        print(f"\n  路线图已保存至：{roadmap_path}")
        return self.initiatives

    def generate_executive_summary(self) -> dict:
        """生成管理层成熟度摘要。"""
        print("\n" + "=" * 70)
        print("管理层摘要")
        print("=" * 70)

        func_scores = {}
        for func_id, func_info in CSF_CATEGORIES.items():
            func_assessments = [a for a in self.assessments if a.function_id == func_id]
            if func_assessments:
                avg = sum(a.current_tier for a in func_assessments) / len(func_assessments)
                target_avg = sum(a.target_tier for a in func_assessments) / len(func_assessments)
                func_scores[func_info["name"]] = {"current": round(avg, 2), "target": round(target_avg, 2)}

        summary = {
            "organization": self.organization,
            "date": datetime.now().isoformat(),
            "function_scores": func_scores,
            "total_categories": len(self.assessments),
            "critical_gaps": sum(1 for a in self.assessments if a.gap_priority == "Critical"),
            "high_gaps": sum(1 for a in self.assessments if a.gap_priority == "High"),
            "improvement_initiatives": len(self.initiatives),
        }

        print(f"\n  组织：{self.organization}")
        print(f"\n  功能成熟度得分：")
        for func, scores in func_scores.items():
            bar_current = "|" * int(scores["current"] * 5)
            bar_target = "." * int((scores["target"] - scores["current"]) * 5)
            print(f"    {func:<15} 当前：{scores['current']:.1f}/4  目标：{scores['target']:.1f}/4  {bar_current}{bar_target}")

        print(f"\n  严重差距：{summary['critical_gaps']}")
        print(f"  高优先级差距：{summary['high_gaps']}")
        print(f"  计划中的举措：{summary['improvement_initiatives']}")

        summary_path = self.output_dir / "executive_summary.json"
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)

        print(f"\n  管理层摘要已保存至：{summary_path}")
        return summary


def main():
    """运行 NIST CSF 2.0 成熟度评估。"""
    assessment = NISTCSFAssessment(organization="示例公司")

    sample_scores = [
        {"category_id": "GV.OC", "category_name": "Organizational Context", "function_id": "GV", "current_tier": 2, "target_tier": 3, "gaps": ["风险偏好未正式记录"], "recommendations": ["制定并批准风险偏好声明"]},
        {"category_id": "GV.RM", "category_name": "Risk Management Strategy", "function_id": "GV", "current_tier": 2, "target_tier": 3, "gaps": ["战略未每年更新"], "recommendations": ["建立年度审查周期"]},
        {"category_id": "GV.RR", "category_name": "Roles and Responsibilities", "function_id": "GV", "current_tier": 3, "target_tier": 3},
        {"category_id": "GV.PO", "category_name": "Policy", "function_id": "GV", "current_tier": 2, "target_tier": 3, "gaps": ["政策超过 18 个月未审查"], "recommendations": ["实施年度政策审查周期"]},
        {"category_id": "GV.OV", "category_name": "Oversight", "function_id": "GV", "current_tier": 1, "target_tier": 3, "gaps": ["无董事会级别安全报告", "无指标仪表板"], "recommendations": ["建立季度董事会报告", "部署安全指标仪表板"]},
        {"category_id": "GV.SC", "category_name": "Supply Chain Risk Management", "function_id": "GV", "current_tier": 1, "target_tier": 3, "gaps": ["无供应链风险计划", "供应商评估为临时性"], "recommendations": ["建立供应商风险管理计划"]},
        {"category_id": "ID.AM", "category_name": "Asset Management", "function_id": "ID", "current_tier": 2, "target_tier": 3, "gaps": ["云资产清单不完整"], "recommendations": ["将 CMDB 扩展到云资产"]},
        {"category_id": "ID.RA", "category_name": "Risk Assessment", "function_id": "ID", "current_tier": 2, "target_tier": 3, "gaps": ["风险评估非定量化"], "recommendations": ["采用 FAIR 方法论进行量化"]},
        {"category_id": "ID.IM", "category_name": "Improvement", "function_id": "ID", "current_tier": 2, "target_tier": 3},
        {"category_id": "PR.AA", "category_name": "Identity and Access Control", "function_id": "PR", "current_tier": 3, "target_tier": 3},
        {"category_id": "PR.AT", "category_name": "Awareness and Training", "function_id": "PR", "current_tier": 2, "target_tier": 3, "gaps": ["无基于角色的培训"], "recommendations": ["实施基于角色的安全培训"]},
        {"category_id": "PR.DS", "category_name": "Data Security", "function_id": "PR", "current_tier": 2, "target_tier": 3, "gaps": ["DLP 未完全部署"], "recommendations": ["完成 DLP 部署"]},
        {"category_id": "PR.PS", "category_name": "Platform Security", "function_id": "PR", "current_tier": 3, "target_tier": 3},
        {"category_id": "PR.IR", "category_name": "Infrastructure Resilience", "function_id": "PR", "current_tier": 2, "target_tier": 3},
        {"category_id": "DE.CM", "category_name": "Continuous Monitoring", "function_id": "DE", "current_tier": 2, "target_tier": 3, "gaps": ["云监控有限", "无 OT 监控"], "recommendations": ["将 SIEM 扩展到云和 OT"]},
        {"category_id": "DE.AE", "category_name": "Adverse Event Analysis", "function_id": "DE", "current_tier": 2, "target_tier": 3, "gaps": ["仅手动关联"], "recommendations": ["实施自动化关联"]},
        {"category_id": "RS.MA", "category_name": "Incident Management", "function_id": "RS", "current_tier": 3, "target_tier": 3},
        {"category_id": "RS.AN", "category_name": "Incident Analysis", "function_id": "RS", "current_tier": 2, "target_tier": 3},
        {"category_id": "RS.CO", "category_name": "Response Communication", "function_id": "RS", "current_tier": 2, "target_tier": 3},
        {"category_id": "RS.MI", "category_name": "Incident Mitigation", "function_id": "RS", "current_tier": 2, "target_tier": 3},
        {"category_id": "RC.RP", "category_name": "Recovery Plan Execution", "function_id": "RC", "current_tier": 2, "target_tier": 3, "gaps": ["DR 计划超过 2 年未测试"], "recommendations": ["开展 DR 桌面演练和技术测试"]},
    ]

    assessment.assess_maturity(sample_scores)
    assessment.generate_gap_analysis()

    sample_initiatives = [
        {"initiative_id": "INIT-001", "category_id": "GV.OV", "title": "建立董事会安全报告", "description": "创建季度安全报告模板并向董事会汇报", "current_tier": 1, "target_tier": 3, "timeframe": "Quick Win (0-3 months)", "effort": "Low", "impact": "High", "owner": "CISO"},
        {"initiative_id": "INIT-002", "category_id": "GV.SC", "title": "供应商风险管理计划", "description": "建立正式的供应商评估和监控计划", "current_tier": 1, "target_tier": 3, "timeframe": "Medium-Term (3-12 months)", "effort": "Medium", "impact": "High", "owner": "安全经理"},
        {"initiative_id": "INIT-003", "category_id": "DE.CM", "title": "云安全监控", "description": "将 SIEM 扩展到 AWS/Azure/GCP 工作负载", "current_tier": 2, "target_tier": 3, "timeframe": "Medium-Term (3-12 months)", "effort": "High", "impact": "High", "owner": "SOC 经理"},
        {"initiative_id": "INIT-004", "category_id": "RC.RP", "title": "DR 测试计划", "description": "每年桌面演练和半年技术恢复测试", "current_tier": 2, "target_tier": 3, "timeframe": "Quick Win (0-3 months)", "effort": "Medium", "impact": "High", "owner": "IT 总监"},
    ]

    assessment.create_roadmap(sample_initiatives)
    assessment.generate_executive_summary()

    print("\n" + "=" * 70)
    print("NIST CSF 2.0 成熟度评估完成")
    print("=" * 70)


if __name__ == "__main__":
    main()
