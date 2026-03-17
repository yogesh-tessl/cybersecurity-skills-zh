#!/usr/bin/env python3
"""SOC 2 Type II 审计准备 Agent。

跟踪信任服务标准（Trust Services Criteria，TSC）控制映射、证据收集
状态、控制测试结果，并生成包含差距分析的准备就绪报告。
"""

import json
import sys
from datetime import datetime, timedelta
from collections import defaultdict


COMMON_CRITERIA = {
    "CC1": "控制环境",
    "CC2": "沟通与信息",
    "CC3": "风险评估",
    "CC4": "监控活动",
    "CC5": "控制活动",
    "CC6": "逻辑和物理访问",
    "CC7": "系统运营",
    "CC8": "变更管理",
    "CC9": "风险缓解",
}

TRUST_CATEGORIES = {
    "Security": {"required": True, "series": "CC"},
    "Availability": {"required": False, "series": "A"},
    "Processing Integrity": {"required": False, "series": "PI"},
    "Confidentiality": {"required": False, "series": "C"},
    "Privacy": {"required": False, "series": "P"},
}


class SOC2AuditAgent:
    """管理 SOC 2 Type II 审计准备生命周期。"""

    def __init__(self, org_name, audit_start, audit_end, categories=None):
        self.org_name = org_name
        self.audit_start = audit_start
        self.audit_end = audit_end
        self.categories = categories or ["Security"]
        self.controls = []
        self.evidence = []
        self.gaps = []

    def add_control(self, control_id, criteria, description, owner,
                    frequency, evidence_type, status="implemented"):
        """注册映射到 TSC 标准的控制措施。"""
        self.controls.append({
            "control_id": control_id, "criteria": criteria,
            "description": description, "owner": owner,
            "frequency": frequency, "evidence_type": evidence_type,
            "status": status, "test_results": [],
        })

    def build_default_control_set(self):
        """加载通用标准的基础控制措施集合。"""
        defaults = [
            ("CTL-CC6.1-01", "CC6.1", "所有远程访问强制执行 MFA",
             "IAM 团队", "continuous", "SSO 配置截图"),
            ("CTL-CC6.1-02", "CC6.1", "已实施基于角色的访问控制（RBAC）",
             "IAM 团队", "continuous", "RBAC 策略文档"),
            ("CTL-CC6.3-01", "CC6.3", "离职后 24 小时内撤销访问权限",
             "HR/IT", "per-event", "离职工单"),
            ("CTL-CC7.1-01", "CC7.1", "SIEM 安全事件告警",
             "SOC", "continuous", "SIEM 告警报告"),
            ("CTL-CC7.2-01", "CC7.2", "每年进行事件响应计划演练",
             "安全团队", "annual", "IR 桌面演练报告"),
            ("CTL-CC8.1-01", "CC8.1", "带审批工作流的变更管理",
             "工程团队", "per-event", "含审批的变更工单"),
            ("CTL-CC6.6-01", "CC6.6", "季度访问审查已完成",
             "IAM 团队", "quarterly", "访问审查完成报告"),
            ("CTL-CC3.1-01", "CC3.1", "每年进行风险评估",
             "安全团队", "annual", "风险评估文档"),
            ("CTL-CC7.1-02", "CC7.1", "每周进行漏洞扫描",
             "安全团队", "weekly", "漏洞扫描报告"),
            ("CTL-CC5.3-01", "CC5.3", "每年进行渗透测试",
             "安全团队", "annual", "渗透测试报告"),
        ]
        for args in defaults:
            self.add_control(*args)
        return self.controls

    def record_evidence(self, control_id, evidence_date, description, file_ref):
        """记录为某控制措施收集的证据。"""
        self.evidence.append({
            "control_id": control_id, "date": evidence_date,
            "description": description, "file_ref": file_ref,
        })

    def assess_evidence_coverage(self):
        """检查审计期间每个控制措施的证据覆盖情况。"""
        coverage = []
        for ctrl in self.controls:
            ctrl_evidence = [e for e in self.evidence
                            if e["control_id"] == ctrl["control_id"]]
            freq = ctrl["frequency"]
            if freq == "quarterly":
                expected = 4
            elif freq == "monthly":
                expected = 12
            elif freq == "weekly":
                expected = 52
            elif freq == "annual":
                expected = 1
            elif freq == "continuous":
                expected = 1
            else:
                expected = 1

            collected = len(ctrl_evidence)
            gap = expected - collected if collected < expected else 0
            status = "complete" if gap == 0 else "incomplete"
            entry = {"control_id": ctrl["control_id"],
                     "criteria": ctrl["criteria"],
                     "frequency": freq,
                     "expected_evidence": expected,
                     "collected_evidence": collected,
                     "gap": gap, "status": status}
            coverage.append(entry)
            if gap > 0:
                self.gaps.append(entry)
        return coverage

    def generate_readiness_report(self):
        """生成 SOC 2 Type II 准备就绪评估报告。"""
        coverage = self.assess_evidence_coverage()
        criteria_status = defaultdict(lambda: {"total": 0, "complete": 0})
        for c in coverage:
            crit = c["criteria"]
            criteria_status[crit]["total"] += 1
            if c["status"] == "complete":
                criteria_status[crit]["complete"] += 1

        overall_complete = sum(1 for c in coverage if c["status"] == "complete")
        overall_total = len(coverage)

        report = {
            "organization": self.org_name,
            "audit_period": f"{self.audit_start} 至 {self.audit_end}",
            "categories": self.categories,
            "report_date": datetime.utcnow().isoformat(),
            "total_controls": overall_total,
            "controls_with_complete_evidence": overall_complete,
            "readiness_pct": round(overall_complete / max(overall_total, 1) * 100, 1),
            "criteria_summary": dict(criteria_status),
            "gaps": self.gaps,
            "recommendation": (
                "已准备好接受审计" if not self.gaps
                else f"{len(self.gaps)} 个控制措施需要补充证据"
            ),
        }
        print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
        return report


def main():
    org = sys.argv[1] if len(sys.argv) > 1 else "示例公司"
    agent = SOC2AuditAgent(org, "2025-01-01", "2025-12-31",
                           categories=["Security", "Availability"])
    agent.build_default_control_set()
    agent.record_evidence("CTL-CC6.1-01", "2025-03-01",
                          "Okta MFA 配置截图", "evidence/mfa_config.png")
    agent.record_evidence("CTL-CC7.1-01", "2025-03-15",
                          "Splunk 告警摘要 Q1", "evidence/siem_q1.pdf")
    agent.generate_readiness_report()


if __name__ == "__main__":
    main()
