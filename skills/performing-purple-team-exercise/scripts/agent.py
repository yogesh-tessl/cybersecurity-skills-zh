#!/usr/bin/env python3
"""执行紫队演练的 Agent。

协调红队技术执行与蓝队检测验证，
追踪 ATT&CK 映射测试结果，并生成
检测覆盖率报告。
"""

import json
import sys
import subprocess
from datetime import datetime
from pathlib import Path


class PurpleTeamAgent:
    """管理紫队演练执行和追踪。"""

    def __init__(self, exercise_id, output_dir):
        self.exercise_id = exercise_id
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.test_plan = []
        self.results = []

    def add_technique(self, attack_id, name, tool, expected_detection):
        """向测试计划中添加一种技术。"""
        self.test_plan.append({
            "attack_id": attack_id,
            "name": name,
            "tool": tool,
            "expected_detection": expected_detection,
            "status": "pending",
        })

    def load_test_plan(self, plan_path):
        """从 JSON 文件加载测试计划。"""
        with open(plan_path, "r") as f:
            data = json.load(f)
            self.test_plan = data.get("techniques", [])

    def build_default_test_plan(self):
        """构建默认的 FIN7 风格紫队测试计划。"""
        techniques = [
            ("T1059.001", "PowerShell 执行", "Atomic Red Team", "PowerShell 告警"),
            ("T1053.005", "计划任务", "Atomic Red Team", "任务创建告警"),
            ("T1547.001", "注册表运行键", "Atomic Red Team", "注册表修改告警"),
            ("T1003.001", "LSASS 内存访问", "Mimikatz", "凭据转储告警"),
            ("T1550.002", "哈希传递", "Mimikatz", "NTLM 异常检测"),
            ("T1021.002", "PsExec", "PsExec.exe", "PsExec 服务创建告警"),
            ("T1047", "WMI 执行", "wmic", "WMI 远程执行告警"),
            ("T1021.001", "RDP 横向移动", "xfreerdp", "RDP 横向移动告警"),
            ("T1071.001", "Web C2 通道", "C2 framework", "C2 信标检测"),
            ("T1041", "C2 渗漏", "rclone", "数据渗漏告警"),
            ("T1490", "阻止恢复", "vssadmin", "卷影副本删除告警"),
            ("T1070.001", "清除事件日志", "wevtutil", "日志清除检测"),
        ]
        for attack_id, name, tool, detection in techniques:
            self.add_technique(attack_id, name, tool, detection)

    def record_execution(self, attack_id, execution_time=None):
        """记录红队技术已执行。"""
        if execution_time is None:
            execution_time = datetime.utcnow().isoformat()
        for technique in self.test_plan:
            if technique["attack_id"] == attack_id:
                technique["execution_time"] = execution_time
                technique["status"] = "executed"
                break

    def record_detection(self, attack_id, detected, alert_name=None,
                         detection_time=None, notes=""):
        """记录某技术的蓝队检测结果。"""
        if detection_time is None and detected:
            detection_time = datetime.utcnow().isoformat()

        for technique in self.test_plan:
            if technique["attack_id"] == attack_id:
                exec_time = technique.get("execution_time", "")
                latency = None
                if detected and exec_time and detection_time:
                    try:
                        t1 = datetime.fromisoformat(exec_time)
                        t2 = datetime.fromisoformat(detection_time)
                        latency = (t2 - t1).total_seconds()
                    except ValueError:
                        pass

                result = {
                    "attack_id": attack_id,
                    "name": technique["name"],
                    "detected": detected,
                    "alert_name": alert_name,
                    "execution_time": exec_time,
                    "detection_time": detection_time,
                    "latency_seconds": latency,
                    "notes": notes,
                    "status": "PASS" if detected else "FAIL",
                }
                self.results.append(result)
                technique["status"] = "detected" if detected else "gap"
                return result
        return None

    def get_coverage_metrics(self):
        """计算检测覆盖率指标。"""
        if not self.results:
            return {}

        total = len(self.results)
        detected = sum(1 for r in self.results if r["detected"])
        gaps = total - detected
        latencies = [r["latency_seconds"] for r in self.results
                     if r["latency_seconds"] is not None]
        avg_latency = sum(latencies) / len(latencies) if latencies else 0

        return {
            "total_techniques": total,
            "detected": detected,
            "gaps": gaps,
            "coverage_pct": round(detected / total * 100, 1) if total else 0,
            "avg_latency_seconds": round(avg_latency, 1),
            "min_latency": round(min(latencies), 1) if latencies else None,
            "max_latency": round(max(latencies), 1) if latencies else None,
        }

    def get_gap_analysis(self):
        """识别需要修复的检测缺口。"""
        return [
            {
                "attack_id": r["attack_id"],
                "name": r["name"],
                "notes": r["notes"],
                "remediation": f"为 {r['name']} 创建检测规则",
            }
            for r in self.results if not r["detected"]
        ]

    def generate_report(self):
        """生成综合紫队演练报告。"""
        metrics = self.get_coverage_metrics()
        gaps = self.get_gap_analysis()

        report = {
            "exercise_id": self.exercise_id,
            "report_date": datetime.utcnow().isoformat(),
            "coverage_metrics": metrics,
            "detailed_results": self.results,
            "detection_gaps": gaps,
            "test_plan": self.test_plan,
        }

        report_path = self.output_dir / f"{self.exercise_id}_report.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        print(f"紫队演练报告 - {self.exercise_id}")
        print("=" * 50)
        print(f"已测试技术数：     {metrics.get('total_techniques', 0)}")
        print(f"已检测：           {metrics.get('detected', 0)} ({metrics.get('coverage_pct', 0)}%)")
        print(f"发现缺口：         {metrics.get('gaps', 0)}")
        print(f"平均检测延迟：     {metrics.get('avg_latency_seconds', 0)}s")
        print(f"\n详细结果：")
        for r in self.results:
            status = "通过" if r["detected"] else "失败"
            latency = f"{r['latency_seconds']}s" if r["latency_seconds"] else "N/A"
            print(f"  [{status}] {r['attack_id']} {r['name']} (延迟：{latency})")

        if gaps:
            print(f"\n检测缺口：")
            for g in gaps:
                print(f"  - {g['attack_id']} {g['name']}：{g['notes']}")

        return report


def main():
    if len(sys.argv) < 2:
        print("用法：agent.py <exercise_id> [output_dir] [plan_file]")
        sys.exit(1)

    exercise_id = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "./purple_team_output"

    agent = PurpleTeamAgent(exercise_id, output_dir)

    if len(sys.argv) > 3:
        agent.load_test_plan(sys.argv[3])
    else:
        agent.build_default_test_plan()

    print(json.dumps({"test_plan": agent.test_plan}, indent=2))
    print(f"\n测试计划已创建，共 {len(agent.test_plan)} 种技术")
    print(f"输出目录：{output_dir}")


if __name__ == "__main__":
    main()
