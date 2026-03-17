#!/usr/bin/env python3
"""使用 Datadog 实施安全监控的 Agent。

通过 Datadog API 配置 Cloud SIEM 检测规则、查询安全信号、
管理日志管道并审计安全监控覆盖情况。
"""

import json
import sys
from pathlib import Path
from datetime import datetime

try:
    import requests
except ImportError:
    requests = None


class DatadogSecurityAgent:
    """管理 Datadog 安全监控配置。"""

    def __init__(self, api_key, app_key, site="datadoghq.com",
                 output_dir="./datadog_security"):
        self.api_key = api_key
        self.app_key = app_key
        self.base_url = f"https://api.{site}/api"
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    def _get(self, path, params=None):
        if not requests:
            return None
        try:
            return requests.get(
                f"{self.base_url}{path}", params=params,
                headers={"DD-API-KEY": self.api_key, "DD-APPLICATION-KEY": self.app_key},
                timeout=15,
            )
        except requests.RequestException:
            return None

    def _post(self, path, data=None):
        if not requests:
            return None
        try:
            return requests.post(
                f"{self.base_url}{path}", json=data,
                headers={"DD-API-KEY": self.api_key, "DD-APPLICATION-KEY": self.app_key,
                          "Content-Type": "application/json"},
                timeout=15,
            )
        except requests.RequestException:
            return None

    def list_security_rules(self):
        """列出已配置的安全检测规则。"""
        resp = self._get("/v2/security_monitoring/rules")
        if resp and resp.status_code == 200:
            rules = resp.json().get("data", [])
            return [{"id": r["id"], "name": r.get("name"), "enabled": r.get("isEnabled"),
                     "type": r.get("type")} for r in rules]
        return []

    def query_security_signals(self, query="*", hours=24):
        """从 Cloud SIEM 查询安全信号。"""
        now = datetime.utcnow()
        body = {
            "filter": {"query": query, "from": f"now-{hours}h", "to": "now"},
            "sort": "timestamp", "page": {"limit": 25},
        }
        resp = self._post("/v2/security_monitoring/signals/search", body)
        if resp and resp.status_code == 200:
            signals = resp.json().get("data", [])
            by_severity = {}
            for s in signals:
                sev = s.get("attributes", {}).get("severity", "unknown")
                by_severity[sev] = by_severity.get(sev, 0) + 1
            return {"total": len(signals), "by_severity": by_severity}
        return {"total": 0}

    def list_log_pipelines(self):
        """列出日志处理管道。"""
        resp = self._get("/v1/logs/config/pipelines")
        if resp and resp.status_code == 200:
            pipelines = resp.json()
            return [{"id": p["id"], "name": p.get("name"), "enabled": p.get("is_enabled"),
                     "type": p.get("type")} for p in pipelines]
        return []

    def check_log_indexes(self):
        """检查日志索引配置中的保留期设置。"""
        resp = self._get("/v1/logs/config/indexes")
        if resp and resp.status_code == 200:
            indexes = resp.json().get("indexes", [])
            for idx in indexes:
                retention = idx.get("num_retention_days", 0)
                if retention < 90:
                    self.findings.append({"severity": "medium", "type": "日志保留期过短",
                                          "detail": f"索引 '{idx.get('name')}' 仅保留 {retention} 天"})
            return indexes
        return []

    def audit_monitors(self):
        """审计安全相关的监控器。"""
        resp = self._get("/v1/monitor", params={"tags": "security"})
        if resp and resp.status_code == 200:
            monitors = resp.json()
            return {"total": len(monitors),
                    "by_state": self._count_by(monitors, lambda m: m.get("overall_state", "unknown"))}
        return {"total": 0}

    def _count_by(self, items, key_fn):
        counts = {}
        for item in items:
            k = key_fn(item)
            counts[k] = counts.get(k, 0) + 1
        return counts

    def generate_report(self):
        rules = self.list_security_rules()
        signals = self.query_security_signals()
        pipelines = self.list_log_pipelines()
        indexes = self.check_log_indexes()
        monitors = self.audit_monitors()

        if len(rules) < 10:
            self.findings.append({"severity": "medium", "type": "规则覆盖率低",
                                  "detail": f"仅配置了 {len(rules)} 条检测规则"})

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "detection_rules": {"count": len(rules), "rules": rules[:20]},
            "security_signals": signals,
            "log_pipelines": {"count": len(pipelines), "pipelines": pipelines},
            "monitors": monitors,
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "datadog_security_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 3:
        print("用法：agent.py <api_key> <app_key> [--site datadoghq.eu]")
        sys.exit(1)
    site = "datadoghq.com"
    if "--site" in sys.argv:
        site = sys.argv[sys.argv.index("--site") + 1]
    agent = DatadogSecurityAgent(sys.argv[1], sys.argv[2], site)
    agent.generate_report()


if __name__ == "__main__":
    main()
