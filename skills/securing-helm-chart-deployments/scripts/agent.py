#!/usr/bin/env python3
"""保护 Helm Chart 部署的 Agent。

验证 Chart 来源，渲染并扫描模板中的安全错误配置，
检查安全上下文，并强制执行 Helm 部署安全基线。
"""

import json
import subprocess
import sys
import re
from pathlib import Path
from datetime import datetime

try:
    import yaml
except ImportError:
    yaml = None


class HelmSecurityAgent:
    """审计 Helm Chart 部署中的安全问题。"""

    def __init__(self, chart_path, output_dir="./helm_audit"):
        self.chart_path = Path(chart_path)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    def _run(self, cmd, timeout=60):
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return result.stdout, result.stderr, result.returncode
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            return "", str(e), -1

    def lint_chart(self, values_file=None):
        """以严格模式运行 helm lint。"""
        cmd = ["helm", "lint", str(self.chart_path), "--strict"]
        if values_file:
            cmd.extend(["--values", values_file])
        stdout, stderr, rc = self._run(cmd)
        if rc != 0:
            self.findings.append({
                "severity": "medium",
                "type": "Lint 失败",
                "detail": stderr.strip() or stdout.strip(),
            })
        return {"returncode": rc, "output": stdout.strip(), "errors": stderr.strip()}

    def render_templates(self, values_file=None, release_name="audit"):
        """渲染 Helm 模板而不部署。"""
        cmd = ["helm", "template", release_name, str(self.chart_path)]
        if values_file:
            cmd.extend(["--values", values_file])
        stdout, stderr, rc = self._run(cmd)
        if rc == 0:
            rendered_path = self.output_dir / "rendered.yaml"
            rendered_path.write_text(stdout)
            return str(rendered_path)
        return None

    def check_security_contexts(self, rendered_path):
        """检查渲染清单中的安全上下文问题。"""
        issues = []
        content = Path(rendered_path).read_text()

        checks = [
            (r"privileged:\s*true", "high", "检测到特权容器"),
            (r"hostNetwork:\s*true", "high", "宿主机网络访问已启用"),
            (r"hostPID:\s*true", "high", "宿主机 PID 命名空间已共享"),
            (r"allowPrivilegeEscalation:\s*true", "medium", "允许权限提升"),
            (r"runAsUser:\s*0\b", "medium", "以 root 运行（UID 0）"),
        ]

        positive_checks = [
            (r"readOnlyRootFilesystem:\s*true", "readOnlyRootFilesystem"),
            (r"runAsNonRoot:\s*true", "runAsNonRoot"),
            (r"drop:\s*\n\s*-\s*ALL", "丢弃所有能力（drop ALL）"),
        ]

        for pattern, severity, msg in checks:
            if re.search(pattern, content):
                issues.append({"severity": severity, "issue": msg})
                self.findings.append({"severity": severity, "type": "安全上下文", "detail": msg})

        for pattern, name in positive_checks:
            if not re.search(pattern, content):
                issues.append({"severity": "medium", "issue": f"缺少：{name}"})
                self.findings.append({"severity": "medium", "type": "缺少加固项", "detail": f"缺少：{name}"})

        if "resources:" not in content:
            issues.append({"severity": "medium", "issue": "未定义资源限制"})
            self.findings.append({"severity": "medium", "type": "缺少资源限制", "detail": "未设置 CPU/内存限制"})

        return issues

    def verify_chart_signature(self, keyring=None):
        """验证 Helm Chart 来源签名。"""
        tgz = list(self.chart_path.parent.glob(f"{self.chart_path.name}-*.tgz"))
        if not tgz:
            return {"verified": False, "reason": "未找到已打包的 Chart"}
        cmd = ["helm", "verify", str(tgz[0])]
        if keyring:
            cmd.extend(["--keyring", keyring])
        stdout, stderr, rc = self._run(cmd)
        if rc != 0:
            self.findings.append({"severity": "medium", "type": "未签名 Chart", "detail": "Chart 签名未验证"})
        return {"verified": rc == 0, "output": stdout.strip() or stderr.strip()}

    def check_image_references(self, rendered_path):
        """检查镜像引用是否使用摘要或标签。"""
        content = Path(rendered_path).read_text()
        issues = []
        for m in re.finditer(r'image:\s*["\']?([^"\'\s]+)["\']?', content):
            image = m.group(1)
            if ":latest" in image:
                issues.append({"image": image, "issue": "使用了 :latest 标签"})
                self.findings.append({"severity": "medium", "type": "镜像标签", "detail": f"latest 标签：{image}"})
            elif "@sha256:" not in image and ":" not in image:
                issues.append({"image": image, "issue": "未指定标签或摘要"})
        return issues

    def scan_with_kubesec(self, rendered_path):
        """使用 kubesec 扫描渲染后的模板（如果可用）。"""
        stdout, stderr, rc = self._run(["kubesec", "scan", rendered_path])
        if rc < 0:
            return {"available": False}
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            return {"error": "解析失败"}

    def generate_report(self, values_file=None):
        lint = self.lint_chart(values_file)
        rendered = self.render_templates(values_file)
        sec_ctx = []
        images = []
        if rendered:
            sec_ctx = self.check_security_contexts(rendered)
            images = self.check_image_references(rendered)

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "chart": str(self.chart_path),
            "lint_result": lint,
            "security_context_issues": sec_ctx,
            "image_issues": images,
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "helm_security_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 2:
        print("用法：agent.py <chart_path> [--values values.yaml]")
        sys.exit(1)
    chart = sys.argv[1]
    values = None
    if "--values" in sys.argv:
        values = sys.argv[sys.argv.index("--values") + 1]
    agent = HelmSecurityAgent(chart)
    agent.generate_report(values)


if __name__ == "__main__":
    main()
