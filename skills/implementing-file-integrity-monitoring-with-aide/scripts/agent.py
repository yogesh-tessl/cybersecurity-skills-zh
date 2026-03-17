#!/usr/bin/env python3
"""AIDE（高级入侵检测环境）配置生成器和检查运行器。"""

import os
import json
import re
import subprocess
import argparse
from datetime import datetime
from collections import defaultdict

AIDE_RULE_SETS = {
    "critical_binaries": {
        "paths": ["/bin", "/sbin", "/usr/bin", "/usr/sbin"],
        "rule": "p+i+n+u+g+s+b+m+c+sha256+xattrs",
        "description": "监控系统二进制文件的所有属性和 SHA-256 哈希",
    },
    "config_files": {
        "paths": ["/etc"],
        "rule": "p+i+u+g+sha256",
        "description": "监控配置文件的权限、inode、所有权和哈希",
    },
    "boot_files": {
        "paths": ["/boot"],
        "rule": "p+i+n+u+g+s+b+m+c+sha256",
        "description": "对引导文件和内核镜像进行全属性监控",
    },
    "library_files": {
        "paths": ["/lib", "/lib64", "/usr/lib"],
        "rule": "p+i+n+u+g+s+b+sha256",
        "description": "监控共享库是否被未授权修改",
    },
    "log_files": {
        "paths": ["/var/log"],
        "rule": "p+u+g+i",
        "description": "监控日志文件的权限和所有权（不监控内容）",
    },
}

AIDE_EXCLUSIONS = [
    "!/var/log/.*", "!/var/spool/.*", "!/var/cache/.*",
    "!/proc", "!/sys", "!/dev", "!/run", "!/tmp",
    "!/var/lib/dpkg/.*", "!/var/lib/apt/.*",
]


def generate_aide_config(rule_sets=None, db_path="/var/lib/aide/aide.db",
                         db_new_path="/var/lib/aide/aide.db.new",
                         log_path="/var/log/aide/aide.log"):
    """生成 aide.conf 配置文件内容。"""
    if rule_sets is None:
        rule_sets = list(AIDE_RULE_SETS.keys())

    lines = [
        "# AIDE 配置 - 由 agent.py 生成",
        f"# 生成时间：{datetime.utcnow().isoformat()}",
        "",
        f"database_in=file:{db_path}",
        f"database_out=file:{db_new_path}",
        f"database_new=file:{db_new_path}",
        "",
        "# gzip 压缩输出数据库",
        "gzip_dbout=yes",
        "",
        "# 报告设置",
        "report_url=stdout",
        f"report_url=file:{log_path}",
        "",
        "# 规则定义",
        "NORMAL = p+i+n+u+g+s+b+m+c+sha256",
        "PERMS = p+i+u+g",
        "LOG = p+u+g+i",
        "FULL = p+i+n+u+g+s+b+m+c+sha256+xattrs",
        "",
        "# 排除项",
    ]

    for excl in AIDE_EXCLUSIONS:
        lines.append(excl)

    lines.append("")
    lines.append("# 受监控路径")

    for rs_name in rule_sets:
        rs = AIDE_RULE_SETS.get(rs_name)
        if not rs:
            continue
        lines.append(f"# {rs['description']}")
        for path in rs["paths"]:
            lines.append(f"{path} {rs['rule']}")
        lines.append("")

    return "\n".join(lines)


def initialize_baseline():
    """运行 aide --init 创建基线数据库。"""
    result = subprocess.run(
        ["aide", "--init", "--config=/etc/aide/aide.conf"],
        capture_output=True, text=True, timeout=600
    )
    if result.returncode == 0:
        subprocess.run(
            ["cp", "/var/lib/aide/aide.db.new", "/var/lib/aide/aide.db"],
            capture_output=True, text=True
        )
        return {"status": "success", "output": result.stdout[:500]}
    return {"status": "error", "stderr": result.stderr[:500]}


def run_integrity_check():
    """运行 aide --check 并解析结果。"""
    result = subprocess.run(
        ["aide", "--check", "--config=/etc/aide/aide.conf"],
        capture_output=True, text=True, timeout=600
    )
    return parse_aide_output(result.stdout, result.returncode)


def parse_aide_output(output, return_code):
    """将 AIDE 检查输出解析为结构化发现。"""
    findings = {"added": [], "removed": [], "changed": [], "summary": {}}

    section = None
    for line in output.splitlines():
        line = line.strip()
        if "Added entries:" in line or "added:" in line.lower():
            section = "added"
        elif "Removed entries:" in line or "removed:" in line.lower():
            section = "removed"
        elif "Changed entries:" in line or "changed:" in line.lower():
            section = "changed"
        elif line.startswith("f") or line.startswith("d") or line.startswith("l"):
            match = re.match(r"^[fdl!]\s+(.+)", line)
            if match and section:
                filepath = match.group(1).strip()
                severity = _classify_severity(filepath, section)
                findings[section].append({
                    "path": filepath, "severity": severity, "change_type": section,
                })
        elif "Number of entries" in line:
            match = re.match(r"Number of entries:\s*(\d+)", line)
            if match:
                findings["summary"]["total_entries"] = int(match.group(1))

    findings["summary"]["added_count"] = len(findings["added"])
    findings["summary"]["removed_count"] = len(findings["removed"])
    findings["summary"]["changed_count"] = len(findings["changed"])
    findings["summary"]["return_code"] = return_code
    findings["summary"]["integrity_status"] = "clean" if return_code == 0 else "changes_detected"
    return findings


def _classify_severity(filepath, change_type):
    """根据文件路径和变更类型分类严重性。"""
    critical_paths = ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/boot/", "/etc/shadow",
                      "/etc/passwd", "/etc/sudoers", "/etc/ssh/"]
    high_paths = ["/etc/", "/lib/", "/lib64/", "/usr/lib/"]

    if change_type == "removed" and any(filepath.startswith(p) for p in critical_paths):
        return "critical"
    if any(filepath.startswith(p) for p in critical_paths):
        return "critical" if change_type != "added" else "high"
    if any(filepath.startswith(p) for p in high_paths):
        return "high"
    return "medium"


def generate_cron_config(schedule="0 5 * * *", email=None):
    """生成自动化 AIDE 完整性检查的 cron 任务。"""
    cron_script = "#!/bin/bash\n"
    cron_script += "# AIDE 自动化完整性检查\n"
    cron_script += "LOGFILE=/var/log/aide/aide-check-$(date +%Y%m%d).log\n"
    cron_script += "aide --check --config=/etc/aide/aide.conf > $LOGFILE 2>&1\n"
    cron_script += "EXIT_CODE=$?\n"
    cron_script += "if [ $EXIT_CODE -ne 0 ]; then\n"
    if email:
        cron_script += f'  mail -s "AIDE 告警：检测到完整性变更" {email} < $LOGFILE\n'
    cron_script += '  logger -t aide "完整性检查发现变更（退出码 $EXIT_CODE）"\n'
    cron_script += "fi\n"

    cron_entry = f"{schedule} root /usr/local/bin/aide-check.sh"
    return {"script": cron_script, "cron_entry": cron_entry, "schedule": schedule}


def generate_report(config_content, baseline_status, check_findings, cron_config):
    """生成 AIDE 部署和检查报告。"""
    return {
        "report_time": datetime.utcnow().isoformat(),
        "config_lines": len(config_content.splitlines()),
        "monitored_rule_sets": list(AIDE_RULE_SETS.keys()),
        "exclusion_count": len(AIDE_EXCLUSIONS),
        "baseline_status": baseline_status,
        "integrity_check": check_findings,
        "cron_schedule": cron_config,
    }


def main():
    parser = argparse.ArgumentParser(description="AIDE 文件完整性监控代理")
    parser.add_argument("--action", choices=["generate", "init", "check", "full"],
                        default="generate", help="要执行的操作")
    parser.add_argument("--config-output", default="/etc/aide/aide.conf", help="配置输出路径")
    parser.add_argument("--alert-email", help="cron 告警通知的电子邮件地址")
    parser.add_argument("--output", default="aide_report.json")
    parser.add_argument("--rule-sets", nargs="+", default=None,
                        choices=list(AIDE_RULE_SETS.keys()), help="要启用的规则集")
    args = parser.parse_args()

    config_content = generate_aide_config(args.rule_sets)
    baseline_status = {}
    check_findings = {}

    if args.action in ("generate", "full"):
        os.makedirs(os.path.dirname(args.config_output), exist_ok=True)
        with open(args.config_output, "w") as f:
            f.write(config_content)
        print(f"[+] AIDE 配置已写入 {args.config_output}")

    if args.action in ("init", "full"):
        baseline_status = initialize_baseline()
        print(f"[+] 基线初始化：{baseline_status['status']}")

    if args.action in ("check", "full"):
        check_findings = run_integrity_check()
        s = check_findings.get("summary", {})
        print(f"[+] 检查结果：新增={s.get('added_count', 0)} 删除={s.get('removed_count', 0)} "
              f"变更={s.get('changed_count', 0)}")

    cron_config = generate_cron_config(email=args.alert_email)
    report = generate_report(config_content, baseline_status, check_findings, cron_config)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
