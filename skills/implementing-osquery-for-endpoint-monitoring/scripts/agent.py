#!/usr/bin/env python3
"""Osquery 终端监控 Agent - 生成配置、部署查询并分析结果。"""

import json
import os
import logging
import argparse
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

SECURITY_QUERIES = {
    "process_not_on_disk": {
        "query": "SELECT pid, name, path, cmdline, uid FROM processes WHERE on_disk = 0;",
        "interval": 300,
        "description": "检测从已删除二进制文件运行的进程",
    },
    "listening_ports": {
        "query": (
            "SELECT lp.pid, lp.port, lp.protocol, lp.address, p.name, p.path "
            "FROM listening_ports lp JOIN processes p ON lp.pid = p.pid "
            "WHERE lp.port NOT IN (22, 80, 443, 3306, 5432);"
        ),
        "interval": 600,
        "description": "监控意外的监听端口",
    },
    "outbound_connections": {
        "query": (
            "SELECT pid, remote_address, remote_port, local_port, p.name, p.path "
            "FROM process_open_sockets pos JOIN processes p ON pos.pid = p.pid "
            "WHERE remote_address NOT IN ('0.0.0.0', '127.0.0.1', '::1', '') "
            "AND remote_address NOT LIKE '10.%' AND remote_address NOT LIKE '192.168.%';"
        ),
        "interval": 300,
        "description": "监控外部出站连接",
    },
    "cron_persistence": {
        "query": "SELECT * FROM crontab WHERE command NOT LIKE '%logrotate%' AND command NOT LIKE '%anacron%';",
        "interval": 3600,
        "description": "检测新的 cron 作业持久化",
    },
    "suid_binaries": {
        "query": "SELECT path, mode, uid, gid FROM suid_bin WHERE path NOT LIKE '/usr/%' AND path NOT LIKE '/bin/%';",
        "interval": 3600,
        "description": "检测标准路径外的 SUID 二进制文件",
    },
    "file_integrity_etc": {
        "query": (
            "SELECT path, mtime, size, sha256 FROM file "
            "WHERE path LIKE '/etc/%%' AND mtime > (SELECT CAST(strftime('%s', 'now', '-1 hour') AS INTEGER));"
        ),
        "interval": 600,
        "description": "监控 /etc 中的文件变更",
    },
    "kernel_modules": {
        "query": "SELECT name, size, status, address FROM kernel_modules WHERE status = 'Live';",
        "interval": 3600,
        "description": "监控已加载的内核模块",
    },
    "authorized_keys": {
        "query": "SELECT uid, algorithm, key, key_file FROM authorized_keys;",
        "interval": 3600,
        "description": "监控 SSH 授权密钥",
    },
    "startup_items": {
        "query": "SELECT name, path, source, status, username FROM startup_items;",
        "interval": 3600,
        "description": "监控启动/登录项",
    },
    "shell_history": {
        "query": "SELECT uid, command, history_file FROM shell_history WHERE command LIKE '%curl%pipe%sh%' OR command LIKE '%wget%';",
        "interval": 1800,
        "description": "检测可疑的 shell 历史条目",
    },
}


def generate_osquery_config(queries, log_dir="/var/log/osquery"):
    """生成包含安全监控查询的 osquery.conf。"""
    config = {
        "options": {
            "logger_plugin": "filesystem",
            "logger_path": log_dir,
            "disable_logging": "false",
            "schedule_splay_percent": "10",
            "events_expiry": "3600",
            "database_path": "/var/osquery/osquery.db",
            "verbose": "false",
            "worker_threads": "2",
            "enable_monitor": "true",
        },
        "schedule": {},
        "file_paths": {
            "etc": ["/etc/%%"],
            "binaries": ["/usr/bin/%%", "/usr/sbin/%%", "/bin/%%", "/sbin/%%"],
            "tmp": ["/tmp/%%"],
        },
    }
    for name, query_def in queries.items():
        config["schedule"][name] = {
            "query": query_def["query"],
            "interval": query_def["interval"],
            "description": query_def["description"],
        }
    logger.info("已生成包含 %d 个计划查询的 osquery 配置", len(queries))
    return config


def parse_osquery_results(results_dir):
    """解析结果目录中的 osquery 差异结果日志。"""
    all_results = []
    for filename in sorted(os.listdir(results_dir)):
        if not filename.endswith(".log"):
            continue
        filepath = os.path.join(results_dir, filename)
        with open(filepath, "r") as f:
            for line in f:
                try:
                    entry = json.loads(line.strip())
                    all_results.append(entry)
                except json.JSONDecodeError:
                    continue
    logger.info("已从 %s 解析 %d 条结果", results_dir, len(all_results))
    return all_results


def analyze_results(results):
    """分析 osquery 结果以发现安全问题。"""
    findings = []
    for entry in results:
        name = entry.get("name", "")
        action = entry.get("action", "")
        columns = entry.get("columns", {})
        if name == "process_not_on_disk" and action == "added":
            findings.append({
                "type": "无二进制文件的进程",
                "severity": "critical",
                "details": columns,
                "query": name,
            })
        elif name == "listening_ports" and action == "added":
            port = int(columns.get("port", 0))
            if port > 1024:
                findings.append({
                    "type": "新的监听端口",
                    "severity": "high",
                    "details": columns,
                    "query": name,
                })
        elif name == "cron_persistence" and action == "added":
            findings.append({
                "type": "新的 cron 作业",
                "severity": "high",
                "details": columns,
                "query": name,
            })
        elif name == "suid_binaries" and action == "added":
            findings.append({
                "type": "新的 SUID 二进制文件",
                "severity": "critical",
                "details": columns,
                "query": name,
            })
        elif name == "authorized_keys" and action == "added":
            findings.append({
                "type": "新的 SSH 授权密钥",
                "severity": "high",
                "details": columns,
                "query": name,
            })
    logger.info("分析完成：从 %d 条结果中发现 %d 个安全问题", len(results), len(findings))
    return findings


def generate_report(config, results, findings):
    """生成 osquery 监控报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "scheduled_queries": len(config.get("schedule", {})),
        "total_results_parsed": len(results),
        "security_findings": len(findings),
        "critical_findings": len([f for f in findings if f["severity"] == "critical"]),
        "findings": findings[:50],
    }
    print(f"OSQUERY 报告：{len(findings)} 个发现（{report['critical_findings']} 个严重）")
    return report


def main():
    parser = argparse.ArgumentParser(description="Osquery 终端监控 Agent")
    parser.add_argument("--generate-config", help="osquery.conf 输出路径")
    parser.add_argument("--results-dir", help="Osquery 结果日志目录")
    parser.add_argument("--output", default="osquery_report.json")
    args = parser.parse_args()

    config = generate_osquery_config(SECURITY_QUERIES)

    if args.generate_config:
        with open(args.generate_config, "w") as f:
            json.dump(config, f, indent=2)
        logger.info("配置已保存至 %s", args.generate_config)

    results = []
    findings = []
    if args.results_dir and os.path.isdir(args.results_dir):
        results = parse_osquery_results(args.results_dir)
        findings = analyze_results(results)

    report = generate_report(config, results, findings)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()
