#!/usr/bin/env python3
"""
勒索软件前驱活动检测引擎

分析网络日志（Zeek 格式）以检测勒索软件前驱模式：
- 通过统计间隔分析进行 C2 信标检测
- 内部侦察扫描
- Kerberoasting 和凭据采集指标
- 管理共享枚举
- 通过大型 SMB 传输进行数据暂存

读取 Zeek TSV 日志并生成结构化告警。
"""

import csv
import json
import math
import os
import sys
import statistics
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional


@dataclass
class PrecursorAlert:
    alert_id: str
    timestamp: str
    source_ip: str
    dest_ip: str
    category: str
    confidence: str
    kill_chain_phase: str
    description: str
    mitre_technique: str
    evidence: list = field(default_factory=list)


class BeaconDetector:
    """通过分析连接间隔模式检测 C2 信标行为。"""

    def __init__(self, min_connections: int = 20, beacon_score_threshold: float = 0.7):
        self.min_connections = min_connections
        self.beacon_score_threshold = beacon_score_threshold
        self.connections = defaultdict(list)

    def add_connection(self, src_ip: str, dst_ip: str, timestamp: float, orig_bytes: int, resp_bytes: int):
        key = (src_ip, dst_ip)
        self.connections[key].append({
            "ts": timestamp,
            "orig_bytes": orig_bytes,
            "resp_bytes": resp_bytes,
        })

    def calculate_beacon_score(self, timestamps: list) -> dict:
        """根据连接间隔规律性计算信标评分。"""
        if len(timestamps) < self.min_connections:
            return {"score": 0.0, "interval": 0, "jitter": 0}

        sorted_ts = sorted(timestamps)
        intervals = [sorted_ts[i + 1] - sorted_ts[i] for i in range(len(sorted_ts) - 1)]

        if not intervals:
            return {"score": 0.0, "interval": 0, "jitter": 0}

        median_interval = statistics.median(intervals)
        if median_interval == 0:
            return {"score": 0.0, "interval": 0, "jitter": 0}

        # 计算变异系数（越低越规律，越可能是信标）
        try:
            stdev = statistics.stdev(intervals)
            cv = stdev / median_interval
        except statistics.StatisticsError:
            cv = 0

        # 信标评分：变异系数的倒数，上限为 1.0
        # 完美信标（cv=0）得分 1.0，高变异得分低
        if cv == 0:
            score = 1.0
        else:
            score = max(0, min(1.0, 1.0 - cv))

        # 对极短间隔降分（5 秒以内可能是合法的 keepalive）
        if median_interval < 5:
            score *= 0.5

        # 对极长间隔降分（超过 1 小时——不太可能是活跃 C2）
        if median_interval > 3600:
            score *= 0.7

        return {
            "score": round(score, 3),
            "interval": round(median_interval, 1),
            "jitter": round(stdev, 1) if stdev else 0,
            "connection_count": len(timestamps),
        }

    def detect(self) -> list:
        """检测已采集连接中的信标模式。"""
        alerts = []
        for (src_ip, dst_ip), conns in self.connections.items():
            timestamps = [c["ts"] for c in conns]
            result = self.calculate_beacon_score(timestamps)

            if result["score"] >= self.beacon_score_threshold:
                # 检查载荷大小一致性（另一个信标指标）
                orig_sizes = [c["orig_bytes"] for c in conns if c["orig_bytes"] > 0]
                size_consistency = 0.0
                if len(orig_sizes) >= 5:
                    try:
                        size_cv = statistics.stdev(orig_sizes) / statistics.mean(orig_sizes)
                        size_consistency = max(0, 1.0 - size_cv)
                    except (statistics.StatisticsError, ZeroDivisionError):
                        pass

                combined_score = (result["score"] * 0.7) + (size_consistency * 0.3)

                if combined_score >= self.beacon_score_threshold:
                    confidence = "High" if combined_score >= 0.9 else "Medium"
                    alert = PrecursorAlert(
                        alert_id=f"BEACON-{src_ip}-{dst_ip}",
                        timestamp=datetime.fromtimestamp(max(timestamps)).isoformat(),
                        source_ip=src_ip,
                        dest_ip=dst_ip,
                        category="C2 信标",
                        confidence=confidence,
                        kill_chain_phase="命令与控制",
                        description=(
                            f"检测到信标模式：{result['connection_count']} 个连接，"
                            f"间隔 {result['interval']} 秒（抖动：{result['jitter']} 秒，"
                            f"信标评分：{combined_score:.3f}）"
                        ),
                        mitre_technique="T1071 - 应用层协议",
                        evidence=[
                            f"信标评分：{combined_score:.3f}",
                            f"间隔：{result['interval']} 秒",
                            f"抖动：{result['jitter']} 秒",
                            f"载荷大小一致性：{size_consistency:.3f}",
                            f"连接数：{result['connection_count']}",
                        ],
                    )
                    alerts.append(alert)
        return alerts


class ScanDetector:
    """检测内部侦察扫描行为。"""

    def __init__(self, unique_dest_threshold: int = 30, time_window_seconds: int = 300):
        self.threshold = unique_dest_threshold
        self.window = time_window_seconds
        self.connections = defaultdict(list)

    def add_connection(self, src_ip: str, dst_ip: str, dst_port: int, timestamp: float):
        self.connections[src_ip].append({
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "ts": timestamp,
        })

    def detect(self) -> list:
        alerts = []
        for src_ip, conns in self.connections.items():
            sorted_conns = sorted(conns, key=lambda c: c["ts"])

            # Sliding window analysis
            window_start = 0
            for window_end in range(len(sorted_conns)):
                while (sorted_conns[window_end]["ts"] - sorted_conns[window_start]["ts"]) > self.window:
                    window_start += 1

                window_conns = sorted_conns[window_start:window_end + 1]
                unique_dests = set(c["dst_ip"] for c in window_conns)
                unique_ports = set(c["dst_port"] for c in window_conns)

                if len(unique_dests) >= self.threshold:
                    alert = PrecursorAlert(
                        alert_id=f"SCAN-{src_ip}-{int(sorted_conns[window_start]['ts'])}",
                        timestamp=datetime.fromtimestamp(sorted_conns[window_end]["ts"]).isoformat(),
                        source_ip=src_ip,
                        dest_ip="Multiple",
                        category="内部侦察",
                        confidence="High" if len(unique_dests) >= self.threshold * 2 else "Medium",
                        kill_chain_phase="发现",
                        description=(
                            f"内部扫描：在 {self.window} 秒窗口内对 "
                            f"{len(unique_ports)} 个端口扫描了 {len(unique_dests)} 个唯一目标"
                        ),
                        mitre_technique="T1046 - 网络服务发现",
                        evidence=[
                            f"唯一目标数：{len(unique_dests)}",
                            f"唯一端口：{sorted(unique_ports)}",
                            f"总连接数：{len(window_conns)}",
                            f"时间窗口：{self.window} 秒",
                        ],
                    )
                    alerts.append(alert)
                    break  # 每个源 IP 每个窗口只生成一个告警

        return alerts


class CredentialHarvestDetector:
    """检测 Kerberoasting 和凭据采集模式。"""

    def __init__(self, kerberoast_threshold: int = 5):
        self.threshold = kerberoast_threshold
        self.tgs_requests = defaultdict(list)
        self.smb_failures = defaultdict(int)

    def add_kerberos_event(self, src_ip: str, service_name: str, encryption_type: str, timestamp: float):
        self.tgs_requests[src_ip].append({
            "service": service_name,
            "enc_type": encryption_type,
            "ts": timestamp,
        })

    def add_smb_failure(self, src_ip: str, dst_ip: str):
        self.smb_failures[src_ip] += 1

    def detect(self) -> list:
        alerts = []

        # Kerberoasting：对多个唯一服务发起 RC4 加密的 TGS 请求
        for src_ip, requests in self.tgs_requests.items():
            rc4_requests = [r for r in requests if "rc4" in r.get("enc_type", "").lower()
                          or "23" in str(r.get("enc_type", ""))]
            unique_services = set(r["service"] for r in rc4_requests)

            if len(unique_services) >= self.threshold:
                alert = PrecursorAlert(
                    alert_id=f"KERB-{src_ip}",
                    timestamp=datetime.fromtimestamp(max(r["ts"] for r in rc4_requests)).isoformat(),
                    source_ip=src_ip,
                    dest_ip="Domain Controller",
                    category="Kerberoasting",
                    confidence="High",
                    kill_chain_phase="凭据访问",
                    description=(
                        f"疑似 Kerberoasting：单主机发出 {len(unique_services)} 个"
                        f"唯一服务票据请求（RC4 加密）"
                    ),
                    mitre_technique="T1558.003 - Kerberoasting",
                    evidence=[
                        f"目标唯一服务数：{len(unique_services)}",
                        f"RC4 加密请求数：{len(rc4_requests)}",
                        f"服务：{list(unique_services)[:10]}",
                    ],
                )
                alerts.append(alert)

        # SMB 暴力破解
        for src_ip, count in self.smb_failures.items():
            if count >= 10:
                alert = PrecursorAlert(
                    alert_id=f"SMB-BRUTE-{src_ip}",
                    timestamp=datetime.now().isoformat(),
                    source_ip=src_ip,
                    dest_ip="Multiple",
                    category="SMB 暴力破解",
                    confidence="Medium",
                    kill_chain_phase="凭据访问",
                    description=f"SMB 认证失败：{count} 次失败尝试",
                    mitre_technique="T1110 - 暴力破解",
                    evidence=[f"SMB 认证失败次数：{count}"],
                )
                alerts.append(alert)

        return alerts


class AdminShareDetector:
    """检测对管理共享（C$、ADMIN$、IPC$）的可疑访问。"""

    def __init__(self, threshold: int = 5):
        self.threshold = threshold
        self.share_access = defaultdict(lambda: defaultdict(set))

    def add_share_access(self, src_ip: str, dst_ip: str, share_name: str, timestamp: float):
        admin_shares = {"ADMIN$", "C$", "IPC$", "D$", "E$"}
        normalized_share = share_name.split("\\")[-1].upper()
        if normalized_share in admin_shares:
            self.share_access[src_ip][normalized_share].add(dst_ip)

    def detect(self) -> list:
        alerts = []
        for src_ip, shares in self.share_access.items():
            total_targets = set()
            for share, targets in shares.items():
                total_targets.update(targets)

            if len(total_targets) >= self.threshold:
                alert = PrecursorAlert(
                    alert_id=f"ADMINSHARE-{src_ip}",
                    timestamp=datetime.now().isoformat(),
                    source_ip=src_ip,
                    dest_ip="Multiple",
                    category="管理共享枚举",
                    confidence="High" if len(total_targets) >= self.threshold * 2 else "Medium",
                    kill_chain_phase="横向移动",
                    description=(
                        f"管理共享访问了 {len(total_targets)} 台主机："
                        f"访问的共享：{list(shares.keys())}"
                    ),
                    mitre_technique="T1021.002 - SMB/Windows 管理共享",
                    evidence=[
                        f"唯一目标数：{len(total_targets)}",
                        f"访问的共享：{dict((s, len(t)) for s, t in shares.items())}",
                    ],
                )
                alerts.append(alert)

        return alerts


class RansomwarePrecursorEngine:
    """协调所有检测模块。"""

    def __init__(self):
        self.beacon_detector = BeaconDetector()
        self.scan_detector = ScanDetector()
        self.cred_detector = CredentialHarvestDetector()
        self.share_detector = AdminShareDetector()
        self.alerts = []

    def load_zeek_conn_log(self, filepath: str):
        """解析 Zeek conn.log 以进行信标和扫描检测。"""
        with open(filepath, "r") as f:
            for line in f:
                if line.startswith("#"):
                    continue
                fields = line.strip().split("\t")
                if len(fields) < 20:
                    continue
                try:
                    ts = float(fields[0])
                    src_ip = fields[2]
                    src_port = int(fields[3]) if fields[3] != "-" else 0
                    dst_ip = fields[4]
                    dst_port = int(fields[5]) if fields[5] != "-" else 0
                    proto = fields[6]
                    orig_bytes = int(fields[9]) if fields[9] != "-" else 0
                    resp_bytes = int(fields[10]) if fields[10] != "-" else 0

                    # 发送至信标检测器（外部目标）
                    if not self._is_internal(dst_ip):
                        self.beacon_detector.add_connection(src_ip, dst_ip, ts, orig_bytes, resp_bytes)

                    # 发送至扫描检测器（内部目标）
                    if self._is_internal(src_ip) and self._is_internal(dst_ip):
                        self.scan_detector.add_connection(src_ip, dst_ip, dst_port, ts)
                except (ValueError, IndexError):
                    continue

    def _is_internal(self, ip: str) -> bool:
        """检查 IP 是否属于 RFC1918 私有地址范围。"""
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            first = int(parts[0])
            second = int(parts[1])
            if first == 10:
                return True
            if first == 172 and 16 <= second <= 31:
                return True
            if first == 192 and second == 168:
                return True
        except ValueError:
            pass
        return False

    def run_detection(self) -> list:
        """运行所有检测器并返回合并后的告警。"""
        self.alerts = []
        self.alerts.extend(self.beacon_detector.detect())
        self.alerts.extend(self.scan_detector.detect())
        self.alerts.extend(self.cred_detector.detect())
        self.alerts.extend(self.share_detector.detect())

        # 按置信度排序（High 优先）
        confidence_order = {"High": 0, "Medium": 1, "Low": 2}
        self.alerts.sort(key=lambda a: confidence_order.get(a.confidence, 3))

        return self.alerts

    def generate_report(self) -> str:
        """生成格式化的检测报告。"""
        if not self.alerts:
            self.run_detection()

        lines = []
        lines.append("=" * 70)
        lines.append("勒索软件前驱活动检测报告")
        lines.append("=" * 70)
        lines.append(f"生成时间：{datetime.now().isoformat()}")
        lines.append(f"告警总数：{len(self.alerts)}")

        by_category = defaultdict(list)
        for alert in self.alerts:
            by_category[alert.category].append(alert)

        lines.append(f"\n告警类别：")
        for cat, cat_alerts in sorted(by_category.items()):
            lines.append(f"  - {cat}: {len(cat_alerts)}")

        lines.append("")
        for i, alert in enumerate(self.alerts, 1):
            lines.append("-" * 50)
            lines.append(f"告警 #{i}: {alert.alert_id}")
            lines.append(f"  类别：{alert.category}")
            lines.append(f"  置信度：{alert.confidence}")
            lines.append(f"  Kill Chain：{alert.kill_chain_phase}")
            lines.append(f"  源 IP：{alert.source_ip}")
            lines.append(f"  目标 IP：{alert.dest_ip}")
            lines.append(f"  MITRE：{alert.mitre_technique}")
            lines.append(f"  描述：{alert.description}")
            lines.append(f"  证据：")
            for e in alert.evidence:
                lines.append(f"    - {e}")

        lines.append("")
        lines.append("=" * 70)
        return "\n".join(lines)


def main():
    """使用示例数据或 Zeek 日志文件运行检测引擎。"""
    engine = RansomwarePrecursorEngine()

    # 检查 Zeek conn.log 参数
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
        if os.path.exists(log_file):
            print(f"加载 Zeek conn.log：{log_file}")
            engine.load_zeek_conn_log(log_file)
        else:
            print(f"文件未找到：{log_file}")
            sys.exit(1)
    else:
        # 使用模拟数据演示
        print("未提供 Zeek 日志，使用模拟信标数据运行...")
        import time

        base_time = time.time() - 3600  # 1 小时前

        # 模拟 Cobalt Strike 信标（60 秒间隔）
        for i in range(40):
            jitter = (i % 3) * 2  # Small jitter
            engine.beacon_detector.add_connection(
                "10.1.5.42", "185.220.101.42",
                base_time + (i * 60) + jitter,
                orig_bytes=48, resp_bytes=128,
            )

        # 模拟内部端口扫描
        for i in range(50):
            engine.scan_detector.add_connection(
                "10.1.5.42", f"10.1.5.{100 + i}", 445,
                base_time + 1800 + (i * 2),
            )

        # 模拟 Kerberoasting
        for i in range(8):
            engine.cred_detector.add_kerberos_event(
                "10.1.5.42", f"MSSQLSvc/sql{i}.corp.local:1433",
                "rc4-hmac", base_time + 2000 + (i * 5),
            )

        # 模拟管理共享访问
        for i in range(12):
            engine.share_detector.add_share_access(
                "10.1.5.42", f"10.1.5.{200 + i}", "ADMIN$",
                base_time + 2500 + (i * 10),
            )

    report = engine.generate_report()
    print(report)

    # 将告警导出为 JSON
    alerts_json = [asdict(a) for a in engine.alerts]
    output_path = Path(__file__).parent / "precursor_alerts.json"
    with open(output_path, "w") as f:
        json.dump(alerts_json, f, indent=2)
    print(f"\n告警已导出至：{output_path}")


if __name__ == "__main__":
    main()
