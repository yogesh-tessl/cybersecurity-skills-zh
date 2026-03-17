#!/usr/bin/env python3
"""
内部网络渗透测试 — 自动化流程

自动化内部渗透测试的网络发现、AD 枚举和报告生成。
依赖：nmap、netexec、ldap3、bloodhound-python。

用法：
    python process.py --subnet 10.0.0.0/24 --domain corp.local --dc-ip 10.0.0.5 --output ./results
"""

import subprocess
import json
import os
import sys
import argparse
import socket
import datetime
from pathlib import Path
from typing import Optional


def run_command(cmd: list[str], timeout: int = 300) -> tuple[str, str, int]:
    """执行 shell 命令并返回 stdout、stderr 和返回码。"""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", f"命令在 {timeout}s 后超时", -1
    except FileNotFoundError:
        return "", f"命令未找到：{cmd[0]}", -1


def discover_hosts(subnet: str, output_dir: Path) -> list[str]:
    """发现内部网络上的活跃主机。"""
    print(f"[*] 正在发现 {subnet} 上的活跃主机...")
    output_file = output_dir / "host_discovery"

    stdout, stderr, rc = run_command(
        ["nmap", "-sn", subnet, "-oA", str(output_file)], timeout=600
    )

    live_hosts = []
    gnmap = f"{output_file}.gnmap"
    if os.path.exists(gnmap):
        with open(gnmap) as f:
            for line in f:
                if "Status: Up" in line:
                    ip = line.split(" ")[1]
                    live_hosts.append(ip)

    hosts_file = output_dir / "live_hosts.txt"
    with open(hosts_file, "w") as f:
        f.write("\n".join(live_hosts))

    print(f"[+] 发现 {len(live_hosts)} 个活跃主机")
    return live_hosts


def port_scan(hosts_file: str, output_dir: Path) -> dict:
    """对发现的主机运行端口扫描。"""
    print("[*] 正在对活跃主机进行端口扫描...")
    output_prefix = str(output_dir / "port_scan")

    stdout, stderr, rc = run_command(
        ["nmap", "-sS", "-sV", "-T4", "--top-ports", "1000",
         "-iL", hosts_file, "-oA", output_prefix],
        timeout=3600
    )

    return {"output_prefix": output_prefix, "return_code": rc}


def enumerate_smb_shares(hosts: list[str], username: str, password: str,
                          domain: str, output_dir: Path) -> list[dict]:
    """枚举内部主机上的 SMB 共享。"""
    print("[*] 正在枚举 SMB 共享...")
    results = []

    for host in hosts:
        stdout, stderr, rc = run_command(
            ["netexec", "smb", host, "-u", username, "-p", password,
             "-d", domain, "--shares"],
            timeout=30
        )
        if rc == 0 and stdout:
            results.append({"host": host, "output": stdout})

    output_file = output_dir / "smb_shares.json"
    with open(output_file, "w") as f:
        json.dump(results, f, indent=2)

    print(f"[+] 已枚举 {len(results)} 个主机的共享")
    return results


def check_smb_signing(hosts: list[str], output_dir: Path) -> list[dict]:
    """检查发现主机的 SMB 签名状态。"""
    print("[*] 正在检查 SMB 签名状态...")
    results = []

    for host in hosts:
        stdout, stderr, rc = run_command(
            ["netexec", "smb", host, "--gen-relay-list",
             str(output_dir / "relay_targets.txt")],
            timeout=30
        )
        if "signing:False" in stdout:
            results.append({"host": host, "smb_signing": False})
        elif "signing:True" in stdout:
            results.append({"host": host, "smb_signing": True})

    output_file = output_dir / "smb_signing.json"
    with open(output_file, "w") as f:
        json.dump(results, f, indent=2)

    unsigned = [r for r in results if not r.get("smb_signing")]
    print(f"[+] 发现 {len(unsigned)} 个未启用 SMB 签名的主机")
    return results


def run_bloodhound_collection(username: str, password: str,
                                domain: str, dc_ip: str,
                                output_dir: Path) -> str:
    """运行 BloodHound 数据采集。"""
    print("[*] 正在运行 BloodHound 采集...")
    stdout, stderr, rc = run_command(
        ["bloodhound-python", "-u", username, "-p", password,
         "-d", domain, "-ns", dc_ip, "-c", "all",
         "--output-prefix", str(output_dir / "bloodhound")],
        timeout=600
    )

    if rc == 0:
        print("[+] BloodHound 数据采集成功")
    else:
        print(f"[-] BloodHound 采集出现问题：{stderr[:200]}")

    return str(output_dir)


def check_password_policy(domain: str, dc_ip: str, username: str,
                           password: str) -> dict:
    """获取域密码策略。"""
    print("[*] 正在获取域密码策略...")
    stdout, stderr, rc = run_command(
        ["netexec", "smb", dc_ip, "-u", username, "-p", password,
         "-d", domain, "--pass-pol"],
        timeout=30
    )

    return {"output": stdout, "return_code": rc}


def generate_report(live_hosts: list[str], smb_results: list[dict],
                     signing_results: list[dict], output_dir: Path) -> str:
    """生成内部渗透测试摘要报告。"""
    print("[*] 正在生成报告...")
    report_file = output_dir / "internal_pentest_report.md"
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    with open(report_file, "w") as f:
        f.write("# 内部网络渗透测试报告\n\n")
        f.write(f"**生成时间：** {timestamp}\n\n---\n\n")

        f.write("## 网络发现\n\n")
        f.write(f"活跃主机总数：**{len(live_hosts)}**\n\n")

        f.write("## SMB 共享分析\n\n")
        f.write(f"具有可访问共享的主机：**{len(smb_results)}**\n\n")

        f.write("## SMB 签名状态\n\n")
        unsigned = [r for r in signing_results if not r.get("smb_signing")]
        f.write(f"未启用 SMB 签名的主机：**{len(unsigned)}** 个（存在中继漏洞）\n\n")
        if unsigned:
            f.write("| 主机 | SMB 签名 |\n|------|----------|\n")
            for r in unsigned:
                f.write(f"| {r['host']} | 已禁用 |\n")
            f.write("\n")

        f.write("## 修复建议\n\n")
        f.write("1. 通过 GPO 在所有已加域系统上启用 SMB 签名\n")
        f.write("2. 在全域范围内禁用 LLMNR 和 NBT-NS\n")
        f.write("3. 实施 LAPS，为每台设备设置唯一的本地管理员密码\n")
        f.write("4. 为 Active Directory 部署分层管理模型\n")
        f.write("5. 强制执行强密码策略（14 位以上）\n")
        f.write("6. 使用组托管服务账户（gMSA）\n\n")

    print(f"[+] 报告已生成：{report_file}")
    return str(report_file)


def main():
    parser = argparse.ArgumentParser(description="内部网络渗透测试自动化")
    parser.add_argument("--subnet", required=True, help="目标子网（CIDR 格式）")
    parser.add_argument("--domain", required=True, help="AD 域名")
    parser.add_argument("--dc-ip", required=True, help="域控制器 IP")
    parser.add_argument("--username", default="", help="域用户名")
    parser.add_argument("--password", default="", help="域密码")
    parser.add_argument("--output", default="./results", help="输出目录")
    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print(" 内部网络渗透测试")
    print(f" 子网：{args.subnet}")
    print(f" 域：{args.domain}")
    print("=" * 60)

    live_hosts = discover_hosts(args.subnet, output_dir)
    port_scan(str(output_dir / "live_hosts.txt"), output_dir)

    smb_results = []
    signing_results = check_smb_signing(live_hosts[:50], output_dir)

    if args.username and args.password:
        smb_results = enumerate_smb_shares(
            live_hosts[:50], args.username, args.password, args.domain, output_dir
        )
        run_bloodhound_collection(
            args.username, args.password, args.domain, args.dc_ip, output_dir
        )
        check_password_policy(args.domain, args.dc_ip, args.username, args.password)

    generate_report(live_hosts, smb_results, signing_results, output_dir)
    print("\n[+] 内部渗透测试自动化完成")


if __name__ == "__main__":
    main()
