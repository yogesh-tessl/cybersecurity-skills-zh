#!/usr/bin/env python3
"""
主动安全违规遏制（Active Security Breach Containment）自动化脚本

在主动安全违规期间自动执行遏制措施：
- 查询 SIEM 进行范围评估
- 通过 EDR API 隔离端点
- 在防火墙层面封锁 IP/域名
- 禁用已失陷的 AD 账户
- 生成遏制行动审计日志

依赖：
    pip install requests ldap3 python-dateutil pyyaml
"""

import argparse
import csv
import hashlib
import json
import logging
import os
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    import requests
except ImportError:
    print("请安装 requests：pip install requests")
    sys.exit(1)

try:
    from ldap3 import Server, Connection, MODIFY_REPLACE, ALL
except ImportError:
    ldap3_available = False
else:
    ldap3_available = True

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(f"containment_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"),
    ],
)
logger = logging.getLogger("breach_containment")


class ContainmentActionLog:
    """记录所有遏制行动及时间戳，用于审计追踪。"""

    def __init__(self, incident_id: str):
        self.incident_id = incident_id
        self.actions = []
        self.start_time = datetime.now(timezone.utc)

    def log_action(self, action_type: str, target: str, result: str, details: str = ""):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "incident_id": self.incident_id,
            "action_type": action_type,
            "target": target,
            "result": result,
            "details": details,
            "operator": os.getenv("USERNAME", os.getenv("USER", "unknown")),
        }
        self.actions.append(entry)
        logger.info(f"[{action_type}] {target}: {result} - {details}")

    def export_csv(self, filepath: str):
        if not self.actions:
            logger.warning("无可导出的行动记录")
            return
        with open(filepath, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=self.actions[0].keys())
            writer.writeheader()
            writer.writerows(self.actions)
        logger.info(f"遏制日志已导出至 {filepath}")

    def export_json(self, filepath: str):
        report = {
            "incident_id": self.incident_id,
            "containment_start": self.start_time.isoformat(),
            "containment_end": datetime.now(timezone.utc).isoformat(),
            "total_actions": len(self.actions),
            "actions": self.actions,
        }
        with open(filepath, "w") as f:
            json.dump(report, f, indent=2)
        logger.info(f"遏制报告已导出至 {filepath}")


class CrowdStrikeContainment:
    """通过 API 实现 CrowdStrike Falcon 端点遏制。"""

    def __init__(self, client_id: str, client_secret: str, base_url: str = "https://api.crowdstrike.com"):
        self.base_url = base_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.token = None

    def authenticate(self):
        resp = requests.post(
            f"{self.base_url}/oauth2/token",
            data={"client_id": self.client_id, "client_secret": self.client_secret},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        resp.raise_for_status()
        self.token = resp.json()["access_token"]
        logger.info("已通过 CrowdStrike Falcon API 认证")

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}

    def get_device_id_by_hostname(self, hostname: str) -> Optional[str]:
        resp = requests.get(
            f"{self.base_url}/devices/queries/devices/v1",
            headers=self._headers(),
            params={"filter": f"hostname:'{hostname}'"},
        )
        resp.raise_for_status()
        resources = resp.json().get("resources", [])
        return resources[0] if resources else None

    def contain_host(self, device_id: str) -> dict:
        resp = requests.post(
            f"{self.base_url}/devices/entities/devices-actions/v2",
            headers=self._headers(),
            params={"action_name": "contain"},
            json={"ids": [device_id]},
        )
        resp.raise_for_status()
        return resp.json()

    def lift_containment(self, device_id: str) -> dict:
        resp = requests.post(
            f"{self.base_url}/devices/entities/devices-actions/v2",
            headers=self._headers(),
            params={"action_name": "lift_containment"},
            json={"ids": [device_id]},
        )
        resp.raise_for_status()
        return resp.json()

    def get_detections(self, severity: str = "Critical") -> list:
        resp = requests.get(
            f"{self.base_url}/detects/queries/detects/v1",
            headers=self._headers(),
            params={"filter": f"max_severity_displayname:'{severity}'+status:'new'", "limit": 100},
        )
        resp.raise_for_status()
        return resp.json().get("resources", [])


class SentinelOneContainment:
    """通过 API 实现 SentinelOne 端点遏制。"""

    def __init__(self, api_token: str, base_url: str):
        self.base_url = base_url
        self.api_token = api_token

    def _headers(self):
        return {"Authorization": f"ApiToken {self.api_token}", "Content-Type": "application/json"}

    def disconnect_agent(self, agent_id: str) -> dict:
        resp = requests.post(
            f"{self.base_url}/web/api/v2.1/agents/actions/disconnect",
            headers=self._headers(),
            json={"filter": {"ids": [agent_id]}, "data": {}},
        )
        resp.raise_for_status()
        return resp.json()

    def reconnect_agent(self, agent_id: str) -> dict:
        resp = requests.post(
            f"{self.base_url}/web/api/v2.1/agents/actions/connect",
            headers=self._headers(),
            json={"filter": {"ids": [agent_id]}, "data": {}},
        )
        resp.raise_for_status()
        return resp.json()


class ActiveDirectoryContainment:
    """通过 LDAP 实现 Active Directory 账户遏制。"""

    def __init__(self, server_addr: str, domain: str, username: str, password: str):
        if not ldap3_available:
            raise ImportError("需要 ldap3 包：pip install ldap3")
        self.server = Server(server_addr, get_info=ALL)
        self.domain = domain
        self.conn = Connection(self.server, user=f"{domain}\\{username}", password=password, auto_bind=True)

    def disable_account(self, sam_account_name: str) -> bool:
        search_base = ",".join([f"DC={part}" for part in self.domain.split(".")])
        self.conn.search(
            search_base,
            f"(sAMAccountName={sam_account_name})",
            attributes=["userAccountControl", "distinguishedName"],
        )
        if not self.conn.entries:
            logger.warning(f"账户 {sam_account_name} 在 AD 中未找到")
            return False

        dn = self.conn.entries[0].distinguishedName.value
        current_uac = int(self.conn.entries[0].userAccountControl.value)
        # 设置 ACCOUNTDISABLE 标志位（第 1 位，值为 2）
        new_uac = current_uac | 0x0002
        self.conn.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, [str(new_uac)])]})
        logger.info(f"已禁用 AD 账户：{sam_account_name}")
        return True

    def reset_password(self, sam_account_name: str, new_password: str) -> bool:
        search_base = ",".join([f"DC={part}" for part in self.domain.split(".")])
        self.conn.search(search_base, f"(sAMAccountName={sam_account_name})", attributes=["distinguishedName"])
        if not self.conn.entries:
            return False
        dn = self.conn.entries[0].distinguishedName.value
        encoded_pw = f'"{new_password}"'.encode("utf-16-le")
        self.conn.modify(dn, {"unicodePwd": [(MODIFY_REPLACE, [encoded_pw])]})
        logger.info(f"已重置 AD 账户密码：{sam_account_name}")
        return True


class FirewallContainment:
    """在网络边界封锁 IP 和域名。"""

    @staticmethod
    def block_ips_iptables(ip_list: list, chain: str = "INPUT") -> list:
        results = []
        for ip in ip_list:
            try:
                cmd = ["iptables", "-A", chain, "-s", ip, "-j", "DROP"]
                subprocess.run(cmd, capture_output=True, text=True, check=True)
                cmd_out = ["iptables", "-A", "OUTPUT", "-d", ip, "-j", "DROP"]
                subprocess.run(cmd_out, capture_output=True, text=True, check=True)
                results.append({"ip": ip, "status": "blocked", "method": "iptables"})
                logger.info(f"已通过 iptables 封锁 IP：{ip}")
            except subprocess.CalledProcessError as e:
                results.append({"ip": ip, "status": "failed", "error": str(e)})
                logger.error(f"封锁 IP {ip} 失败：{e}")
        return results

    @staticmethod
    def block_ips_windows_firewall(ip_list: list) -> list:
        results = []
        for ip in ip_list:
            try:
                rule_name = f"IR_Block_{ip.replace('.', '_')}"
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=block",
                    f"remoteip={ip}", "protocol=any",
                ]
                subprocess.run(cmd, capture_output=True, text=True, check=True)
                cmd_out = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}_out", "dir=out", "action=block",
                    f"remoteip={ip}", "protocol=any",
                ]
                subprocess.run(cmd_out, capture_output=True, text=True, check=True)
                results.append({"ip": ip, "status": "blocked", "method": "windows_firewall"})
                logger.info(f"已通过 Windows 防火墙封锁 IP：{ip}")
            except subprocess.CalledProcessError as e:
                results.append({"ip": ip, "status": "failed", "error": str(e)})
                logger.error(f"封锁 IP {ip} 失败：{e}")
        return results

    @staticmethod
    def block_domains_hosts_file(domain_list: list) -> list:
        results = []
        hosts_path = r"C:\Windows\System32\drivers\etc\hosts" if os.name == "nt" else "/etc/hosts"
        try:
            with open(hosts_path, "a") as f:
                for domain in domain_list:
                    f.write(f"\n0.0.0.0 {domain}  # IR Containment Block")
                    results.append({"domain": domain, "status": "sinkholed", "method": "hosts_file"})
                    logger.info(f"已汇黑洞域名：{domain}")
        except PermissionError:
            logger.error("修改 hosts 文件权限不足，请以管理员身份运行。")
            for domain in domain_list:
                results.append({"domain": domain, "status": "failed", "error": "permission_denied"})
        return results


class SplunkScopeAssessment:
    """查询 Splunk SIEM 进行事件范围评估。"""

    def __init__(self, base_url: str, token: str):
        self.base_url = base_url
        self.token = token

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}

    def search(self, query: str, earliest: str = "-24h", latest: str = "now") -> dict:
        resp = requests.post(
            f"{self.base_url}/services/search/jobs",
            headers=self._headers(),
            data={
                "search": f"search {query}",
                "earliest_time": earliest,
                "latest_time": latest,
                "output_mode": "json",
            },
            verify=False,
        )
        resp.raise_for_status()
        return resp.json()

    def find_related_hosts(self, attacker_ip: str) -> dict:
        query = f"""index=security (src_ip="{attacker_ip}" OR dest_ip="{attacker_ip}")
| stats count values(dest_ip) as targets values(src_ip) as sources by sourcetype
| sort -count"""
        return self.search(query)

    def find_compromised_accounts(self, host_list: list) -> dict:
        hosts_filter = " OR ".join([f'src="{h}"' for h in host_list])
        query = f"""index=security EventCode=4624 ({hosts_filter})
| stats count values(src) as source_hosts by Account_Name, Logon_Type
| where Logon_Type IN ("3","10")
| sort -count"""
        return self.search(query)


def collect_volatile_evidence(output_dir: str) -> dict:
    """在遏制前从当前系统收集易失性证据（Volatile Evidence）。"""
    os.makedirs(output_dir, exist_ok=True)
    evidence = {}

    # 网络连接
    try:
        if os.name == "nt":
            result = subprocess.run(["netstat", "-anob"], capture_output=True, text=True)
        else:
            result = subprocess.run(["ss", "-tulnp"], capture_output=True, text=True)
        netconn_file = os.path.join(output_dir, "network_connections.txt")
        with open(netconn_file, "w") as f:
            f.write(result.stdout)
        evidence["network_connections"] = {
            "file": netconn_file,
            "sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
        }
    except Exception as e:
        logger.error(f"收集网络连接失败：{e}")

    # 运行中进程
    try:
        if os.name == "nt":
            result = subprocess.run(["tasklist", "/V", "/FO", "CSV"], capture_output=True, text=True)
        else:
            result = subprocess.run(["ps", "auxwwf"], capture_output=True, text=True)
        proc_file = os.path.join(output_dir, "running_processes.txt")
        with open(proc_file, "w") as f:
            f.write(result.stdout)
        evidence["running_processes"] = {
            "file": proc_file,
            "sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
        }
    except Exception as e:
        logger.error(f"收集进程列表失败：{e}")

    # DNS 缓存
    try:
        if os.name == "nt":
            result = subprocess.run(["ipconfig", "/displaydns"], capture_output=True, text=True)
        else:
            dns_cache_file = "/var/cache/nscd/hosts" if os.path.exists("/var/cache/nscd/hosts") else ""
            result = subprocess.run(["cat", dns_cache_file], capture_output=True, text=True) if dns_cache_file else None
        if result and result.stdout:
            dns_file = os.path.join(output_dir, "dns_cache.txt")
            with open(dns_file, "w") as f:
                f.write(result.stdout)
            evidence["dns_cache"] = {
                "file": dns_file,
                "sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
            }
    except Exception as e:
        logger.error(f"收集 DNS 缓存失败：{e}")

    # ARP 表
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True)
        arp_file = os.path.join(output_dir, "arp_table.txt")
        with open(arp_file, "w") as f:
            f.write(result.stdout)
        evidence["arp_table"] = {
            "file": arp_file,
            "sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
        }
    except Exception as e:
        logger.error(f"收集 ARP 表失败：{e}")

    # 已登录用户
    try:
        if os.name == "nt":
            result = subprocess.run(["query", "user"], capture_output=True, text=True)
        else:
            result = subprocess.run(["who"], capture_output=True, text=True)
        users_file = os.path.join(output_dir, "logged_in_users.txt")
        with open(users_file, "w") as f:
            f.write(result.stdout)
        evidence["logged_in_users"] = {
            "file": users_file,
            "sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
        }
    except Exception as e:
        logger.error(f"收集已登录用户失败：{e}")

    return evidence


def run_containment(args):
    """执行完整的遏制工作流。"""
    action_log = ContainmentActionLog(args.incident_id)
    logger.info(f"开始对事件执行遏制：{args.incident_id}")

    # 步骤 1：如需要，先收集易失性证据
    if args.collect_evidence:
        evidence_dir = os.path.join(args.output_dir, "evidence", args.incident_id)
        logger.info(f"正在将易失性证据收集至 {evidence_dir}")
        evidence = collect_volatile_evidence(evidence_dir)
        for etype, edata in evidence.items():
            action_log.log_action("evidence_collection", etype, "collected", f"SHA256: {edata['sha256']}")

    # 步骤 2：在防火墙封锁 IP
    if args.block_ips:
        ip_list = [ip.strip() for ip in args.block_ips.split(",")]
        logger.info(f"正在防火墙层面封锁 {len(ip_list)} 个 IP")
        if os.name == "nt":
            results = FirewallContainment.block_ips_windows_firewall(ip_list)
        else:
            results = FirewallContainment.block_ips_iptables(ip_list)
        for r in results:
            action_log.log_action("ip_block", r["ip"], r["status"], r.get("method", r.get("error", "")))

    # 步骤 3：封锁域名
    if args.block_domains:
        domain_list = [d.strip() for d in args.block_domains.split(",")]
        logger.info(f"正在汇黑洞 {len(domain_list)} 个域名")
        results = FirewallContainment.block_domains_hosts_file(domain_list)
        for r in results:
            action_log.log_action("domain_block", r["domain"], r["status"], r.get("method", ""))

    # 步骤 4：通过 CrowdStrike 隔离端点
    if args.crowdstrike_isolate and args.cs_client_id and args.cs_client_secret:
        cs = CrowdStrikeContainment(args.cs_client_id, args.cs_client_secret)
        try:
            cs.authenticate()
            action_log.log_action("edr_auth", "crowdstrike", "success", "API 认证成功")
            hostnames = [h.strip() for h in args.crowdstrike_isolate.split(",")]
            for hostname in hostnames:
                device_id = cs.get_device_id_by_hostname(hostname)
                if device_id:
                    cs.contain_host(device_id)
                    action_log.log_action("endpoint_isolation", hostname, "contained", f"设备 ID：{device_id}")
                else:
                    action_log.log_action("endpoint_isolation", hostname, "failed", "Falcon 中未找到该设备")
        except Exception as e:
            action_log.log_action("edr_auth", "crowdstrike", "failed", str(e))
            logger.error(f"CrowdStrike 遏制失败：{e}")

    # 步骤 5：禁用 AD 账户
    if args.disable_accounts and args.ad_server and ldap3_available:
        try:
            ad = ActiveDirectoryContainment(
                args.ad_server, args.ad_domain, args.ad_username, args.ad_password
            )
            accounts = [a.strip() for a in args.disable_accounts.split(",")]
            for account in accounts:
                result = ad.disable_account(account)
                action_log.log_action(
                    "account_disable", account, "disabled" if result else "failed",
                    "AD 账户已禁用" if result else "账户未找到",
                )
        except Exception as e:
            action_log.log_action("account_disable", "AD", "failed", str(e))
            logger.error(f"AD 遏制失败：{e}")

    # 导出遏制行动日志
    os.makedirs(args.output_dir, exist_ok=True)
    csv_path = os.path.join(args.output_dir, f"containment_log_{args.incident_id}.csv")
    json_path = os.path.join(args.output_dir, f"containment_report_{args.incident_id}.json")
    action_log.export_csv(csv_path)
    action_log.export_json(json_path)

    logger.info(f"事件 {args.incident_id} 的遏制工作流已完成")
    logger.info(f"已执行行动总数：{len(action_log.actions)}")
    return action_log


def main():
    parser = argparse.ArgumentParser(description="主动安全违规遏制自动化")
    parser.add_argument("--incident-id", required=True, help="事件追踪 ID（如：IR-2024-001）")
    parser.add_argument("--output-dir", default="./containment_output", help="日志与报告的输出目录")
    parser.add_argument("--collect-evidence", action="store_true", help="遏制前收集易失性证据")
    parser.add_argument("--block-ips", help="在防火墙封锁的 IP 列表（逗号分隔）")
    parser.add_argument("--block-domains", help="汇黑洞的域名列表（逗号分隔）")
    parser.add_argument("--crowdstrike-isolate", help="通过 CrowdStrike 隔离的主机名列表（逗号分隔）")
    parser.add_argument("--cs-client-id", default=os.getenv("CS_CLIENT_ID"), help="CrowdStrike API 客户端 ID")
    parser.add_argument("--cs-client-secret", default=os.getenv("CS_CLIENT_SECRET"), help="CrowdStrike API 客户端密钥")
    parser.add_argument("--disable-accounts", help="要禁用的 AD 账户列表（逗号分隔）")
    parser.add_argument("--ad-server", default=os.getenv("AD_SERVER"), help="Active Directory 服务器地址")
    parser.add_argument("--ad-domain", default=os.getenv("AD_DOMAIN"), help="Active Directory 域名")
    parser.add_argument("--ad-username", default=os.getenv("AD_USERNAME"), help="AD 管理员用户名")
    parser.add_argument("--ad-password", default=os.getenv("AD_PASSWORD"), help="AD 管理员密码")

    args = parser.parse_args()
    run_containment(args)


if __name__ == "__main__":
    main()
