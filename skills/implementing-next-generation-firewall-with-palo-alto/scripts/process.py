#!/usr/bin/env python3
"""
Palo Alto 下一代防火墙（NGFW）安全策略审计脚本。
通过 XML API 连接 Palo Alto 防火墙，审计安全策略
中的常见错误配置和最佳实践违规。
"""

import xml.etree.ElementTree as ET
import json
import sys
import urllib.request
import urllib.parse
import ssl
from datetime import datetime
from typing import Optional


class PaloAltoAuditor:
    """根据最佳实践审计 Palo Alto NGFW 安全配置。"""

    def __init__(self, host: str, api_key: str, verify_ssl: bool = False):
        self.host = host
        self.api_key = api_key
        self.base_url = f"https://{host}/api/"
        self.findings = []

        if not verify_ssl:
            self.ssl_context = ssl.create_default_context()
            self.ssl_context.check_hostname = False
            self.ssl_context.verify_mode = ssl.CERT_NONE
        else:
            self.ssl_context = ssl.create_default_context()

    def _api_request(self, params: dict) -> Optional[ET.Element]:
        """向 Palo Alto 防火墙发起 API 请求。"""
        params['key'] = self.api_key
        query = urllib.parse.urlencode(params)
        url = f"{self.base_url}?{query}"

        try:
            req = urllib.request.Request(url)
            response = urllib.request.urlopen(req, context=self.ssl_context)
            xml_response = response.read()
            return ET.fromstring(xml_response)
        except Exception as e:
            print(f"API 请求失败：{e}")
            return None

    def get_security_rules(self) -> Optional[ET.Element]:
        """获取安全策略规则。"""
        params = {
            'type': 'config',
            'action': 'get',
            'xpath': "/config/devices/entry[@name='localhost.localdomain']"
                     "/vsys/entry[@name='vsys1']/rulebase/security/rules"
        }
        return self._api_request(params)

    def get_decryption_rules(self) -> Optional[ET.Element]:
        """获取解密策略规则。"""
        params = {
            'type': 'config',
            'action': 'get',
            'xpath': "/config/devices/entry[@name='localhost.localdomain']"
                     "/vsys/entry[@name='vsys1']/rulebase/decryption/rules"
        }
        return self._api_request(params)

    def get_zone_protection_profiles(self) -> Optional[ET.Element]:
        """获取区域防护配置文件。"""
        params = {
            'type': 'config',
            'action': 'get',
            'xpath': "/config/devices/entry[@name='localhost.localdomain']"
                     "/network/profiles/zone-protection-profile"
        }
        return self._api_request(params)

    def add_finding(self, severity: str, category: str, rule_name: str,
                    description: str, recommendation: str):
        """添加审计发现。"""
        self.findings.append({
            'severity': severity,
            'category': category,
            'rule_name': rule_name,
            'description': description,
            'recommendation': recommendation,
            'timestamp': datetime.now().isoformat(),
        })

    def audit_security_rules(self, rules_xml: ET.Element):
        """审计安全规则中的最佳实践违规。"""
        if rules_xml is None:
            return

        rules = rules_xml.findall('.//entry')
        for rule in rules:
            name = rule.get('name', '未知')

            # 检查 any/any 规则
            from_zones = [z.text for z in rule.findall('.//from/member')]
            to_zones = [z.text for z in rule.findall('.//to/member')]
            if 'any' in from_zones and 'any' in to_zones:
                self.add_finding(
                    'HIGH', '过度宽松', name,
                    '规则源区域和目标区域均使用 "any"',
                    '明确指定源区域和目标区域'
                )

            # 检查应用程序 "any"
            apps = [a.text for a in rule.findall('.//application/member')]
            if 'any' in apps:
                action = rule.findtext('.//action')
                if action == 'allow':
                    self.add_finding(
                        'HIGH', '应用程序控制', name,
                        '规则允许 "any" 应用（基于端口的规则）',
                        '使用 App-ID 指定允许的应用。'
                        '使用 Policy Optimizer 识别实际应用。'
                    )

            # 检查缺少安全配置文件
            profile_setting = rule.find('.//profile-setting')
            action = rule.findtext('.//action')
            if action == 'allow' and profile_setting is None:
                self.add_finding(
                    'HIGH', '威胁防护', name,
                    '允许规则未附加安全配置文件组',
                    '附加反病毒、反间谍软件、漏洞防护、'
                    'URL 过滤、文件阻断和 WildFire 配置文件'
                )

            # 检查已禁用的规则
            disabled = rule.findtext('.//disabled')
            if disabled == 'yes':
                self.add_finding(
                    'LOW', '规则卫生', name,
                    '规则已被禁用',
                    '删除已禁用的规则以降低策略复杂度'
                )

            # 检查未启用日志记录
            log_end = rule.findtext('.//log-end')
            if log_end == 'no' and action == 'allow':
                self.add_finding(
                    'MEDIUM', '日志记录', name,
                    '规则未在会话结束时记录日志',
                    '为所有允许规则启用会话结束日志记录'
                )

            # 检查服务使用 "any" 而非 application-default
            services = [s.text for s in rule.findall('.//service/member')]
            if 'any' in services and 'any' not in apps:
                self.add_finding(
                    'MEDIUM', '服务强制', name,
                    '规则使用 "any" 服务而非 "application-default"',
                    '使用 "application-default" 为已识别应用强制使用标准端口'
                )

    def audit_decryption(self, decryption_xml: ET.Element):
        """审计 SSL 解密覆盖情况。"""
        if decryption_xml is None:
            self.add_finding(
                'HIGH', 'SSL 解密', 'N/A',
                '未配置任何 SSL 解密策略',
                '配置出站流量的 SSL 正向代理检查，'
                '以及关键服务器的 SSL 入站检查'
            )
            return

        rules = decryption_xml.findall('.//entry')
        has_decrypt = any(
            rule.findtext('.//action') == 'decrypt'
            for rule in rules
        )
        if not has_decrypt:
            self.add_finding(
                'HIGH', 'SSL 解密', 'N/A',
                '未找到活跃的解密规则',
                '启用 SSL 正向代理以检查加密流量'
            )

    def generate_report(self) -> dict:
        """生成审计报告。"""
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for finding in self.findings:
            severity_counts[finding['severity']] = \
                severity_counts.get(finding['severity'], 0) + 1

        report = {
            'audit_date': datetime.now().isoformat(),
            'firewall_host': self.host,
            'summary': {
                'total_findings': len(self.findings),
                'by_severity': severity_counts,
            },
            'findings': self.findings,
        }
        return report

    def run_audit(self):
        """执行完整审计。"""
        print(f"[*] 正在审计 {self.host}...")

        print("[*] 审计安全规则...")
        security_rules = self.get_security_rules()
        self.audit_security_rules(security_rules)

        print("[*] 审计解密策略...")
        decryption_rules = self.get_decryption_rules()
        self.audit_decryption(decryption_rules)

        report = self.generate_report()

        print(f"\n{'='*70}")
        print(f"PALO ALTO NGFW 安全审计报告")
        print(f"{'='*70}")
        print(f"主机：{report['firewall_host']}")
        print(f"日期：{report['audit_date']}")
        print(f"\n发现总数：{report['summary']['total_findings']}")
        for sev, count in report['summary']['by_severity'].items():
            print(f"  {sev}：{count}")

        print(f"\n{'='*70}")
        for finding in self.findings:
            print(f"\n[{finding['severity']}] {finding['category']} - {finding['rule_name']}")
            print(f"  问题：{finding['description']}")
            print(f"  修复：{finding['recommendation']}")

        # 保存 JSON 报告
        report_path = f"paloalto_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\n报告已保存至：{report_path}")

        return report


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("用法：python process.py <防火墙主机> <API 密钥>")
        print("示例：python process.py 10.0.1.1 LUFRPT1234567890==")
        sys.exit(1)

    host = sys.argv[1]
    api_key = sys.argv[2]

    auditor = PaloAltoAuditor(host, api_key)
    auditor.run_audit()
