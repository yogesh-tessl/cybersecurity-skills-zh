#!/usr/bin/env python3
"""行业特定威胁态势评估代理。

使用 attackcti 库查询 MITRE ATT&CK 中针对某行业的威胁组织，
分析常用技术，映射攻击向量，并生成战略性威胁态势报告。
"""

import json
import sys
from datetime import datetime
from collections import Counter

try:
    from attackcti import attack_client
    HAS_ATTACKCTI = True
except ImportError:
    HAS_ATTACKCTI = False


SECTOR_GROUPS = {
    "financial": ["FIN7", "FIN8", "FIN11", "Carbanak", "Lazarus Group",
                  "Cobalt Group", "TA505"],
    "healthcare": ["FIN12", "Wizard Spider", "Vice Society", "Conti"],
    "energy": ["Sandworm Team", "Dragonfly", "TEMP.Veles", "XENOTIME"],
    "government": ["APT29", "APT28", "Turla", "Gamaredon Group",
                   "Mustang Panda", "APT41"],
    "manufacturing": ["APT41", "TEMP.Veles", "Dragonfly", "HEXANE"],
    "technology": ["APT41", "Lazarus Group", "APT10", "Winnti Group"],
    "retail": ["FIN7", "FIN8", "Carbanak", "Magecart"],
}

SECTOR_VECTORS = {
    "financial": {
        "primary": ["鱼叉式钓鱼 Spearphishing (T1566)", "利用公网应用 Exploit Public-Facing App (T1190)",
                     "有效账户 Valid Accounts (T1078)", "供应链攻击 Supply Chain (T1195)"],
        "emerging": ["MFA 疲劳", "二维码钓鱼", "商业邮件攻击 BEC", "API 密钥窃取"],
    },
    "healthcare": {
        "primary": ["鱼叉式钓鱼 Spearphishing (T1566)", "利用公网应用 Exploit Public-Facing App (T1190)",
                     "外部远程服务 External Remote Services (T1133)", "有效账户 Valid Accounts (T1078)"],
        "emerging": ["IoMT 设备利用", "远程医疗攻击",
                     "EHR 供应链攻击"],
    },
    "energy": {
        "primary": ["鱼叉式钓鱼 Spearphishing (T1566)", "供应链攻击 Supply Chain (T1195)",
                     "外部远程服务 External Remote Services (T1133)"],
        "emerging": ["OT/ICS 协议利用", "SCADA 远程访问",
                     "供应商 VPN 利用"],
    },
}


class ThreatLandscapeAgent:
    """开展行业特定网络威胁态势评估。"""

    def __init__(self, sector):
        self.sector = sector.lower()
        self.client = attack_client() if HAS_ATTACKCTI else None
        self.actor_profiles = []
        self.technique_ranking = []

    def profile_sector_actors(self):
        """查询 ATT&CK 中已知针对该行业的威胁组织。"""
        target_names = SECTOR_GROUPS.get(self.sector, [])
        if not self.client:
            return [{"name": n, "source": "static_mapping"} for n in target_names]

        all_groups = self.client.get_groups()
        for group_name in target_names:
            group = next(
                (g for g in all_groups
                 if g.get("name", "").lower() == group_name.lower()
                 or group_name.lower() in
                 [a.lower() for a in g.get("aliases", [])]),
                None)
            if not group:
                self.actor_profiles.append({"name": group_name, "found": False})
                continue

            attack_id = ""
            for ref in group.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    attack_id = ref.get("external_id", "")
                    break

            techniques = []
            if attack_id:
                techs = self.client.get_techniques_used_by_group(attack_id)
                for t in techs:
                    for ref in t.get("external_references", []):
                        if ref.get("source_name") == "mitre-attack":
                            techniques.append({
                                "id": ref.get("external_id", ""),
                                "name": t.get("name", ""),
                            })
                            break

            self.actor_profiles.append({
                "name": group.get("name", ""),
                "attack_id": attack_id,
                "aliases": group.get("aliases", [])[:5],
                "description": (group.get("description", "") or "")[:300],
                "technique_count": len(techniques),
                "techniques": techniques[:25],
            })
        return self.actor_profiles

    def rank_techniques(self):
        """按使用该技术的行业威胁行为者数量排序技术。"""
        counter = Counter()
        for actor in self.actor_profiles:
            for tech in actor.get("techniques", []):
                key = f"{tech['id']}|{tech['name']}"
                counter[key] += 1

        self.technique_ranking = [
            {"technique_id": k.split("|")[0],
             "name": k.split("|")[1] if "|" in k else "",
             "actor_count": count,
             "actors": [a["name"] for a in self.actor_profiles
                        if any(t["id"] == k.split("|")[0]
                               for t in a.get("techniques", []))]}
            for k, count in counter.most_common(20)
        ]
        return self.technique_ranking

    def get_attack_vectors(self):
        """返回该行业已知的攻击向量。"""
        return SECTOR_VECTORS.get(self.sector, {
            "primary": ["鱼叉式钓鱼 Spearphishing (T1566)",
                         "利用公网应用 Exploit Public-Facing App (T1190)"],
            "emerging": ["供应链攻击 Supply Chain Compromise"],
        })

    def generate_report(self):
        """生成行业威胁态势报告。"""
        self.profile_sector_actors()
        self.rank_techniques()

        report = {
            "sector": self.sector,
            "report_date": datetime.utcnow().isoformat(),
            "threat_actors": len(self.actor_profiles),
            "actor_profiles": self.actor_profiles,
            "top_techniques": self.technique_ranking[:15],
            "attack_vectors": self.get_attack_vectors(),
            "recommendations": [
                "优先为前 10 个技术构建检测能力",
                "开展威胁驱动型红队演练",
                "加入行业 ISAC 进行实时共享",
                "将防御措施映射到 MITRE ATT&CK Navigator",
                "监控行业特定威胁公告",
            ],
        }

        print(json.dumps(report, indent=2, default=str))
        return report


def main():
    sector = sys.argv[1] if len(sys.argv) > 1 else "financial"
    agent = ThreatLandscapeAgent(sector)
    agent.generate_report()


if __name__ == "__main__":
    main()
