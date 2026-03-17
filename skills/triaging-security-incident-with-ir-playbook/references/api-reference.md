# API 参考：使用 IR Playbook 对安全事件进行分类

## 事件分类类型

| 类型 | 关键词 | 默认严重性 | Playbook |
|------|--------|-----------|----------|
| 恶意软件 | trojan、ransomware、c2、beacon | 高 | malware-infection-playbook |
| 网络钓鱼 | credential harvest、BEC、spear-phishing | 中 | phishing-response-playbook |
| 数据外泄 | DLP、dns tunnel、large upload | 严重 | data-exfiltration-playbook |
| 未授权访问 | brute force、lateral movement | 高 | unauthorized-access-playbook |
| 拒绝服务 | DDoS、SYN flood、volumetric | 高 | ddos-response-playbook |
| 内部威胁 | policy violation、terminated user | 高 | insider-threat-playbook |
| Web 攻击 | SQLi、XSS、web shell、RCE | 高 | web-attack-playbook |

## 严重性矩阵

| 上下文因素 | 严重性覆盖 |
|-----------|-----------|
| 关键资产受影响 | 严重 |
| 确认活跃利用 | 严重 |
| 多个系统（>5）受影响 | 高 |
| 单个系统受影响 | 中 |
| 仅侦察活动 | 低 |
| 轻微违反策略 | 信息 |

## 升级路径

| 严重性 | 响应时间 | 升级目标 |
|--------|----------|----------|
| 严重 | 15 分钟 | IR 团队 + CISO + 法律顾问 |
| 高 | 1 小时 | SOC 二级 + IR 团队 |
| 中 | 4 小时 | SOC 二级 |
| 低 | 24 小时 | SOC 一级 |
| 信息 | 下一工作日 | SOC 一级 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `json` | 标准库 | 告警解析和报告生成 |
| `enum` | 标准库 | 严重性级别枚举 |
| `pathlib` | 标准库 | 输出目录管理 |
| `datetime` | 标准库 | 分类时间戳 |

## 参考资料

- NIST SP 800-61r2: https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final
- SANS Incident Handler's Handbook: https://www.sans.org/white-papers/33901/
- TheHive: https://thehive-project.org/
