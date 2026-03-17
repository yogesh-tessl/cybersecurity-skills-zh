# API 参考：安全事件分类

## requests 库（威胁情报 API）

### VirusTotal API v3
```python
headers = {"x-apikey": "<API_KEY>"}
# IP 查询
requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers=headers)
# 文件哈希查询
requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers=headers)
# 域名查询
requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=headers)
```

### 响应字段
| 字段 | 说明 |
|------|------|
| `last_analysis_stats.malicious` | 检测为恶意的厂商数量 |
| `last_analysis_stats.undetected` | 未检测到的厂商数量 |
| `meaningful_name` | 文件名（用于哈希查询） |
| `reputation` | 社区信誉评分 |

## NIST SP 800-61r3 事件类别
| 类别 | 示例 |
|------|------|
| 未授权访问 | 凭据攻陷、权限提升 |
| 拒绝服务 | DDoS、资源耗尽 |
| 恶意代码 | 恶意软件、勒索软件、挖矿软件 |
| 不当使用 | 违反策略、内部威胁 |
| 侦察 | 端口扫描、目录枚举 |
| Web 应用攻击 | SQL 注入、XSS、SSRF |

## 严重性矩阵
| 优先级 | 标签 | 确认 SLA | 遏制 SLA |
|--------|------|----------|----------|
| P1 | 严重 | 15 分钟 | 1 小时 |
| P2 | 高 | 30 分钟 | 4 小时 |
| P3 | 中 | 2 小时 | 24 小时 |
| P4 | 低 | 8 小时 | 72 小时 |

## SANS PICERL 框架
1. **准备（Preparation）** - 工具、Playbook、团队就绪
2. **识别（Identification）** - 检测与分类（本技能）
3. **遏制（Containment）** - 隔离受影响系统
4. **根除（Eradication）** - 从环境中清除威胁
5. **恢复（Recovery）** - 将系统恢复正常运营
6. **经验教训（Lessons Learned）** - 事后复盘

## MITRE ATT&CK 映射
| 技术 | ID | 常见告警 |
|------|----|----------|
| 暴力破解 | T1110 | 多次登录失败 |
| PowerShell | T1059.001 | 编码 PS 执行 |
| 有效账号 | T1078 | 异常认证行为 |
| 网络钓鱼 | T1566 | 恶意邮件附件 |
| 利用公开应用 | T1190 | 检测到 Web 攻击 |

## 参考资料
- NIST SP 800-61r3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- SANS Incident Response: https://www.sans.org/white-papers/33901/
- VirusTotal API: https://docs.virustotal.com/reference/overview
- MITRE ATT&CK: https://attack.mitre.org/
