# API 参考：狩猎 T1098 账户操纵

## 关键 Windows 安全事件 ID

| 事件 ID | 描述 | T1098 关联 |
|---------|------|-----------|
| 4738 | 用户账户已更改 | 账户属性修改 |
| 4728 | 成员已添加至全局安全组 | 域管理员等 |
| 4732 | 成员已添加至本地安全组 | Administrators 等 |
| 4756 | 成员已添加至通用安全组 | 企业管理员 |
| 4729 | 成员已从全局安全组删除 | 痕迹清理 |
| 4670 | 对象权限已更改 | ACL 操纵 |
| 5136 | 目录服务对象已修改 | SID 历史、SPN |
| 4724 | 已尝试重置密码 | 凭据接管 |
| 4781 | 账户名已更改 | 账户重命名规避 |

## 需监控的特权组

| 组 | 风险 | 影响 |
|----|------|------|
| Domain Admins | 严重 | 完整域控制权 |
| Enterprise Admins | 严重 | 全林管理员权限 |
| Schema Admins | 严重 | AD 架构修改 |
| Administrators | 高 | 域控服务器本地管理员 |
| Backup Operators | 高 | 读取任意文件、备份 SAM |
| DNS Admins | 高 | 在域控服务器注入 DLL |
| Account Operators | 中 | 创建/修改账户 |

## 敏感 AD 属性

| 属性 | 攻击技术 |
|------|---------|
| SIDHistory | T1134.005 - SID 历史注入 |
| servicePrincipalName | T1558.003 - Kerberoasting 准备 |
| msDS-AllowedToDelegateTo | 约束委派滥用 |
| msDS-AllowedToActOnBehalfOfOtherIdentity | RBCD 攻击 |
| AdminCount | AdminSDHolder 持久化 |
| userAccountControl | 账户标志操纵 |

## python-evtx 解析

```python
import Evtx.Evtx as evtx

with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        xml_str = record.xml()
        # 解析 XML 以提取 EventID 和 Data 字段
```

安装：`pip install python-evtx lxml`

## MITRE T1098 子技术

| ID | 名称 | 关键指标 |
|----|------|---------|
| T1098.001 | 添加云凭据 | 新增密钥/证书 |
| T1098.002 | 额外邮件委托访问 | 邮箱权限授予 |
| T1098.003 | 添加云角色 | 角色分配变更 |
| T1098.004 | SSH 授权密钥 | authorized_keys 修改 |
| T1098.005 | 设备注册 | 流氓设备注册 |

## 参考资料

- MITRE T1098: https://attack.mitre.org/techniques/T1098/
- CISA Eviction Guide: https://www.cisa.gov/eviction-strategies-tool/info-attack/T1098
- Windows Event Mapping: https://www.socinvestigation.com/mapping-mitre-attck-with-window-event-log-ids/
- python-evtx: https://github.com/williballenthin/python-evtx
