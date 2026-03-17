# API 参考：使用 Wazuh 实现终端检测

## Wazuh REST API 端点

| 端点 | 方法 | 用途 |
|------|------|------|
| /security/user/authenticate | POST | 获取 JWT 令牌（Basic Auth） |
| /agents | GET | 列出 Agent 及状态 |
| /agents/summary/status | GET | Agent 状态汇总 |
| /alerts | GET | 查询安全告警 |
| /rules | GET | 列出检测规则 |
| /logtest | PUT | 针对解码器/规则测试日志 |
| /manager/configuration | GET | Manager 配置 |
| /agents/{id}/restart | PUT | 重启指定 Agent |

## 身份验证

```python
import requests
from requests.auth import HTTPBasicAuth

resp = requests.post(
    "https://wazuh:55000/security/user/authenticate",
    auth=HTTPBasicAuth("wazuh-wui", "password"),
    verify=False,
)
token = resp.json()["data"]["token"]
headers = {"Authorization": f"Bearer {token}"}
```

## 自定义规则 XML 语法

```xml
<group name="custom_rules,">
  <rule id="100001" level="12">
    <if_sid>5716</if_sid>
    <srcip>!192.168.1.0/24</srcip>
    <description>来自外部 IP 的 SSH 登录</description>
    <mitre><id>T1078</id></mitre>
  </rule>
</group>
```

路径：`/var/ossec/etc/rules/local_rules.xml`

## 自定义解码器 XML

```xml
<decoder name="custom_app">
  <program_name>myapp</program_name>
  <regex>^(\S+) (\S+) (\S+)</regex>
  <order>srcip,user,action</order>
</decoder>
```

路径：`/var/ossec/etc/decoders/local_decoder.xml`

## 告警查询参数

| 参数 | 示例 | 描述 |
|------|------|------|
| limit | 20 | 最大结果数 |
| sort | -timestamp | 降序排序 |
| q | rule.level>=10 | 按级别过滤 |
| search | brute force | 文本搜索 |
| select | rule.id,agent.name | 字段选择 |

## 参考资料

- Wazuh API 文档: https://documentation.wazuh.com/current/user-manual/api/
- Wazuh 规则语法: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Wazuh 自定义规则: https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html
