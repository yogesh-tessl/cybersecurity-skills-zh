# API 参考：Palo Alto Networks NGFW（PAN-OS）

## PAN-OS XML API

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/?type=keygen` | GET | 生成 API 密钥 |
| `/api/?type=config&action=get` | GET | 获取配置 |
| `/api/?type=config&action=set` | GET | 设置配置 |
| `/api/?type=op` | POST | 操作命令 |

## 认证
```
GET https://<fw>/api/?type=keygen&user=admin&password=admin
```

## 配置 XPath

| XPath | 说明 |
|-------|------|
| `/config/devices/.../vsys/.../rulebase/security/rules` | 安全规则 |
| `/config/devices/.../vsys/.../profiles` | 安全配置文件 |
| `/config/devices/.../deviceconfig/system` | 系统配置 |

## pan-python 库

```bash
pip install pan-python
```
| 方法 | 说明 |
|------|------|
| `pan.xapi.PanXapi(hostname, api_key)` | 创建 API 客户端 |
| `xapi.get(xpath)` | 获取配置元素 |
| `xapi.set(xpath, element)` | 设置配置元素 |

## 关键库

| 库 | 用途 |
|----|------|
| `requests` | REST API 调用 |
| `pan-python` | PAN-OS SDK |
| `xml.etree` | XML 响应解析 |
