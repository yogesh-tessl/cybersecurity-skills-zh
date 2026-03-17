# API 参考：使用 Cisco ISE 实施网络访问控制

## Cisco ISE ERS API

```python
import requests
resp = requests.get("https://ISE:9060/ers/config/authorizationprofile",
                    auth=("admin", "password"),
                    headers={"Accept": "application/json"}, verify=False)
```

## 关键 ERS 端点

| 端点 | 描述 |
|------|------|
| `/ers/config/authorizationprofile` | 授权配置文件 |
| `/ers/config/networkdevice` | 网络设备 |
| `/ers/config/endpointgroup` | 端点组 |
| `/ers/config/identitygroup` | 身份组 |
| `/ers/config/internaluser` | 内部用户 |

## ISE 策略组件

| 组件 | 描述 |
|------|------|
| 认证策略（Authentication Policy） | 协议选择（EAP-TLS、PEAP） |
| 授权策略（Authorization Policy） | 访问决策（允许、拒绝、隔离） |
| 画像策略（Profiling Policy） | 端点分类 |
| 态势策略（Posture Policy） | 合规检查（防病毒、补丁级别） |

## 802.1X 认证方法

| 方法 | 安全级别 | 用途 |
|------|----------|------|
| EAP-TLS | 最高 | 基于证书的企业认证 |
| PEAP-MSCHAPv2 | 高 | 用户名/密码认证 |
| MAB | 低 | 非认证客户端设备 |

## RADIUS 属性

| 属性 | 描述 |
|------|------|
| Calling-Station-Id | 客户端 MAC 地址 |
| NAS-IP-Address | 交换机/AP IP |
| Tunnel-Type | VLAN 分配 |
| Filter-Id | ACL 名称 |

### 参考资料

- Cisco ISE API: https://developer.cisco.com/docs/identity-services-engine/
- ISE Admin Guide: https://www.cisco.com/c/en/us/td/docs/security/ise/
