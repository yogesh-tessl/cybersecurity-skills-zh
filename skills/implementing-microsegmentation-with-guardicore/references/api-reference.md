# API 参考：使用 Guardicore 实施微分段

## Akamai Guardicore API

```python
import requests
headers = {"Authorization": "Bearer <token>"}
base = "https://guardicore.example.com/api/v3.0"
# 获取资产列表
assets = requests.get(f"{base}/assets", headers=headers).json()
# 获取策略列表
policies = requests.get(f"{base}/policies", headers=headers).json()
# 获取流量图
traffic = requests.get(f"{base}/connections", headers=headers,
                       params={"from_time": "2024-01-01"}).json()
```

## 策略模式

| 模式 | 描述 |
|------|------|
| Reveal | 仅监控，记录违规 |
| Enforce | 阻断未授权流量 |
| Override | 临时例外 |

## 环形隔离模式

| 规则 | 源 | 目标 | 动作 |
|------|-----|------|------|
| 1 | Frontend | Backend:8443 | Allow |
| 2 | Backend | Database:5432 | Allow |
| 3 | Any | Backend:* | Deny |
| 4 | Backend | Any | Deny |

## 分段指标

| 指标 | 目标值 |
|------|--------|
| 覆盖率 | > 80% 的流量 |
| 已执行策略 | > 90% |
| 跨区域流量受控 | 100% |
| 默认拒绝覆盖 | 所有区域 |

## 流量分析字段

| 字段 | 描述 |
|------|------|
| `src_ip` | 源 IP 地址 |
| `dst_ip` | 目标 IP |
| `dst_port` | 目标端口 |
| `src_label` | 源工作负载标签 |
| `dst_label` | 目标工作负载标签 |
| `count` | 流量计数 |

### 参考资料

- Akamai Guardicore: https://www.akamai.com/products/akamai-segmentation
- Zero Trust Microsegmentation: https://www.nist.gov/publications/zero-trust-architecture
- NIST SP 800-207: https://csrc.nist.gov/pubs/sp/800/207/final
