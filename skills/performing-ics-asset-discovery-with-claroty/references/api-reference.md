# API参考 — 使用Claroty执行ICS资产发现

## 使用的库
- **requests**: Claroty xDome / CTD REST API的HTTP客户端

## CLI接口
```
python agent.py --url <claroty_base_url> --token <api_token> assets [--type PLC] [--limit 100]
python agent.py --url <claroty_base_url> --token <api_token> vulns [--severity critical] [--limit 100]
python agent.py --url <claroty_base_url> --token <api_token> alerts
python agent.py --url <claroty_base_url> --token <api_token> topology
```

## ClarotyClient类

### `get_assets(asset_type, limit)` — 获取OT/IoT资产
**端点:** `GET /api/v1/assets`
按类型过滤: PLC, HMI, RTU, EWS, Switch, Sensor。

### `get_asset_detail(asset_id)` — 详细资产信息
**端点:** `GET /api/v1/assets/{id}`

### `get_vulnerabilities(severity, limit)` — OT漏洞列表
**端点:** `GET /api/v1/vulnerabilities`

### `get_alerts(status, limit)` — 安全告警
**端点:** `GET /api/v1/alerts`

### `get_network_segments()` — 网络分段图
**端点:** `GET /api/v1/network/segments`

## 核心函数

### `discover_assets(...)` — 按类型、供应商、关键性对资产分类
### `assess_vulnerabilities(...)` — 按严重程度对OT漏洞排序
### `get_alerts_summary(...)` — 汇总活跃安全告警
### `network_topology(...)` — 映射Purdue模型网络区域

## 认证
通过 `Authorization: Bearer <token>` Header使用Bearer令牌。

## 依赖
```
pip install requests
```
