# API 参考：XM Cyber 攻击路径分析 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| requests | >=2.28 | XM Cyber REST API 的 HTTP 客户端 |

## CLI 用法

```bash
python scripts/agent.py \
  --url https://xmcyber.example.com \
  --api-key YOUR_API_KEY \
  --output-dir /reports/ \
  --output attack_path_report.json
```

## 函数

### `XMCyberClient(base_url, api_key)`
使用 Bearer Token 认证的 XM Cyber API 客户端类。

### `get_scenarios() -> list`
GET `/api/v1/scenarios` - 列出所有攻击模拟场景。

### `get_attack_paths(scenario_id) -> list`
GET `/api/v1/scenarios/{id}/attack-paths` - 返回场景的攻击路径。

### `get_choke_points(scenario_id) -> list`
GET `/api/v1/scenarios/{id}/choke-points` - 返回攻击路径汇聚的阻塞点。

### `get_critical_assets() -> list`
GET `/api/v1/critical-assets` - 列出已定义的关键业务资产。

### `get_entities_at_risk(scenario_id) -> list`
GET `/api/v1/scenarios/{id}/entities-at-risk` - 通过攻击路径可达的实体。

### `get_remediation_actions(scenario_id) -> list`
GET `/api/v1/scenarios/{id}/remediations` - 按影响优先排序的修复建议。

### `analyze_choke_points(choke_points) -> dict`
按 paths_through 数量对阻塞点排序，返回前 10 个。

### `compute_risk_score(attack_paths, critical_assets) -> dict`
根据可达目标计算关键资产暴露百分比。

## 输出格式

```json
{
  "scenarios": [{
    "name": "Full Environment",
    "attack_paths": 1234,
    "choke_point_analysis": {"total_choke_points": 45, "top_choke_points": []},
    "risk_score": {"critical_asset_exposure_pct": 67.5}
  }]
}
```
