# 威胁活动关联 API 参考

## MISP REST API

```bash
# 搜索属性
curl -X POST "https://misp.example.com/attributes/restSearch" \
  -H "Authorization: YOUR_API_KEY" -H "Content-Type: application/json" \
  -d '{"type": "ip-src", "value": "185.220.101.42"}'

# 按标签搜索事件
curl -X POST "https://misp.example.com/events/restSearch" \
  -H "Authorization: YOUR_API_KEY" -H "Content-Type: application/json" \
  -d '{"tags": ["apt28", "fancy-bear"], "from": "2024-01-01"}'

# 获取带关联信息的事件
curl "https://misp.example.com/events/view/1234" \
  -H "Authorization: YOUR_API_KEY" -H "Accept: application/json"

# 向事件添加属性
curl -X POST "https://misp.example.com/attributes/add/1234" \
  -H "Authorization: YOUR_API_KEY" -H "Content-Type: application/json" \
  -d '{"type": "ip-dst", "value": "203.0.113.50", "category": "Network activity", "to_ids": true}'
```

## MISP 关联引擎

| 关联类型 | 描述 |
|----------|------|
| 属性匹配 | 多个事件中相同的值 |
| CIDR 重叠 | 同一 /24 或 /16 子网中的 IP |
| 模糊哈希（ssdeep） | 相似的恶意软件样本 |
| 过度关联 | 排除常见值（CDN IP） |

## OpenCTI GraphQL API

```graphql
# 查询活动关系
query {
  campaign(id: "campaign-uuid") {
    name
    first_seen
    last_seen
    objectsOfRelationship(relationship_type: "uses") {
      edges { node { ... on Malware { name } } }
    }
    objectsOfRelationship(relationship_type: "attributed-to") {
      edges { node { ... on IntrusionSet { name aliases } } }
    }
  }
}
```

## STIX 2.1 活动对象

```json
{
  "type": "campaign",
  "spec_version": "2.1",
  "id": "campaign--uuid",
  "name": "Operation ShadowStrike",
  "first_seen": "2024-01-15T00:00:00Z",
  "last_seen": "2024-06-30T00:00:00Z",
  "objective": "从金融行业窃取数据"
}
```

## STIX 关系类型

| 类型 | 来源 | 目标 |
|------|------|------|
| `attributed-to` | 活动 | 威胁行为者 |
| `uses` | 入侵集合 | 恶意软件/工具 |
| `targets` | 活动 | 身份/行业 |
| `indicates` | 指标 | 恶意软件 |
| `related-to` | 任意 | 任意 |
