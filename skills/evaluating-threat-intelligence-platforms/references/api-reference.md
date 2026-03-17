# 威胁情报平台评估 API 参考

## MISP REST API

```bash
# 获取版本信息
curl "https://misp.example.com/servers/getVersion.json" \
  -H "Authorization: YOUR_API_KEY" -H "Accept: application/json"

# 搜索事件
curl -X POST "https://misp.example.com/events/restSearch" \
  -H "Authorization: YOUR_API_KEY" -H "Content-Type: application/json" \
  -d '{"tags": ["apt28"], "limit": 50}'

# 导出 STIX 2.1
curl "https://misp.example.com/events/restSearch" \
  -H "Authorization: YOUR_API_KEY" -H "Accept: application/json" \
  -d '{"returnFormat": "stix2"}'

# 推送管理
curl "https://misp.example.com/feeds/index.json" -H "Authorization: YOUR_API_KEY"
```

## OpenCTI GraphQL API

```graphql
# 获取平台版本
query { about { version } }

# 搜索指标
query {
  indicators(filters: { key: "pattern_type", values: ["stix"] }) {
    edges { node { name pattern valid_from valid_until } }
  }
}

# 获取活动
query {
  campaigns(first: 20, orderBy: created_at, orderMode: desc) {
    edges { node { name first_seen last_seen objectLabel { value } } }
  }
}
```

## ThreatConnect REST API

```bash
# 列出指标
curl "https://api.threatconnect.com/v3/indicators" \
  -H "Authorization: TC <ACCESS_ID>:<HMAC_SIGNATURE>"

# 创建指标
curl -X POST "https://api.threatconnect.com/v3/indicators" \
  -H "Content-Type: application/json" \
  -d '{"type":"Host","hostName":"evil.example.com","rating":5,"confidence":80}'
```

## TAXII 2.1 API

```bash
# 发现
curl https://taxii.example.com/taxii2/ -H "Accept: application/taxii+json;version=2.1"

# 获取 API 根
curl https://taxii.example.com/api1/ -H "Accept: application/taxii+json;version=2.1"

# 列出集合
curl https://taxii.example.com/api1/collections/ -H "Accept: application/taxii+json;version=2.1"

# 从集合获取对象
curl "https://taxii.example.com/api1/collections/{id}/objects/" \
  -H "Accept: application/stix+json;version=2.1"
```

## TIP 评估标准权重

| 类别 | 标准 | 权重 |
|------|------|------|
| 核心 | STIX 2.1 支持 | 10 |
| 核心 | REST API | 9 |
| 核心 | TAXII 服务器 | 8 |
| 核心 | TLP 强制执行 | 8 |
| 集成 | SIEM 集成 | 9 |
| 集成 | 推送摄取 | 8 |
| 集成 | EDR 集成 | 7 |
| 运营 | 共享（ISAC） | 7 |
| 运营 | 分析师工作流 | 7 |
| 运营 | 报告生成 | 6 |

## 平台对比矩阵

| 功能 | MISP | OpenCTI | ThreatConnect |
|------|------|---------|---------------|
| 许可证 | 开源 | 开源 | 商业 |
| STIX 2.1 | 原生 | 原生 | 导入/导出 |
| TAXII 2.1 | 支持 | 支持 | 支持 |
| ATT&CK | 插件 | 原生 | 模块 |
| 图可视化 | 基础 | 高级 | 高级 |
| SOAR | API | 连接器 | 剧本 |
