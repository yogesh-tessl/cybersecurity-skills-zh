# 威胁情报丰富化模板

## 情报源配置

| 字段 | 值 |
|---|---|
| 情报源名称 | |
| 来源 | |
| 情报源类型 | STIX/TAXII / CSV / API / 手动 |
| 拉取间隔 | |
| IOC 类型 | IP / 域名 / 哈希 / URL / 邮件 |
| 置信度阈值 | |

## KV Store 集合

| 字段 | 类型 | 描述 |
|---|---|---|
| _key | string | 唯一指标哈希 |
| indicator_value | string | IOC 值 |
| threat_type | string | C2/钓鱼/恶意软件/扫描器 |
| confidence | number | 0-100 |
| source | string | 情报源名称 |
| severity | string | critical/high/medium/low |
| first_seen | time | 首次发现时间 |
| last_seen | time | 最后发现时间 |

## 关联搜索模板

```spl
| tstats summariesonly=true count
    from datamodel=<DataModel>
    by <fields>, _time span=5m
| rename "<DataModel>.*" as *
| lookup <lookup_name> <match_field> as <event_field>
    OUTPUT threat_type, confidence, source as ti_source
| where isnotnull(threat_type) AND confidence > <threshold>
| eval description="TI match: ".<matched_field>." (".<threat_type>.")"
```

## 情报源健康看板

| 指标 | 当前值 | 目标值 |
|---|---|---|
| 活跃指标总数 | | |
| 情报源新鲜度（平均时间） | | < 7 天 |
| 命中率（近 30 天） | | > 0.5% |
| 误报率 | | < 5% |
| 情报源重叠率 | | < 30% |
