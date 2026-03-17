# API 参考：勒索软件泄露站点情报

## ransomware.live API

### 近期受害者
```bash
curl https://api.ransomware.live/recentvictims
```

### 组织信息
```bash
curl https://api.ransomware.live/groups
curl https://api.ransomware.live/group/lockbit3
```

### 响应格式
```json
{
  "group_name": "lockbit3",
  "victim": "company-name",
  "website": "company.com",
  "discovered": "2024-03-15T00:00:00Z",
  "country": "US",
  "activity": "Manufacturing"
}
```

## ransomlook.io API

### 端点
```bash
curl https://www.ransomlook.io/api/groups       # 列出所有组织
curl https://www.ransomlook.io/api/group/lockbit # 组织详情
curl https://www.ransomlook.io/api/recent        # 最近发布的帖子
```

## Ransomwatch（GitHub）

### 数据仓库
```bash
git clone https://github.com/joshhighet/ransomwatch
# 数据以 JSON 格式存储: posts.json, groups.json
```

### JSON 架构
```json
{
  "group_name": "string",
  "post_title": "string",
  "discovered": "ISO-8601",
  "post_url": "洋葱地址",
  "country": "两字母国家代码",
  "activity": "行业"
}
```

## ID Ransomware

### 识别
```
上传：加密文件 + 勒索信
URL: https://id-ransomware.malwarehunterteam.com/
返回：勒索软件家族、解密器可用性
```

## 活跃勒索软件组织（2025年）

| 组织 | 状态 | 主要目标 |
|-------|--------|---------------|
| LockBit 3.0 | 活跃 | 跨行业 |
| Cl0p | 活跃 | MOVEit/文件传输漏洞利用 |
| Play | 活跃 | 制造业、IT |
| 8Base | 活跃 | 中小企业 |
| Akira | 活跃 | 医疗、教育 |
| Black Basta | 活跃 | 企业 |
| Medusa | 活跃 | 教育、医疗 |
| RansomHub | 活跃 | 跨行业 |
| Rhysida | 活跃 | 政府、医疗 |
| BianLian | 活跃 | 医疗、制造业 |

## 情报收集框架

| 来源 | 类型 | 更新频率 |
|--------|------|------------------|
| ransomware.live | 受害者列表 | 实时 |
| ransomlook.io | 组织监控 | 每日 |
| ransomwatch | 洋葱站点抓取 | 每小时 |
| NoMoreRansom.org | 解密器可用性 | 发布时更新 |
| CISA 告警 | 政府建议 | 发布时更新 |

## STIX 表示
```json
{
  "type": "threat-actor",
  "name": "LockBit",
  "threat_actor_types": ["crime-syndicate"],
  "roles": ["agent"],
  "goals": ["financial-gain"]
}
```
