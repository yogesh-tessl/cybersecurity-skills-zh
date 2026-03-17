# API 参考：BGP RPKI 验证智能体

## 依赖

| 库 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | 用于 RIPEstat 和 Cloudflare RPKI API 的 HTTP 客户端 |

## CLI 用法

```bash
python scripts/agent.py \
  --asn AS13335 \
  --prefixes 1.1.1.0/24 104.16.0.0/12 \
  --output-dir /reports/ \
  --output rpki_report.json
```

## 函数

### `validate_prefix_rpki(prefix) -> dict`
查询 RIPEstat `/rpki-validation/data.json` 获取 RPKI 状态（valid/invalid/unknown）。

### `get_roas_for_asn(asn) -> list`
查询 Cloudflare RPKI `/api/v1/roas` 获取路由来源授权（ROA）。

### `get_prefix_overview(prefix) -> dict`
查询 RIPEstat `/prefix-overview/data.json` 获取路由概览。

### `check_rpki_adoption(asn) -> dict`
将通告的前缀与 ROA 覆盖情况进行比较，计算采用率百分比。

### `validate_multiple_prefixes(prefixes) -> list`
批量验证前缀的 RPKI 状态。

### `generate_report(asn, prefixes) -> dict`
包含采用指标、每个前缀验证结果和建议的完整报告。

## 使用的 API

| API | 端点 |
|-----|----------|
| RIPEstat | `stat.ripe.net/data/rpki-validation/data.json` |
| RIPEstat | `stat.ripe.net/data/announced-prefixes/data.json` |
| Cloudflare RPKI | `rpki.cloudflare.com/api/v1/roas` |

## 输出架构

```json
{
  "asn": "AS13335",
  "adoption": {"announced_prefixes": 500, "roa_covered": 498, "coverage_pct": 99.6},
  "prefix_validation": [{"prefix": "1.1.1.0/24", "status": "valid"}],
  "recommendations": ["Create ROAs for 2 uncovered prefixes"]
}
```
