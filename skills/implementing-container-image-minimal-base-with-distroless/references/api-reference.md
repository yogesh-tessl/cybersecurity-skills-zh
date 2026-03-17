# API 参考：Distroless 容器镜像分析代理

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| trivy CLI | >=0.50 | 容器漏洞扫描（subprocess 调用） |
| docker CLI | >=24.0 | 镜像检查与属性校验（subprocess 调用） |

## CLI 用法

```bash
python scripts/agent.py \
  --images gcr.io/distroless/static-debian12 python:3.12-slim \
  --compare python:3.12 gcr.io/distroless/python3-debian12 \
  --output-dir /reports/
```

## 函数

### `run_trivy_scan(image) -> dict`
运行 `trivy image --format json --severity CRITICAL,HIGH,MEDIUM`。

### `get_image_size(image) -> int`
运行 `docker inspect --format {{.Size}}` 获取字节数。

### `count_vulns_by_severity(scan_data) -> dict`
解析 Trivy JSON Results，统计 CRITICAL/HIGH/MEDIUM/LOW 数量。

### `compare_images(base_image, distroless_image) -> dict`
扫描两个镜像，计算大小和漏洞数量的减少百分比。

### `check_distroless_properties(image) -> dict`
通过 `docker run` 测试是否存在 shell 和包管理器。

### `generate_report(images, distroless_pairs) -> dict`
生成完整分析报告，包含单独扫描、对比结果和摘要。

## Distroless 属性检查项

| 属性 | 检查方法 |
|----------|-------------|
| Shell 访问 | `docker run --entrypoint "" image sh -c "echo"` |
| 包管理器 | `docker run --entrypoint "" image which apt/apk/yum` |

## 输出模式

```json
{
  "summary": {"images_scanned": 4, "minimal_images": 2},
  "comparisons": [{"size_reduction_pct": 82.3, "vuln_reduction_pct": 95.0}],
  "image_scans": [{"image": "gcr.io/distroless/static", "is_minimal": true}]
}
```
