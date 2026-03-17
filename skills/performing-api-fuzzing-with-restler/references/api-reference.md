# RESTler API 模糊测试 — API 参考

## 安装

```bash
git clone https://github.com/microsoft/restler-fuzzer.git
python3 ./build-restler.py --dest_dir /opt/restler
```

## RESTler CLI 命令

| 命令 | 描述 |
|---------|-------------|
| `Restler compile --api_spec <spec>` | 将 OpenAPI 规范编译为模糊测试语法 |
| `Restler test --grammar_file <g>` | 冒烟测试——验证端点可达性 |
| `Restler fuzz-lean --grammar_file <g>` | 快速模糊测试——启用所有检查器进行一轮遍历 |
| `Restler fuzz --grammar_file <g>` | 完整模糊测试——扩展模糊测试活动 |

## 关键 CLI 参数

| 参数 | 描述 |
|------|-------------|
| `--grammar_file` | 编译后的 grammar.py 路径 |
| `--dictionary_file` | 自定义模糊测试字典（dict.json） |
| `--settings` | 引擎设置 JSON 文件 |
| `--target_ip` | 目标 API 主机名或 IP |
| `--target_port` | 目标 API 端口 |
| `--time_budget` | 最长运行时间（小时，用于 fuzz/fuzz-lean） |
| `--enable_checkers` | 以空格分隔的检查器名称 |
| `--no_ssl` | 禁用 TLS 验证 |

## 安全检查器

| 检查器 | 检测内容 |
|---------|---------|
| UseAfterFree | 访问已删除的资源 |
| NamespaceRule | 跨租户数据访问 |
| ResourceHierarchy | 使用错误父资源 ID 访问 |
| LeakageRule | 错误响应中的敏感数据 |
| InvalidDynamicObject | 畸形对象 ID 处理 |
| PayloadBody | 请求体注入缺陷 |

## 输出目录结构

| 路径 | 内容 |
|------|----------|
| `ResponseBuckets/runSummary.json` | 聚合运行统计 |
| `bug_buckets/` | 单个缺陷报告文件 |
| `Compile/grammar.py` | 生成的模糊测试语法 |
| `Compile/dict.json` | 模糊测试字典 |

## 外部参考

- [RESTler GitHub](https://github.com/microsoft/restler-fuzzer)
- [RESTler 研究论文](https://patricegodefroid.github.io/public_psfiles/icse2019.pdf)
- [Schemathesis 替代方案](https://github.com/schemathesis/schemathesis)
