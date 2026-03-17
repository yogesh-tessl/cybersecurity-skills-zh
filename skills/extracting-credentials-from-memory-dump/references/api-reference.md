# API 参考：内存转储凭据提取 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| volatility3 | >=2.0 | 内存取证框架（通过 subprocess 调用） |
| pypykatz | >=0.6 | 用于 LSASS 凭据提取的 Python Mimikatz |

## CLI 用法

```bash
python scripts/agent.py \
  --dump /cases/case-001/memory.raw \
  --output-dir /cases/case-001/analysis/ \
  --output credential_report.json
```

## 函数说明

### `verify_dump(dump_path) -> dict`
检查文件是否存在，计算文件大小和前 1MB 的 SHA-256 哈希以验证完整性。

### `run_vol3(dump_path, plugin, extra_args) -> str`
通过 subprocess 执行 volatility3 插件，超时设为 5 分钟。返回 stdout。

### `get_os_info(dump_path) -> dict`
运行 `windows.info` 从内存镜像识别操作系统版本和构建号。

### `find_lsass_pid(dump_path) -> int`
运行 `windows.pslist` 并定位 LSASS 进程的 PID。

### `extract_hashdump(dump_path) -> list`
运行 `windows.hashdump` 提取本地账户的 SAM 数据库 NTLM 哈希。

### `extract_lsadump(dump_path) -> list`
运行 `windows.lsadump` 提取 LSA 机密（服务账户密码）。

### `extract_cachedump(dump_path) -> list`
运行 `windows.cachedump` 提取 DCC2 已缓存域凭据哈希。

### `run_pypykatz(dump_path, output_dir) -> dict`
以 JSON 模式对 LSASS minidump 或完整内存镜像调用 pypykatz。

### `parse_pypykatz_creds(pypykatz_data) -> list`
将 pypykatz JSON 输出解析为结构化凭据列表，包含 NTLM、Kerberos、WDigest、DPAPI。

### `search_cloud_keys(dump_path) -> list`
使用 `windows.strings` 在内存中查找 AWS 密钥、JWT 令牌和认证字符串。

### `generate_report(dump_path, output_dir) -> dict`
协调所有提取步骤并生成包含摘要和处置建议的最终报告。

## 使用的 Volatility3 插件

| 插件 | 用途 |
|------|------|
| `windows.info` | 操作系统识别 |
| `windows.pslist` | 进程列表（查找 LSASS PID） |
| `windows.hashdump` | SAM 哈希提取 |
| `windows.lsadump` | LSA 机密提取 |
| `windows.cachedump` | 已缓存域凭据提取 |
| `windows.strings` | 字符串搜索（云密钥和令牌） |

## 输出模式

```json
{
  "source": "/cases/memory.raw",
  "sam_hashes": [{"user": "Administrator", "rid": 500, "ntlm_hash": "fc52..."}],
  "lsass_creds": [{"user": "CORP\\admin", "cred_types": [{"type": "NTLM", "hash": "..."}]}],
  "cloud_keys": [{"type": "AWS Access Key", "value": "AKIA..."}],
  "summary": {"sam_hashes": 4, "lsass_creds": 3, "cloud_keys": 1},
  "actions": ["重置所有本地账户密码..."]
}
```
