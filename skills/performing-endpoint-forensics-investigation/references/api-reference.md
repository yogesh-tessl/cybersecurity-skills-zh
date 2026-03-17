# API 参考 — 执行端点取证调查

## 使用的库
- **subprocess**：执行 Windows 取证命令（wmic、netstat、reg、schtasks）
- **hashlib**：计算证据完整性的 MD5、SHA1、SHA256 哈希
- **csv**：解析 WMIC CSV 输出

## CLI 接口

```
python agent.py triage      # 完整取证分类收集
python agent.py processes   # 带 PID 和命令行的运行进程
python agent.py network     # 活动网络连接
python agent.py autoruns    # 持久化条目
python agent.py hash --file <filepath>  # 对文件进行哈希以保全证据
```

## 核心函数

### `full_triage()` — 运行所有收集函数
### `collect_system_info()` — 主机名、操作系统版本、网络配置、运行时间
### `collect_running_processes()` — 通过 `wmic process get` 获取进程列表
### `collect_network_connections()` — 通过 `netstat -ano` 获取活动连接
### `collect_autoruns()` — 注册表 Run 键和计划任务
### `hash_file(filepath)` — MD5/SHA1/SHA256 哈希计算

## 依赖
无外部包 — 使用 Windows 内置命令和 Python 标准库。
