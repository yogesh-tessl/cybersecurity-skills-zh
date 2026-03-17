# API 参考：使用 Rekall 提取内存工件

## Rekall 会话

```python
from rekall import session

s = session.Session(
    filename="/path/to/memory.raw",
    autodetect=["rsds"],
    profile_path=["https://github.com/google/rekall-profiles/raw/master"]
)
```

## 关键插件

| 插件 | 用途 | 用法 |
|------|------|------|
| `pslist` | 通过 EPROCESS 列出活跃进程 | `s.plugins.pslist()` |
| `psscan` | 暴力扫描 EPROCESS | `s.plugins.psscan()` |
| `malfind` | 检测注入代码（VAD） | `s.plugins.malfind()` |
| `netscan` | 列出网络连接 | `s.plugins.netscan()` |
| `dlllist` | 列出已加载 DLL | `s.plugins.dlllist(pids=[pid])` |
| `vadinfo` | VAD 树分析 | `s.plugins.vadinfo(pids=[pid])` |
| `modules` | 列出内核模块 | `s.plugins.modules()` |
| `handles` | 列出打开的句柄 | `s.plugins.handles(pids=[pid])` |
| `filescan` | 扫描 FILE_OBJECT | `s.plugins.filescan()` |

## 隐藏进程检测

```python
pslist_pids = set(p.pid for p in s.plugins.pslist())
psscan_pids = set(p.pid for p in s.plugins.psscan())
hidden = psscan_pids - pslist_pids
```

## Malfind 输出字段

- `pid`：进程 ID
- `name`：进程名
- `address`：VAD 起始地址
- `protection`：内存保护（PAGE_EXECUTE_READWRITE = 可疑）
- `tag`：内存池标签

## 命令行

```bash
rekall -f memory.raw pslist
rekall -f memory.raw malfind
rekall -f memory.raw netscan
rekall -f memory.raw dlllist --pid 1234
```

### 参考资料

- Rekall: https://github.com/google/rekall
- Rekall 文档: https://rekall.readthedocs.io/
- Rekall 配置文件: https://github.com/google/rekall-profiles
