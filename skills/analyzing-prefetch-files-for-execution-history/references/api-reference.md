# API 参考：Windows Prefetch 分析工具

## Prefetch 文件格式

### 存放位置
```
C:\Windows\Prefetch\
```

### 文件名规范
```
EXECUTABLE_NAME-XXXXXXXX.pf
```
- `EXECUTABLE_NAME` - 已执行程序的大写名称
- `XXXXXXXX` - 可执行文件路径的哈希值（8 位十六进制）
- `.pf` - Prefetch 文件扩展名

### 版本历史

| 版本 | Windows 操作系统 | 说明 |
|------|----------------|------|
| 17 | XP | 基本格式 |
| 23 | Vista、7 | 增加运行次数、时间戳 |
| 26 | 8、8.1 | 扩展时间戳（8 个条目） |
| 30 | 10、11 | MAM 压缩，8 个时间戳 |

### 头结构（未压缩）

| 偏移 | 大小 | 字段 |
|------|------|------|
| 0 | 4 | 版本 |
| 4 | 4 | 签名（SCCA） |
| 12 | 4 | 文件大小 |
| 16 | 60 | 可执行文件名（UTF-16LE） |
| 76 | 4 | Prefetch 哈希 |

## PECmd（Eric Zimmerman）- 完整解析器

### 语法
```bash
PECmd.exe -f <prefetch_file>              # 单个文件
PECmd.exe -d <prefetch_directory>          # 整个目录
PECmd.exe -d <dir> --csv <output_dir>     # 导出到 CSV
PECmd.exe -d <dir> --json <output_dir>    # 导出到 JSON
PECmd.exe -f <file> -q                    # 静默模式
```

### 输出字段

| 字段 | 描述 |
|------|------|
| `SourceFilename` | 原始可执行文件路径 |
| `RunCount` | 执行次数 |
| `LastRun` | 最近执行时间戳 |
| `PreviousRun0-7` | 最多 8 个历史运行时间戳（Win8+） |
| `FilesLoaded` | 执行期间访问的 DLL 和文件 |
| `Directories` | 访问的目录 |
| `VolumeSerialNumber` | 可执行文件所在卷的序列号 |

## WinPrefetchView（NirSoft）

### GUI 功能
- 列出所有 Prefetch 文件及执行详情
- 显示运行次数、时间戳、引用文件
- 导出为 CSV、HTML 或文本
- 按任意列排序进行分析

## Python Prefetch 解析

### 结构解析
```python
import struct

with open("APP.EXE-HASH.pf", "rb") as f:
    data = f.read()

version = struct.unpack_from("<I", data, 0)[0]
signature = data[4:8]   # 应为 b"SCCA"
exe_name = data[16:76].decode("utf-16-le").rstrip("\x00")
pf_hash = struct.unpack_from("<I", data, 76)[0]
```

### FILETIME 转换
```python
import datetime

def filetime_to_datetime(filetime):
    epoch = datetime.datetime(1601, 1, 1)
    delta = datetime.timedelta(microseconds=filetime // 10)
    return epoch + delta
```

## 可疑 Prefetch 指标

### 攻击性工具

| 工具 | Prefetch 名称 |
|------|--------------|
| Mimikatz | `MIMIKATZ.EXE-*.pf` |
| PsExec | `PSEXEC.EXE-*.pf`、`PSEXESVC.EXE-*.pf` |
| BloodHound | `SHARPHOUND.EXE-*.pf` |
| Rubeus | `RUBEUS.EXE-*.pf` |
| LaZagne | `LAZAGNE.EXE-*.pf` |

### LOLBins（离地攻击二进制文件）

| 二进制文件 | 关注点 |
|-----------|--------|
| `CERTUTIL.EXE` | 文件下载、Base64 解码 |
| `MSHTA.EXE` | 通过 HTA 执行脚本 |
| `REGSVR32.EXE` | COM 脚本执行 |
| `BITSADMIN.EXE` | 文件下载 |
| `MSBUILD.EXE` | 通过项目文件执行代码 |

## 时间线集成

### Plaso / log2timeline
```bash
log2timeline.py timeline.plaso /path/to/prefetch/
psort.py -o l2tcsv timeline.plaso > prefetch_timeline.csv
```
