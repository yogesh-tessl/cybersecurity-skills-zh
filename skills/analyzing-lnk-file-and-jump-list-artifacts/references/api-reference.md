# API 参考：LNK 文件和 Jump List 取证

## LECmd（Eric Zimmerman）——LNK 解析器

### 语法
```bash
LECmd.exe -f <file.lnk>                  # 单个文件
LECmd.exe -d <directory> --all            # 目录中的所有文件
LECmd.exe -d <dir> --csv <output_dir>     # CSV 导出
LECmd.exe -d <dir> --json <output_dir>    # JSON 导出
LECmd.exe -f <file.lnk> -q               # 静默模式
LECmd.exe -d <dir> -r                     # 仅可移动驱动器
```

### 输出字段
| 字段 | 描述 |
|-------|-------------|
| SourceFile | .lnk 文件的路径 |
| TargetCreated | 目标文件创建时间戳 |
| TargetModified | 目标文件修改时间戳 |
| TargetAccessed | 目标文件访问时间戳 |
| FileSize | 目标文件大小 |
| RelativePath | 目标的相对路径 |
| WorkingDirectory | 目标的工作目录 |
| Arguments | 命令行参数 |
| LocalPath | 目标的完整本地路径 |
| VolumeSerialNumber | 目标驱动器的卷序列号 |
| DriveType | Fixed、Removable 或 Network |
| MachineID | 来自 tracker 块的 NetBIOS 名称 |
| MacAddress | 来自分布式 tracker 的 MAC 地址 |

## JLECmd（Eric Zimmerman）——Jump List 解析器

### 语法
```bash
JLECmd.exe -f <jumplist_file>             # 单个文件
JLECmd.exe -d <directory>                 # 所有 Jump List
JLECmd.exe -d <dir> --csv <output>        # CSV 导出
JLECmd.exe -d <dir> --fd                  # 完整 LNK 详情
JLECmd.exe -d <dir> --dumpTo <dir>        # 提取嵌入的 LNK 文件
```

### Jump List 位置
```
%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\
%APPDATA%\Microsoft\Windows\Recent\CustomDestinations\
```

## LnkParse3（Python）

### 安装
```bash
pip install LnkParse3
```

### 用法
```python
import LnkParse3

with open("shortcut.lnk", "rb") as f:
    lnk = LnkParse3.lnk_file(f)

info = lnk.get_json()
print(info["data"]["relative_path"])
print(info["header"]["creation_time"])
print(info["link_info"]["local_base_path"])

# 额外数据块
extra = info.get("extra", {})
tracker = extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK", {})
print(tracker.get("machine_id"))
print(tracker.get("mac_address"))
```

## Shell Link 二进制格式（MS-SHLLINK）

### 头部结构（76 字节）
| 偏移 | 大小 | 字段 |
|--------|------|-------|
| 0 | 4 | HeaderSize（0x0000004C） |
| 4 | 16 | LinkCLSID |
| 20 | 4 | LinkFlags |
| 24 | 4 | FileAttributes |
| 28 | 8 | CreationTime（FILETIME） |
| 36 | 8 | AccessTime（FILETIME） |
| 44 | 8 | WriteTime（FILETIME） |
| 52 | 4 | FileSize |
| 56 | 4 | IconIndex |
| 60 | 4 | ShowCommand |

### 常见 App ID（Jump List）
| App ID | 应用程序 |
|--------|-------------|
| 1b4dd67f29cb1962 | Windows 资源管理器 |
| 5d696d521de238c3 | Google Chrome |
| ecd21b58c2f65a4f | Firefox |
| 1bc392b8e104a00e | Remote Desktop（mstsc） |
| b8ab77100df80ab2 | Microsoft Word |
| cfb56c56fa0f0478 | PuTTY |
| b74736c2bd8cc8a5 | WinSCP |

## 可疑 LNK 指标
| 模式 | 关注点 |
|---------|---------|
| 参数中含 PowerShell | 通过快捷方式执行脚本 |
| 目标含 cmd.exe /c | 命令执行链 |
| UNC 路径指向 IP | 基于网络的载荷投递 |
| Base64 编码参数 | 混淆命令 |
| mshta/wscript 目标 | 离地攻击（Living-off-the-Land）执行 |
