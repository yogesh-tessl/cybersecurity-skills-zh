# API 参考：分析 Windows LNK 文件取证痕迹

## LnkParse3

### 解析单个 LNK 文件

```python
import LnkParse3

with open("shortcut.lnk", "rb") as f:
    lnk = LnkParse3.lnk_file(f)
    info = lnk.get_json()

# 访问头部时间戳
header = info["header"]
print(header["creation_time"], header["modified_time"], header["accessed_time"])

# 访问目标路径
link_info = info.get("link_info", {})
print(link_info.get("local_base_path"))

# 访问卷信息
vol = link_info.get("volume_id", {})
print(vol.get("drive_type"), vol.get("drive_serial_number"))

# 访问 tracker 数据（机器 ID、MAC）
extra = info.get("extra", {})
tracker = extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK", {})
print(tracker.get("machine_id"), tracker.get("mac_address"))
```

### LNK JSON 结构

```json
{
  "header": {
    "creation_time": "2024-01-15 14:32:00",
    "modified_time": "2024-01-15 14:32:00",
    "accessed_time": "2024-01-15 14:32:00",
    "file_size": 45056
  },
  "link_info": {
    "local_base_path": "E:\\Documents\\report.xlsx",
    "volume_id": {
      "drive_type": "DRIVE_REMOVABLE",
      "drive_serial_number": "1234-ABCD",
      "volume_label": "KINGSTON"
    }
  },
  "string_data": {
    "working_dir": "E:\\Documents",
    "command_line_arguments": ""
  },
  "extra": {
    "DISTRIBUTED_LINK_TRACKER_BLOCK": {
      "machine_id": "DESKTOP-ABC123",
      "mac_address": "AA:BB:CC:DD:EE:FF"
    }
  }
}
```

## 关键 LNK 文件位置

| 位置 | 描述 |
|----------|-------------|
| `%APPDATA%\Microsoft\Windows\Recent\` | 最近访问的文件 |
| `%APPDATA%\...\Recent\AutomaticDestinations\` | Jump Lists |
| `%APPDATA%\...\Recent\CustomDestinations\` | 固定的 Jump List 项目 |
| `%USERPROFILE%\Desktop\` | 桌面快捷方式 |
| `%APPDATA%\...\Startup\` | 用户启动项（持久化） |
| `%PROGRAMDATA%\...\Startup\` | 系统启动项（持久化） |

## 驱动器类型

| 值 | 含义 |
|-------|---------|
| DRIVE_REMOVABLE | USB、SD 卡 |
| DRIVE_FIXED | 内置 HDD/SSD |
| DRIVE_REMOTE | 网络共享 |
| DRIVE_CDROM | 光学介质 |

### 参考资料

- LnkParse3: https://pypi.org/project/LnkParse3/
- Shell Link Binary 格式: https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/
- LECmd: https://github.com/EricZimmerman/LECmd
