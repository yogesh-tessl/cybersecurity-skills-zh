# API 参考：分析 USB 设备连接历史

## regipy（Python 注册表解析库）

### 打开并解析注册表 Hive

```python
from regipy.registry import RegistryHive

reg = RegistryHive("/path/to/SYSTEM")
key = reg.get_key("ControlSet001\Enum\USBSTOR")
for subkey in key.iter_subkeys():
    print(subkey.name, subkey.header.last_modified)
    for val in subkey.iter_values():
        print(f"  {val.name} = {val.value}")
```

### USB 取证关键注册表路径

| 路径 | Hive | 描述 |
|------|------|------|
| `ControlSet00X\Enum\USBSTOR` | SYSTEM | USB 大容量存储设备标识符 |
| `MountedDevices` | SYSTEM | 驱动器盘符到设备的映射 |
| `ControlSet00X\Enum\USB` | SYSTEM | 所有 USB 设备（不仅限于存储设备） |
| `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2` | NTUSER.DAT | 每用户的卷访问历史 |

### 确定活动 ControlSet

```python
select_key = reg.get_key("Select")
current = select_key.get_value("Current")
controlset = f"ControlSet{current:03d}"
```

## python-evtx（事件日志解析）

```python
from evtx import PyEvtxParser
import json

parser = PyEvtxParser("/path/to/System.evtx")
for record in parser.records_json():
    data = json.loads(record["data"])
    event_id = data["Event"]["System"]["EventID"]
    if event_id in (20001, 20003):  # USB 插入事件
        print(record["timestamp"], event_id)
```

## SetupAPI 日志解析

```python
import re
with open("setupapi.dev.log", "r", errors="ignore") as f:
    content = f.read()
pattern = r"Section start (\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})"
for match in re.finditer(pattern, content):
    print("首次安装时间：", match.group(1))
```

## USB 取证注册表键

| 键 | 数据 |
|----|------|
| `USBSTOR\Disk&Ven_X&Prod_Y&Rev_Z\Serial` | 设备类别和序列号 |
| `FriendlyName` 值 | 人类可读的设备名称 |
| `DeviceContainers`（SOFTWARE） | 带时间戳的设备元数据 |
| `EMDMgmt`（SOFTWARE） | ReadyBoost 设备序列号/卷信息 |

### 参考资料

- regipy: https://pypi.org/project/regipy/
- python-evtx: https://pypi.org/project/evtx/
- SANS USB 取证: https://www.sans.org/blog/usb-device-tracking-artifacts/
