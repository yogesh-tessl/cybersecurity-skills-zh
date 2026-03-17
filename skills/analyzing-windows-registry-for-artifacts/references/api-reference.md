# API 参考：分析 Windows 注册表取证痕迹

## regipy

### 打开注册表配置单元

```python
from regipy.registry import RegistryHive

reg = RegistryHive("/path/to/NTUSER.DAT")
key = reg.get_key("Software\\Microsoft\\Windows\\CurrentVersion\\Run")
print(key.header.last_modified)
for val in key.iter_values():
    print(val.name, val.value)
```

### 遍历子键

```python
key = reg.get_key("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall")
for subkey in key.iter_subkeys():
    print(subkey.name, subkey.header.last_modified)
```

## 关键取证注册表路径

| 路径 | 配置单元 | 取证痕迹 |
|------|------|----------|
| `Microsoft\Windows\CurrentVersion\Run` | SOFTWARE / NTUSER | 自启动条目 |
| `Microsoft\Windows\CurrentVersion\RunOnce` | SOFTWARE / NTUSER | 一次性自启动 |
| `CurrentVersion\Explorer\UserAssist` | NTUSER | 程序执行（ROT13 编码） |
| `CurrentVersion\Explorer\RecentDocs` | NTUSER | 最近打开的文档 |
| `CurrentVersion\Explorer\TypedPaths` | NTUSER | 资源管理器地址栏历史 |
| `ControlSet00X\Enum\USBSTOR` | SYSTEM | USB 设备历史 |
| `MountedDevices` | SYSTEM | 驱动器盘符分配 |
| `CurrentVersion\Uninstall` | SOFTWARE | 已安装软件 |
| `ControlSet00X\Control\ComputerName` | SYSTEM | 计算机名 |
| `ControlSet00X\Control\TimeZoneInformation` | SYSTEM | 系统时区 |

## UserAssist 解码

```python
import codecs, struct
from datetime import datetime, timedelta

decoded_name = codecs.decode(rot13_name, "rot_13")
run_count = struct.unpack_from("<I", data, 4)[0]
timestamp = struct.unpack_from("<Q", data, 60)[0]
ts = datetime(1601, 1, 1) + timedelta(microseconds=timestamp // 10)
```

## RegRipper 插件

```bash
# NTUSER.DAT 分析
rip.pl -r NTUSER.DAT -p userassist
rip.pl -r NTUSER.DAT -p recentdocs
rip.pl -r NTUSER.DAT -p typedurls

# SYSTEM 配置单元
rip.pl -r SYSTEM -p compname
rip.pl -r SYSTEM -p usbstor
rip.pl -r SYSTEM -p shutdown
```

### 参考资料

- regipy: https://pypi.org/project/regipy/
- RegRipper: https://github.com/keydet89/RegRipper3.0
- Registry Explorer: https://ericzimmerman.github.io/#!index.md
