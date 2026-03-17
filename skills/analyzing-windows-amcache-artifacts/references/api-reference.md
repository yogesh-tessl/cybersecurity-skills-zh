# API 参考：分析 Windows Amcache 取证痕迹

## Amcache.hve 位置
```
C:\Windows\AppCompat\Programs\Amcache.hve
```

## 注册表键
| 键路径 | 内容 |
|----------|---------|
| Root\InventoryApplicationFile | 带 SHA-1 的文件执行证据 |
| Root\InventoryApplication | 已安装应用程序元数据 |
| Root\InventoryDevicePnp | PnP 设备连接历史 |
| Root\InventoryDriverBinary | 驱动程序二进制元数据 |

## regipy Python 库
```bash
pip install regipy
```

```python
from regipy.registry import RegistryHive

reg = RegistryHive('/path/to/Amcache.hve')
for subkey in reg.get_key('Root\\InventoryApplicationFile').iter_subkeys():
    values = {v.name: v.value for v in subkey.iter_values()}
    print(values.get('Name'), values.get('LowerCaseLongPath'))
```

## AmcacheParser（Eric Zimmerman）
```bash
# 将 Amcache.hve 解析为 CSV
AmcacheParser.exe -f C:\evidence\Amcache.hve --csv C:\output\

# 包含设备和驱动程序条目
AmcacheParser.exe -f Amcache.hve --csv output\ -i
```

### 输出 CSV 列
| 列名 | 描述 |
|--------|------------|
| Name | 应用程序/文件名 |
| LowerCaseLongPath | 完整小写路径 |
| Publisher | 软件发布者 |
| FileId | SHA-1 哈希（带 0000 前缀） |
| Size | 文件大小（字节） |
| LinkDate | PE 编译时间戳 |
| Version | 文件版本字符串 |
| ProgramId | 关联程序 GUID |

## 取证价值
| 取证痕迹 | 证据意义 |
|----------|---------|
| SHA-1 哈希 | 即使删除后仍可识别文件 |
| LowerCaseLongPath | 包含 USB/临时目录的执行路径 |
| LinkDate | PE 编译时间（时间戳篡改检测） |
| Publisher | 合法性验证 |
| Last Modified | 注册表键更新时间戳 |

## 可疑指标
| 模式 | 关注点 |
|---------|---------|
| 路径包含 \\Temp\\ | 从临时目录执行 |
| 路径包含 \\Downloads\\ | 用户下载的可执行文件 |
| 缺少 Publisher | 未签名/未知二进制文件 |
| LinkDate 与文件日期相差较大 | 可能存在时间戳篡改 |
| 已知工具名称（mimikatz、psexec） | 攻击者工具 |
