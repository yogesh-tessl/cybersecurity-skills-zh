# BLE 安全评估 API 参考

## Bleak Python 库（v0.21+）

### 设备发现
```python
from bleak import BleakScanner

# 扫描并获取广播数据
devices = await BleakScanner.discover(timeout=10.0, return_adv=True)
# 返回：dict[str, tuple[BLEDevice, AdvertisementData]]

# 查找特定设备
device = await BleakScanner.find_device_by_name("DeviceName", timeout=10.0)
device = await BleakScanner.find_device_by_address("AA:BB:CC:DD:EE:FF", timeout=10.0)
```

### GATT 客户端操作
```python
from bleak import BleakClient

async with BleakClient(address, timeout=15.0) as client:
    # 枚举服务
    for service in client.services:
        print(service.uuid, service.description)
        for char in service.characteristics:
            print(char.uuid, char.properties, char.descriptors)

    # 读取特征值
    value = await client.read_gatt_char("00002a19-0000-1000-8000-00805f9b34fb")

    # 写入特征值
    await client.write_gatt_char(char_uuid, bytearray([0x01, 0x02]))

    # 订阅通知
    await client.start_notify(char_uuid, callback)
    await client.stop_notify(char_uuid)
```

## 常见 GATT 服务 UUID

| UUID（16 位） | 服务名称 |
|---------------|-------------|
| `0x180D` | 心率（Heart Rate） |
| `0x1810` | 血压（Blood Pressure） |
| `0x1808` | 血糖（Glucose） |
| `0x180F` | 电池服务（Battery Service） |
| `0x180A` | 设备信息（Device Information） |
| `0x1812` | 人机接口设备（Human Interface Device） |
| `0x1811` | 告警通知（Alert Notification） |
| `0x1802` | 即时告警（Immediate Alert） |
| `0x1803` | 链路丢失（Link Loss） |

## BLE 安全模式

| 模式 | 级别 | 描述 |
|------|-------|-------------|
| LE 安全模式 1 | 级别 1 | 无安全（无认证，无加密） |
| LE 安全模式 1 | 级别 2 | 未认证配对加密 |
| LE 安全模式 1 | 级别 3 | 认证配对加密 |
| LE 安全模式 1 | 级别 4 | 认证 LE 安全连接 |
| LE 安全模式 2 | 级别 1 | 未认证数据签名 |
| LE 安全模式 2 | 级别 2 | 认证数据签名 |

## Linux BlueZ 命令

```bash
# 扫描 BLE 设备
sudo hcitool lescan

# 设备信息
sudo hcitool leinfo AA:BB:CC:DD:EE:FF

# 交互式 GATT 工具
gatttool -b AA:BB:CC:DD:EE:FF -I
> connect
> primary          # 列出服务
> characteristics  # 列出特征值
> char-read-hnd 0x000e

# btmgmt 命令
sudo btmgmt info
sudo btmgmt find -l
sudo btmgmt pair -c 3 -t 0 AA:BB:CC:DD:EE:FF
```
