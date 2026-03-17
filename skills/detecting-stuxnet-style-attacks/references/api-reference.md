# API参考：Stuxnet式ICS攻击检测

## Modbus TCP协议

### 帧结构
| 偏移量 | 大小 | 字段 |
|--------|------|-------|
| 0 | 2 | 事务ID |
| 2 | 2 | 协议ID (0x0000) |
| 4 | 2 | 长度 |
| 6 | 1 | 单元ID |
| 7 | 1 | 功能码 |
| 8+ | 可变 | 数据 |

### 写入功能码（攻击相关）
| 代码 | 名称 | 风险 |
|------|------|------|
| 5 | Write Single Coil | 中 |
| 6 | Write Single Register | 中 |
| 15 | Write Multiple Coils | 高 |
| 16 | Write Multiple Registers | 高 |
| 22 | Mask Write Register | 高 |

## 西门子S7comm协议

### S7参数功能
| 代码 | 名称 |
|------|------|
| 0x04 | 读取变量 |
| 0x05 | 写入变量 |
| 0x1A | 请求下载 |
| 0x1B | 下载块 |
| 0x1C | 下载结束 |
| 0x28 | PLC控制（启动/停止） |

## Wireshark/tshark过滤器

### Modbus写入操作
```bash
tshark -r capture.pcap -Y "modbus.func_code >= 5 && modbus.func_code <= 16"
```

### S7comm块下载
```bash
tshark -r capture.pcap -Y "s7comm.param.func == 0x1a || s7comm.param.func == 0x1b"
```

### S7comm PLC停止/启动
```bash
tshark -r capture.pcap -Y "s7comm.param.func == 0x28"
```

## Stuxnet IOC特征

### YARA规则
```yara
rule Stuxnet_Driver {
    meta:
        description = "Stuxnet rootkit driver"
    strings:
        $mrxcls = "mrxcls.sys" ascii
        $mrxnet = "mrxnet.sys" ascii
        $mutex = "{A3BD0EA3-CD10-4258-8784-2F53E56E2010}"
    condition:
        any of them
}
```

### 注册表键
```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MS-DOS Emulation
HKLM\SYSTEM\CurrentControlSet\Services\MRxCls
HKLM\SYSTEM\CurrentControlSet\Services\MRxNet
```

## 西门子Step 7项目结构

### 组织块
| 块 | 用途 |
|-------|---------|
| OB1 | 主程序循环 |
| OB35 | 100ms循环中断 |
| OB100 | 启动 |

### 文件扩展名
| 扩展名 | 内容 |
|-----------|---------|
| `.awl` | 语句列表源码 |
| `.mc7` | 编译后机器码 |
| `.s7p` | 项目文件 |

## Snort/Suricata ICS规则
```
alert tcp any any -> any 502 (msg:"Modbus Write Multiple Registers";
  content:"|00 00|"; offset:2; depth:2;
  byte_test:1,=,16,7; sid:1000001;)
```
