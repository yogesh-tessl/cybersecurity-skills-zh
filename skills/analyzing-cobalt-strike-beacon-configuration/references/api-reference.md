# API 参考：Cobalt Strike Beacon 配置分析

## Beacon 配置 TLV 格式

### 结构
```
[字段 ID：2 字节][类型：2 字节][值：可变]
类型 1 = 短整型（2 字节），类型 2 = 整型（4 字节），类型 3 = 字符串/二进制（2 字节长度 + 数据）
```

### XOR 编码
| 版本 | XOR 密钥 |
|---------|---------|
| CS 3.x | `0x69` |
| CS 4.x | `0x2E` |

### 关键配置字段
| ID | 名称 | 说明 |
|----|------|-------------|
| 1 | BeaconType | 0=HTTP, 1=混合, 2=SMB, 8=HTTPS |
| 2 | Port | C2 通信端口 |
| 3 | SleepTime | Beacon 间隔（毫秒） |
| 5 | Jitter | 随机休眠变化（%） |
| 7 | PublicKey | 用于加密的 RSA 公钥 |
| 8 | C2Server | 命令与控制服务器 |
| 9 | UserAgent | HTTP User-Agent 字符串 |
| 10 | PostURI | POST 回调 URI |
| 37 | Watermark | 许可证水印（操作者 ID） |
| 54 | PipeName | SMB beacon 命名管道 |

## 1768.py（Didier Stevens）- 配置提取器

### 语法
```bash
python 1768.py <beacon_file>           # 提取配置
python 1768.py -j <beacon_file>        # JSON 输出
python 1768.py -r <beacon_file>        # 原始配置转储
```

## CobaltStrikeParser（SentinelOne）

### 语法
```bash
python parse_beacon_config.py <file>
python parse_beacon_config.py --json <file>
```

### 输出字段
```
BeaconType:        HTTPS
Port:              443
SleepTime:         60000
Jitter:            37
C2Server:          update.microsoft-cdn.com,/api/v2
UserAgent:         Mozilla/5.0 (Windows NT 10.0; Win64; x64)
Watermark:         305419896
SpawnToX86:        %windir%\syswow64\dllhost.exe
SpawnToX64:        %windir%\sysnative\dllhost.exe
```

## JARM 指纹识别

### Cobalt Strike 默认 JARM
```bash
# CS 默认 JARM 哈希（4.7 之前）
07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1

# 使用 JARM 扫描
python jarm.py <target_ip> -p 443
```

## 已知水印值
| 水印 | 溯源 |
|-----------|------------|
| 0 | 试用版/破解版 |
| 305419896 | 常见破解版 |
| 1359593325 | 已知威胁行为者工具包 |
| 1580103824 | 已知 APT 使用 |

## 检测签名

### Suricata
```
alert http $HOME_NET any -> $EXTERNAL_NET any (
    msg:"ET MALWARE Cobalt Strike Beacon";
    content:"/submit.php"; http_uri;
    content:"Cookie:"; http_header;
    pcre:"/Cookie:\s[A-Za-z0-9+/=]{60,}/H";
    sid:2028591; rev:1;)
```

### YARA
```yara
rule CobaltStrike_Beacon {
    strings:
        $config_v3 = { 00 01 00 01 00 02 ?? ?? 00 01 00 02 }
        $magic = "MSSE-%d-server"
        $pipe = "\\\\.\\pipe\\msagent_"
    condition:
        uint16(0) == 0x5A4D and any of them
}
```

## Malleable C2 配置文件元素
| 元素 | 说明 |
|---------|-------------|
| `http-get` | GET 请求配置（URI、请求头、元数据转换） |
| `http-post` | POST 请求配置（URI、正文转换） |
| `set sleeptime` | 默认 beacon 间隔 |
| `set jitter` | 随机化百分比 |
| `set useragent` | HTTP User-Agent |
| `set pipename` | SMB 命名管道名称 |
