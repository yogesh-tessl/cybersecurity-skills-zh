# 标准与框架参考

## Cobalt Strike Beacon 配置字段

### 配置 TLV 类型
| 类型 ID | 字段名称 | 数据类型 | 描述 |
|---------|-----------|-----------|-------------|
| 0x0001 | BeaconType | Short | 0=HTTP, 1=混合 HTTP/DNS, 8=HTTPS, 10=TCP Bind |
| 0x0002 | Port | Short | C2 通信端口 |
| 0x0003 | SleepTime | Int | Beacon 回调间隔（毫秒） |
| 0x0005 | Jitter | Short | 休眠时间随机化百分比（0-99） |
| 0x0008 | C2Server | String | 逗号分隔的 C2 域名/IP |
| 0x0009 | UserAgent | String | HTTP User-Agent 头部值 |
| 0x000a | PostURI | String | HTTP POST 请求的 URI |
| 0x000d | SpawnTo_x86 | String | 后渗透阶段生成的 32 位进程 |
| 0x000e | SpawnTo_x64 | String | 后渗透阶段生成的 64 位进程 |
| 0x001a | Watermark | Int | 许可证水印标识符 |
| 0x0024 | PipeName | String | SMB beacon 命名管道 |
| 0x001d | HostHeader | String | HTTP Host 头部值 |
| 0x0032 | ProxyHostname | String | 代理服务器地址 |

### XOR 编码方案
- **Cobalt Strike 3.x**：XOR 密钥 = 0x69
- **Cobalt Strike 4.x**：XOR 密钥 = 0x2e
- 配置块大小：4096 字节（典型值）
- 编码方式：对整个配置块进行单字节 XOR

### 无阶段 Beacon 结构
- PE 文件，beacon 代码位于 .data 节
- 对 .data 节内容应用 4 字节 XOR 密钥
- 配置嵌入在 beacon 代码之后
- 反射式 DLL 加载器（Reflective DLL loader）前置于 beacon

## MITRE ATT&CK 映射

### Cobalt Strike 技术（S0154）
| 技术 | ID | 描述 |
|-----------|-----|------------|
| 应用层协议（Application Layer Protocol） | T1071.001 | HTTP/HTTPS C2 通信 |
| 加密信道（Encrypted Channel） | T1573.002 | AES-256 加密 C2 |
| 入口工具传输（Ingress Tool Transfer） | T1105 | 下载额外载荷 |
| 进程注入（Process Injection） | T1055 | 注入到生成的进程 |
| 命名管道（Named Pipes） | T1570 | SMB beacon 横向移动 |
| 服务执行（Service Execution） | T1569.002 | PSExec 式横向移动 |
| 反射代码加载（Reflective Code Loading） | T1620 | 内存中 beacon 加载 |

## Malleable C2 Profile 结构

### HTTP GET 块
```
http-get {
    set uri "/path";
    client {
        header "Accept" "text/html";
        metadata {
            base64url;
            prepend "session=";
            header "Cookie";
        }
    }
    server {
        header "Content-Type" "text/html";
        output {
            print;
        }
    }
}
```

### HTTP POST 块
```
http-post {
    set uri "/submit";
    client {
        id {
            uri-append;
        }
        output {
            base64;
            print;
        }
    }
    server {
        output {
            print;
        }
    }
}
```

## 参考资料
- [Cobalt Strike 文档](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/)
- [Malleable C2 Profile 参考](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/malleable-c2_main.htm)
- [MITRE ATT&CK Cobalt Strike](https://attack.mitre.org/software/S0154/)
