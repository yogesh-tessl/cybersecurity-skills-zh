# Snort IDS API 参考

## Snort 3 CLI

```bash
# 验证配置
snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq -T

# 在接口上运行 IDS 模式
snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq -i eth1 -l /var/log/snort -D

# 分析 PCAP 文件
snort -c /usr/local/etc/snort/snort.lua -r capture.pcap -l /var/log/snort/test/ -A fast

# 显示版本
snort -V

# 输出已解析规则数量
snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq -T 2>&1 | grep "rules loaded"
```

## Snort 规则语法

```
动作 协议 源IP 源端口 -> 目标IP 目标端口 (选项;)

# 动作：alert, log, pass, drop, reject, sdrop
# 协议：tcp, udp, icmp, ip

# 规则示例
alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (
    msg:"SMB exploit attempt";
    flow:established,to_server;
    content:"|FF|SMB";
    content:"|25 00|"; distance:0; within:2;
    sid:1000010; rev:1;
    classtype:attempted-admin;
    priority:1;
)
```

## 规则选项

| 选项 | 描述 | 示例 |
|--------|-------------|---------|
| `content` | 匹配字节序列 | `content:"admin";` |
| `nocase` | 不区分大小写匹配 | `content:"GET"; nocase;` |
| `depth` | 限制搜索深度 | `depth:5;` |
| `offset` | 从偏移量开始搜索 | `offset:4;` |
| `distance` | 匹配间的字节数 | `distance:0;` |
| `within` | 匹配最大字节数 | `within:10;` |
| `flow` | 流方向 | `flow:established,to_server;` |
| `threshold` | 速率限制 | `threshold:type both, track by_src, count 10, seconds 60;` |
| `sid` | 签名 ID | `sid:1000001;` |
| `classtype` | 告警分类 | `classtype:trojan-activity;` |

## PulledPork 3 CLI

```bash
# 获取并处理规则
pulledpork3 -c /usr/local/etc/pulledpork3/pulledpork.conf

# 验证规则下载
pulledpork3 -c /usr/local/etc/pulledpork3/pulledpork.conf -P
```

## DAQ 模块配置（Lua）

```lua
daq = {
    module_dirs = { '/usr/local/lib/daq' },
    modules = {
        { name = 'afpacket', variables = { 'buffer_size_mb=256' } }
    }
}
```

## 抑制/阈值语法

```
suppress gen_id 1, sig_id 2100498, track by_src, ip 10.10.1.100
event_filter gen_id 1, sig_id 1000004, type limit, track by_src, count 5, seconds 3600
```
