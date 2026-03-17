# Fluentd / Fluent Bit 日志转发 API 参考

## Fluent Bit CLI

```bash
# 使用配置文件运行 Fluent Bit
fluent-bit -c /etc/fluent-bit/fluent-bit.conf

# 验证配置语法
fluent-bit -c /etc/fluent-bit/fluent-bit.conf --dry-run

# 使用特定输入和输出运行（无需配置文件）
fluent-bit -i cpu -o stdout -f 1

# 追踪日志文件并转发到 Fluentd
fluent-bit -i tail -p path=/var/log/syslog -o forward -p host=fluentd.local -p port=24224
```

## Fluentd CLI

```bash
# 使用配置启动 Fluentd
fluentd -c /etc/fluentd/fluent.conf

# 验证配置文件
fluentd --dry-run -c /etc/fluentd/fluent.conf

# 安装输出插件
fluent-gem install fluent-plugin-elasticsearch
fluent-gem install fluent-plugin-s3
fluent-gem install fluent-plugin-splunk-hec
```

## Fluent Bit 配置节

```ini
[SERVICE]
    Flush        5
    Daemon       Off
    Log_Level    info

[INPUT]
    Name         tail
    Tag          app.logs
    Path         /var/log/app/*.log
    Parser       json
    DB           /var/log/flb_app.db

[FILTER]
    Name         record_modifier
    Match        *
    Record       hostname ${HOSTNAME}

[OUTPUT]
    Name         forward
    Match        *
    Host         aggregator.local
    Port         24224
```

## Fluentd 配置指令

```xml
<source>
  @type forward
  port 24224
  bind 0.0.0.0
</source>

<filter **>
  @type record_transformer
  <record>
    hostname "#{Socket.gethostname}"
  </record>
</filter>

<match **>
  @type elasticsearch
  host es.local
  port 9200
  logstash_format true
</match>
```

## Python fluent-logger

```python
from fluent import sender
from fluent import event

# 创建发送器（默认：localhost:24224）
sender.setup('app', host='fluentd.local', port=24224)
event.Event('access', {'user': 'admin', 'action': 'login'})

# 直接使用发送器
logger = sender.FluentSender('myapp', host='fluentd.local', port=24224)
logger.emit('follow', {'from': 'userA', 'to': 'userB'})
logger.close()
```

## Forward 协议（TCP 端口 24224）

消息使用 MessagePack 编码：`[tag, timestamp, record]`

```bash
# 测试连通性
nc -zv fluentd.local 24224

# 监控 Fluentd 缓冲区状态
curl http://localhost:24220/api/plugins.json
```
