# API 参考：Outlook PST 电子邮件取证

## pypff（libpff Python 绑定）

### 安装
```bash
pip install libpff-python
```

### 打开 PST 文件
```python
import pypff

pst = pypff.file()
pst.open("mailbox.pst")
root = pst.get_root_folder()
```

### 遍历文件夹
```python
for i in range(root.number_of_sub_folders):
    folder = root.get_sub_folder(i)
    print(f"{folder.name}: {folder.number_of_sub_messages} 封邮件")
```

### 提取邮件
```python
msg = folder.get_sub_message(0)
print(msg.subject)
print(msg.sender_name)
print(msg.delivery_time)
print(msg.transport_headers)
print(msg.plain_text_body)
print(msg.html_body)
```

### 提取附件
```python
for i in range(msg.number_of_attachments):
    att = msg.get_attachment(i)
    print(f"名称: {att.name}, 大小: {att.size}")
    data = att.read_buffer(att.size)
```

## pffexport（CLI）

### 语法
```bash
pffexport mailbox.pst                    # 导出所有内容到当前目录
pffexport -m all mailbox.pst             # 导出所有邮件类型
pffexport -t target_dir mailbox.pst      # 导出到目标目录
pffexport -f text mailbox.pst            # 以文本格式导出
```

### 输出结构
```
Export/
  Inbox/
    Message001/
      Message.txt
      Attachment001.pdf
  Sent Items/
  Deleted Items/
```

## readpst（libpst）

### 语法
```bash
readpst -o output_dir mailbox.pst        # 提取到目录
readpst -e mailbox.pst                   # 提取附件
readpst -r mailbox.pst                   # 递归提取
readpst -j 4 mailbox.pst                # 并行处理（4 线程）
readpst -S mailbox.pst                   # 每封邮件独立文件
```

## PST 文件结构

| 组件 | 描述 |
|------|------|
| NDB Layer | 节点数据库 - 原始数据存储 |
| LTP Layer | 列表/表格/属性 - 邮件属性 |
| Messaging Layer | 文件夹、邮件、附件 |

## 关键邮件属性

| 属性 | MAPI 标签 | 描述 |
|------|----------|------|
| Subject | PR_SUBJECT (0x0037) | 邮件主题 |
| Sender | PR_SENDER_NAME (0x0C1A) | 发件人显示名 |
| From | PR_SENT_REPRESENTING_EMAIL (0x0065) | 发件人邮箱 |
| Delivery Time | PR_MESSAGE_DELIVERY_TIME (0x0E06) | 投递时间 |
| Headers | PR_TRANSPORT_MESSAGE_HEADERS (0x007D) | 完整 SMTP 头 |

## 取证注意事项
- "已删除邮件"文件夹可能包含证据
- "可恢复邮件"（回收站）需要特殊提取方法
- 日历/联系人可能包含相关数据
- 日记条目可提供时间线证据
