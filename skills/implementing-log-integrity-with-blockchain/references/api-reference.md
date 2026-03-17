# API 参考：使用区块链哈希链实现日志完整性

## hashlib - SHA-256 哈希
```python
import hashlib
hash_hex = hashlib.sha256("data".encode("utf-8")).hexdigest()
# 返回 64 字符的十六进制字符串
```

## 链条目结构
```json
{
  "index": 0,
  "timestamp": "2024-01-15T10:30:00.000Z",
  "content_hash": "SHA256(log_entry_text)",
  "prev_hash": "0000...0000（创世块）或前一个 chain_hash",
  "chain_hash": "SHA256(prev_hash + timestamp + content_hash)",
  "content_preview": "日志条目的前 200 个字符"
}
```

## 链构建算法
```
genesis_hash = "0" * 64
for each log_entry:
    content_hash = SHA256(log_entry)
    chain_hash = SHA256(prev_hash + timestamp + content_hash)
    store(index, timestamp, content_hash, prev_hash, chain_hash)
    prev_hash = chain_hash
```

## 验证算法
```
prev_hash = genesis_hash
for each entry in chain:
    expected = SHA256(prev_hash + entry.timestamp + entry.content_hash)
    if expected != entry.chain_hash:
        检测到篡改，位于 index 处
    prev_hash = entry.chain_hash
```

## 检查点结构
```json
{
  "timestamp": "2024-01-15T12:00:00Z",
  "chain_length": 1000,
  "head_hash": "最后一条条目的 chain_hash",
  "head_index": 999,
  "checkpoint_hash": "SHA256(chain_length + head_hash)"
}
```

## 篡改检测特性
- 修改任一条目将使后续所有 chain_hash 失效
- 第一个断点索引标识被篡改的条目
- 检查点比对可检测追溯性修改
