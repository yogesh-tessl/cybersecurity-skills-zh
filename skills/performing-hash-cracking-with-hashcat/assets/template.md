# 哈希破解评估模板

## 授权验证

- [ ] 已获得资产所有者的书面授权
- [ ] 评估范围定义了可破解的哈希类型
- [ ] 数据处理要求已记录
- [ ] 结果报告链已定义
- [ ] 数据销毁时间表已确认

## Hashcat 快速参考

```bash
# 识别哈希类型
hashcat --identify hash.txt

# MD5 字典攻击
hashcat -m 0 -a 0 hashes.txt wordlist.txt

# NTLM 加规则
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -r rules/best64.rule

# bcrypt 字典攻击（速度较慢）
hashcat -m 3200 -a 0 hashes.txt wordlist.txt

# 基准测试
hashcat -b
```

## 掩码字符集

| 字符集 | 字符范围 | 符号 |
|---------|-----------|--------|
| ?l | a-z | 小写字母 |
| ?u | A-Z | 大写字母 |
| ?d | 0-9 | 数字 |
| ?s | 特殊字符 | 符号 |
| ?a | ?l?u?d?s | 所有可打印字符 |

## 报告模板

| 指标 | 值 |
|--------|-------|
| 哈希总数 | [count] |
| 已破解 | [count]（[%]） |
| < 1 分钟 | [count]（严重） |
| < 1 小时 | [count]（高危） |
| < 1 天 | [count]（中危） |
| 未破解 | [count]（合格） |
