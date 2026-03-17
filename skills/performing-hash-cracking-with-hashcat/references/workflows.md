# 工作流程 - 使用 Hashcat 进行哈希破解

## 工作流程 1：哈希识别与破解

```
【已捕获的哈希】
      |
【识别哈希类型】
（hashcat --identify、hashid、haiti）
      |
【选择攻击策略】：
  1. 字典攻击（rockyou.txt）
  2. 字典 + 规则（best64.rule）
  3. 掩码攻击（暴力破解）
  4. 混合攻击（词表 + 掩码）
      |
【执行 Hashcat】
      |
【分析结果】
（破解数量、用时、规律）
      |
【生成密码强度报告】
```

## 工作流程 2：Hashcat 命令示例

```bash
# 字典攻击
hashcat -m 0 -a 0 hashes.txt rockyou.txt

# 字典 + 规则
hashcat -m 0 -a 0 hashes.txt rockyou.txt -r best64.rule

# 掩码攻击（暴力破解 8 位小写字母）
hashcat -m 0 -a 3 hashes.txt ?l?l?l?l?l?l?l?l

# 混合攻击（词表 + 4 位数字）
hashcat -m 0 -a 6 hashes.txt rockyou.txt ?d?d?d?d

# 显示已破解的密码
hashcat -m 0 hashes.txt --show
```

## 工作流程 3：密码审计报告

```
【破解结果】
      |
【分类】：
  - 1分钟内破解：严重（CRITICAL）
  - 1小时内破解：高危（HIGH）
  - 1天内破解：中危（MEDIUM）
  - 未能破解：可接受
      |
【规律分析】：
  - 常见基础词汇
  - 字符集分布
  - 长度分布
  - 密码策略合规性
      |
【生成含建议的报告】
```
