# API 参考：测试业务逻辑漏洞

## requests 库

### 并发测试（竞争条件）
```python
import threading

def send_request():
    resp = requests.post(url, headers=headers, json=payload)
    results.append(resp.status_code)

threads = [threading.Thread(target=send_request) for _ in range(10)]
for t in threads: t.start()
for t in threads: t.join()
```

## 业务逻辑测试类别

### 价格操控载荷
| 测试 | 载荷 | 预期 |
|------|---------|----------|
| 负数量 | `{"quantity": -1}` | 应被拒绝 |
| 零价格 | `{"price": 0}` | 应被拒绝 |
| 浮点数量 | `{"quantity": 0.001}` | 实物商品应被拒绝 |
| 整数溢出 | `{"quantity": 2147483647}` | 应被拒绝 |
| 负价格 | `{"price": -99.99}` | 应被拒绝 |

### 工作流绕过测试
1. 跳过邮箱验证 → 访问控制台
2. 跳过支付 → 确认订单
3. 跳过多因素认证 → 访问受保护资源
4. 重复一次性步骤（优惠券、凭证）

### 竞争条件目标
| 端点 | 风险 |
|----------|------|
| 优惠券应用 | 被多次使用 |
| 余额转账 | 双花 |
| 奖励领取 | 多次领取 |
| 库存购买 | 超卖 |

### 推荐/奖励滥用
- 用自己的邮箱进行自我推荐
- 跨账户复用推荐码
- 优惠券叠加（多个优惠码）
- 获得积分 → 取消订单 → 保留积分

## OWASP 类别
- A04:2021 - 不安全设计
- 业务逻辑缺陷无法通过自动化扫描器检测

## 参考资料
- OWASP 业务逻辑测试：https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/
- PortSwigger 业务逻辑：https://portswigger.net/web-security/logic-flaws
- requests 文档：https://docs.python-requests.org/
