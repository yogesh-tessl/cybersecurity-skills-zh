# API 参考：Web 缓存欺骗攻击

## 攻击技术

| 步骤 | 操作 | 描述 |
|------|--------|-------------|
| 1 | 识别已认证端点 | 找到返回个性化内容的 URL |
| 2 | 追加静态扩展名 | `/account/nonexistent.css` |
| 3 | CDN 缓存响应 | 代理将其视为静态文件 |
| 4 | 未认证访问缓存 URL | 获取受害者的个性化数据 |

## 需测试的静态扩展名

| 扩展名 | 类型 | 被缓存概率 |
|-----------|------|-----------------|
| `.css` | 样式表 | 非常高 |
| `.js` | JavaScript | 非常高 |
| `.png`、`.jpg`、`.gif` | 图片 | 高 |
| `.woff`、`.woff2` | 字体 | 高 |
| `.pdf` | 文档 | 中 |
| `.ico` | 图标 | 中 |

## 缓存检测头部

| 头部 | 命中标识 |
|--------|------------------|
| `X-Cache` | HIT |
| `CF-Cache-Status` | HIT（Cloudflare） |
| `X-Cache-Status` | HIT（Nginx proxy_cache） |
| `Age` | 非零值 |
| `X-Varnish` | 两个 ID = 缓存命中 |

## 路径分隔符混淆

| 分隔符 | URL 示例 |
|-----------|-------------|
| `;` | `/account;test.css` |
| `%23` | `/account%23test.css` |
| `%3f` | `/account%3ftest.css` |

## 缓解措施

| 控制措施 | 描述 |
|---------|-------------|
| `Cache-Control: no-store` | 阻止已认证页面被缓存 |
| 验证文件扩展名 | 只缓存真正的静态文件 |
| `Vary: Cookie` | 按会话区分缓存 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | 带/不带认证的 HTTP 请求 |

## 参考资料

- PortSwigger Web 缓存欺骗：https://portswigger.net/web-security/web-cache-deception
- 原始研究（Omer Gil）：https://omergil.blogspot.com/2017/02/web-cache-deception-attack.html
