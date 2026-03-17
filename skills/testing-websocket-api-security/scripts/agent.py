#!/usr/bin/env python3
"""测试 WebSocket API 安全的 Agent。

测试 WebSocket 端点是否存在缺少身份认证、跨站 WebSocket 劫持（CSWSH）、
注入攻击、消息泛洪以及授权绕过漏洞。
"""

import json
import sys
import asyncio
import time
from pathlib import Path
from datetime import datetime

try:
    import websockets
except ImportError:
    websockets = None

try:
    import requests
except ImportError:
    requests = None


INJECTION_PAYLOADS = [
    '{"action":"admin","data":"test"}',
    '{"action":"subscribe","channel":"../admin"}',
    '<script>alert(1)</script>',
    "' OR 1=1 --",
    '{"__proto__":{"isAdmin":true}}',
    '{"action":"eval","code":"process.exit()"}',
    "A" * 100000,
]


class WebSocketSecurityAgent:
    """测试 WebSocket API 实现中的漏洞。"""

    def __init__(self, ws_url, http_url=None, output_dir="./websocket_test"):
        self.ws_url = ws_url
        self.http_url = http_url
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    async def _connect(self, headers=None, origin=None, timeout=5):
        if not websockets:
            return None
        extra = {}
        if headers:
            extra["additional_headers"] = headers
        if origin:
            extra["origin"] = origin
        try:
            return await asyncio.wait_for(
                websockets.connect(self.ws_url, **extra), timeout=timeout
            )
        except Exception:
            return None

    async def test_no_auth(self):
        """测试 WebSocket 是否在无认证情况下可连接。"""
        ws = await self._connect()
        if ws:
            await ws.send('{"action":"ping"}')
            try:
                resp = await asyncio.wait_for(ws.recv(), timeout=3)
                self.findings.append({"severity": "high", "type": "WebSocket 无认证",
                                      "detail": "WebSocket 在无凭据情况下接受连接"})
                await ws.close()
                return {"connected": True, "response": resp[:200]}
            except Exception:
                await ws.close()
                return {"connected": True, "response": None}
        return {"connected": False}

    async def test_cswsh(self, evil_origin="https://evil.com"):
        """通过 Origin 头部测试跨站 WebSocket 劫持（CSWSH）。"""
        ws = await self._connect(origin=evil_origin)
        if ws:
            self.findings.append({"severity": "critical", "type": "CSWSH",
                                  "detail": f"WebSocket 接受来自 origin 的连接: {evil_origin}"})
            await ws.close()
            return {"vulnerable": True, "origin": evil_origin}
        return {"vulnerable": False}

    async def test_injection(self, auth_headers=None):
        """通过 WebSocket 消息发送注入 payload。"""
        ws = await self._connect(headers=auth_headers)
        if not ws:
            return []
        results = []
        for payload in INJECTION_PAYLOADS:
            try:
                await ws.send(payload)
                resp = await asyncio.wait_for(ws.recv(), timeout=3)
                if "error" not in resp.lower() and len(resp) > 10:
                    results.append({"payload": payload[:80], "response": resp[:200],
                                    "potential_issue": True})
                    self.findings.append({"severity": "medium", "type": "注入 payload 被接受",
                                          "detail": f"已接受 payload: {payload[:50]}"})
            except Exception:
                continue
        await ws.close()
        return results

    async def test_authorization_bypass(self, auth_headers=None):
        """测试在无授权情况下访问管理员/特权频道。"""
        ws = await self._connect(headers=auth_headers)
        if not ws:
            return []
        channels = ["admin", "internal", "debug", "system", "logs", "metrics"]
        results = []
        for ch in channels:
            try:
                await ws.send(json.dumps({"action": "subscribe", "channel": ch}))
                resp = await asyncio.wait_for(ws.recv(), timeout=3)
                if "error" not in resp.lower() and "denied" not in resp.lower():
                    results.append({"channel": ch, "response": resp[:200]})
                    self.findings.append({"severity": "high", "type": "频道授权绕过",
                                          "detail": f"已订阅受限频道: {ch}"})
            except Exception:
                continue
        await ws.close()
        return results

    async def test_message_flood(self, count=1000, auth_headers=None):
        """通过消息泛洪测试 DoS 弹性。"""
        ws = await self._connect(headers=auth_headers)
        if not ws:
            return {"error": "连接失败"}
        start = time.time()
        sent = 0
        for i in range(count):
            try:
                await ws.send(f'{{"action":"ping","id":{i}}}')
                sent += 1
            except Exception:
                break
        elapsed = time.time() - start
        await ws.close()
        if sent == count:
            self.findings.append({"severity": "medium", "type": "无速率限制",
                                  "detail": f"{elapsed:.2f}s 内接受了 {count} 条消息"})
        return {"sent": sent, "elapsed": round(elapsed, 2), "rate_limited": sent < count}

    def check_upgrade_headers(self):
        """检查 HTTP 升级响应头部中的安全问题。"""
        if not requests:
            return {"error": "requests 不可用"}
        http_url = self.http_url or self.ws_url.replace("ws://", "http://").replace("wss://", "https://")
        try:
            resp = requests.get(http_url, headers={
                "Upgrade": "websocket", "Connection": "Upgrade",
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                "Sec-WebSocket-Version": "13",
            }, timeout=10)
            issues = []
            if "Sec-WebSocket-Accept" in resp.headers and resp.status_code == 101:
                if "strict-transport-security" not in {k.lower() for k in resp.headers}:
                    issues.append("缺少 HSTS 头部")
                if "x-frame-options" not in {k.lower() for k in resp.headers}:
                    issues.append("缺少 X-Frame-Options")
            for issue in issues:
                self.findings.append({"severity": "low", "type": "缺少安全头部",
                                      "detail": issue})
            return {"status": resp.status_code, "issues": issues}
        except requests.RequestException:
            return {"error": "连接失败"}

    async def run_all_tests(self, auth_headers=None):
        no_auth = await self.test_no_auth()
        cswsh = await self.test_cswsh()
        injection = await self.test_injection(auth_headers)
        authz = await self.test_authorization_bypass(auth_headers)
        flood = await self.test_message_flood(auth_headers=auth_headers)
        upgrade = self.check_upgrade_headers()
        return {
            "no_auth": no_auth, "cswsh": cswsh, "injection": injection,
            "authz_bypass": authz, "flood": flood, "upgrade_headers": upgrade,
        }

    def generate_report(self, auth_headers=None):
        results = asyncio.get_event_loop().run_until_complete(self.run_all_tests(auth_headers))
        report = {
            "report_date": datetime.utcnow().isoformat(),
            "target": self.ws_url,
            **results,
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "websocket_security_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 2:
        print("用法: agent.py <ws_url> [--token <bearer_token>]")
        sys.exit(1)
    ws_url = sys.argv[1]
    headers = None
    if "--token" in sys.argv:
        token = sys.argv[sys.argv.index("--token") + 1]
        headers = {"Authorization": f"Bearer {token}"}
    agent = WebSocketSecurityAgent(ws_url)
    agent.generate_report(headers)


if __name__ == "__main__":
    main()
