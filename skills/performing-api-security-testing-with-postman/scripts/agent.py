#!/usr/bin/env python3
# 仅限授权测试使用
"""使用 Newman CLI 进行 Postman API 安全测试编排代理。"""

import json
import sys
import argparse
import subprocess
import os
from datetime import datetime


def run_newman_collection(collection_path, environment_path=None, reporters=None):
    """使用 Newman CLI 执行 Postman 集合。"""
    cmd = ["newman", "run", collection_path]
    if environment_path:
        cmd.extend(["-e", environment_path])
    if reporters:
        cmd.extend(["--reporters", reporters])
    else:
        cmd.extend(["--reporters", "cli,json"])
    cmd.extend(["--reporter-json-export", "newman-results.json"])
    cmd.extend(["--timeout-request", "10000"])
    cmd.extend(["--delay-request", "100"])

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    output = {
        "exit_code": result.returncode,
        "stdout_tail": result.stdout[-2000:] if result.stdout else "",
        "stderr": result.stderr[:500] if result.stderr else "",
    }

    if os.path.exists("newman-results.json"):
        with open("newman-results.json", "r") as f:
            output["results"] = json.load(f)
    return output


def parse_newman_results(results_path):
    """解析 Newman JSON 结果以获取安全测试结果。"""
    with open(results_path, "r") as f:
        data = json.load(f)

    run_data = data.get("run", {})
    stats = run_data.get("stats", {})
    executions = run_data.get("executions", [])

    test_results = []
    for execution in executions:
        item = execution.get("item", {})
        response = execution.get("response", {})
        assertions = execution.get("assertions", [])

        for assertion in assertions:
            test_results.append({
                "request_name": item.get("name", ""),
                "test_name": assertion.get("assertion", ""),
                "passed": not assertion.get("error"),
                "status_code": response.get("code", 0),
                "response_time_ms": response.get("responseTime", 0),
                "error": assertion.get("error", {}).get("message", "") if assertion.get("error") else "",
            })

    failures = [t for t in test_results if not t["passed"]]
    return {
        "total_requests": stats.get("requests", {}).get("total", 0),
        "total_assertions": stats.get("assertions", {}).get("total", 0),
        "failed_assertions": stats.get("assertions", {}).get("failed", 0),
        "test_results": test_results,
        "failures": failures,
    }


def generate_bola_collection(base_url, endpoints, user_a_token, user_b_token):
    """生成跨两个用户上下文进行 BOLA/IDOR 测试的 Postman 集合。"""
    items = []
    for ep in endpoints:
        method = ep.get("method", "GET")
        path = ep.get("path", "")
        items.append({
            "name": f"BOLA：{method} {path}（用户 B 访问用户 A 的资源）",
            "request": {
                "method": method,
                "header": [
                    {"key": "Authorization", "value": f"Bearer {user_b_token}"},
                    {"key": "Content-Type", "value": "application/json"},
                ],
                "url": {"raw": f"{base_url}{path}", "host": [base_url], "path": path.strip("/").split("/")},
            },
            "event": [{
                "listen": "test",
                "script": {
                    "exec": [
                        "pm.test('BOLA 检查：应返回 403 或 404', function () {",
                        "    pm.expect(pm.response.code).to.be.oneOf([403, 404]);",
                        "});",
                        "pm.test('响应中无数据泄露', function () {",
                        f"    pm.expect(pm.response.text()).to.not.include('{user_a_token[:10]}');",
                        "});",
                    ],
                    "type": "text/javascript",
                },
            }],
        })

    collection = {
        "info": {
            "name": "BOLA/IDOR 安全测试",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": items,
    }
    return collection


def generate_injection_collection(base_url, endpoints):
    """生成注入测试的 Postman 集合。"""
    injection_payloads = [
        ("SQL 注入", "' OR '1'='1"),
        ("XSS", "<script>alert(1)</script>"),
        ("命令注入", "; cat /etc/passwd"),
        ("SSTI", "{{7*7}}"),
        ("路径穿越", "../../../etc/passwd"),
    ]

    items = []
    for ep in endpoints:
        path = ep.get("path", "")
        params = ep.get("params", [])
        for param in params:
            for payload_name, payload in injection_payloads:
                items.append({
                    "name": f"{payload_name}：{path}?{param}",
                    "request": {
                        "method": "GET",
                        "url": {
                            "raw": f"{base_url}{path}?{param}={payload}",
                            "host": [base_url],
                            "path": path.strip("/").split("/"),
                            "query": [{"key": param, "value": payload}],
                        },
                    },
                    "event": [{
                        "listen": "test",
                        "script": {
                            "exec": [
                                f"pm.test('{payload_name} — 无 500 错误', function () {{",
                                "    pm.expect(pm.response.code).to.not.equal(500);",
                                "});",
                                f"pm.test('{payload_name} — 无堆栈跟踪', function () {{",
                                "    pm.expect(pm.response.text()).to.not.include('Traceback');",
                                "    pm.expect(pm.response.text()).to.not.include('Exception');",
                                "});",
                            ],
                            "type": "text/javascript",
                        },
                    }],
                })

    return {
        "info": {
            "name": "注入安全测试",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": items,
    }


def run_audit(args):
    """执行 Postman API 安全测试审计。"""
    print(f"\n{'='*60}")
    print(f"  POSTMAN API 安全测试")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    report = {}

    if args.collection:
        newman = run_newman_collection(args.collection, args.environment)
        report["newman_run"] = {"exit_code": newman["exit_code"]}
        print(f"--- NEWMAN 执行 ---")
        print(f"  退出码：{newman['exit_code']}")

        if os.path.exists("newman-results.json"):
            parsed = parse_newman_results("newman-results.json")
            report["test_results"] = parsed
            print(f"\n--- 测试结果 ---")
            print(f"  总请求数：{parsed['total_requests']}")
            print(f"  总断言数：{parsed['total_assertions']}")
            print(f"  失败数：{parsed['failed_assertions']}")
            for f in parsed["failures"][:15]:
                print(f"  失败：{f['request_name']} — {f['test_name']}")
                if f["error"]:
                    print(f"        {f['error'][:80]}")

    if args.gen_bola:
        endpoints = json.loads(args.gen_bola)
        collection = generate_bola_collection(
            args.base_url or "http://localhost:8080",
            endpoints, args.token_a or "token_a", args.token_b or "token_b",
        )
        output_path = "bola-tests.postman_collection.json"
        with open(output_path, "w") as f_out:
            json.dump(collection, f_out, indent=2, ensure_ascii=False)
        report["bola_collection"] = output_path
        print(f"\n--- 已生成 BOLA 集合 ---")
        print(f"  路径：{output_path}")
        print(f"  测试数：{len(collection['item'])}")

    return report


def main():
    parser = argparse.ArgumentParser(description="Postman API 安全测试代理")
    parser.add_argument("--collection", help="要使用 Newman 运行的 Postman 集合 JSON")
    parser.add_argument("--environment", help="Postman 环境 JSON")
    parser.add_argument("--gen-bola", help="用于 BOLA 测试生成的端点 JSON 数组")
    parser.add_argument("--base-url", help="生成集合的基础 URL")
    parser.add_argument("--token-a", help="BOLA 测试的用户 A 认证令牌")
    parser.add_argument("--token-b", help="BOLA 测试的用户 B 认证令牌")
    parser.add_argument("--output", help="将报告保存到 JSON 文件")
    args = parser.parse_args()

    report = run_audit(args)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str, ensure_ascii=False)
        print(f"\n[+] 报告已保存到 {args.output}")


if __name__ == "__main__":
    main()
