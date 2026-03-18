#!/usr/bin/env python3
"""Docker Bench 安全评估运行器与结果解析器。"""

import subprocess
import json
import sys
import re

def run_docker_bench():
    """运行 Docker Bench Security 并解析结果。"""
    cmd = [
        "docker", "run", "--rm", "--net", "host", "--pid", "host",
        "--userns", "host", "--cap-add", "audit_control",
        "-v", "/etc:/etc:ro", "-v", "/var/lib:/var/lib:ro",
        "-v", "/var/run/docker.sock:/var/run/docker.sock:ro",
        "docker/docker-bench-security"
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        output = result.stdout + result.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        print(f"[!] 运行 Docker Bench 失败: {e}")
        sys.exit(1)

    results = {"PASS": [], "FAIL": [], "WARN": [], "INFO": []}
    for line in output.split("\n"):
        for status in ["PASS", "FAIL", "WARN", "INFO"]:
            if f"[{status}]" in line:
                check = line.strip()
                results[status].append(check)
                break

    print(f"\n{'='*60}")
    print("DOCKER BENCH 安全检测结果")
    print(f"{'='*60}")
    print(f"通过: {len(results['PASS'])}")
    print(f"失败: {len(results['FAIL'])}")
    print(f"警告: {len(results['WARN'])}")
    print(f"信息: {len(results['INFO'])}")

    total = len(results['PASS']) + len(results['FAIL'])
    if total > 0:
        score = (len(results['PASS']) / total) * 100
        print(f"得分: {score:.1f}%")

    if results["FAIL"]:
        print(f"\n失败检查项:")
        for f in results["FAIL"]:
            print(f"  {f}")

    with open("docker_bench_results.json", "w") as fh:
        json.dump(results, fh, indent=2)
    print(f"\n[*] 结果已保存至 docker_bench_results.json")

if __name__ == "__main__":
    run_docker_bench()
