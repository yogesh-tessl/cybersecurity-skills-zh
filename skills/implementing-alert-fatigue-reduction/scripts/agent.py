#!/usr/bin/env python3
"""SOC 运营告警疲劳减少 Agent，使用 Splunk SDK。"""

import json
import sys
import argparse
from datetime import datetime, timedelta
from collections import defaultdict

try:
    import splunklib.client as splunk_client
    import splunklib.results as splunk_results
except ImportError:
    print("请安装 splunk-sdk：pip install splunk-sdk")
    sys.exit(1)


def connect_splunk(host, port, username, password):
    """连接到 Splunk 实例。"""
    return splunk_client.connect(host=host, port=port,
                                username=username, password=password)


def get_alert_quality_metrics(service, days=90):
    """查询告警处置数据以衡量告警质量。"""
    query = f"""search index=notable earliest=-{days}d
    | stats count AS total_alerts,
        sum(eval(if(status_label="Resolved - True Positive", 1, 0))) AS tp,
        sum(eval(if(status_label="Resolved - False Positive", 1, 0))) AS fp,
        sum(eval(if(status_label="Resolved - Benign", 1, 0))) AS benign,
        sum(eval(if(status_label="New" OR status_label="In Progress", 1, 0))) AS unresolved
      by rule_name
    | eval fp_rate = round(fp / total_alerts * 100, 1)
    | eval tp_rate = round(tp / total_alerts * 100, 1)
    | eval snr = round(tp / (fp + 0.01), 2)
    | sort - total_alerts"""
    job = service.jobs.create(query)
    while not job.is_done():
        pass
    return [row for row in splunk_results.JSONResultsReader(job.results(output_mode="json"))]


def identify_noisy_rules(metrics, fp_threshold=70, volume_threshold=500):
    """识别超过误报率或告警量阈值的规则。"""
    noisy = []
    for rule in metrics:
        fp_rate = float(rule.get("fp_rate", 0))
        total = int(rule.get("total_alerts", 0))
        if fp_rate > fp_threshold or total > volume_threshold:
            noisy.append({
                "rule_name": rule.get("rule_name", "unknown"),
                "total_alerts": total,
                "fp_rate": fp_rate,
                "tp_rate": float(rule.get("tp_rate", 0)),
                "signal_to_noise": float(rule.get("snr", 0)),
                "recommendation": "调优" if fp_rate > fp_threshold else "合并"
            })
    return sorted(noisy, key=lambda x: -x["fp_rate"])


def calculate_analyst_capacity(service, num_analysts=6, days=30):
    """计算每位分析师每班的告警量。"""
    query = f"""search index=notable earliest=-{days}d
    | bin _time span=1d
    | stats count AS daily_alerts by _time
    | stats avg(daily_alerts) AS avg_daily, max(daily_alerts) AS peak_daily"""
    job = service.jobs.create(query)
    while not job.is_done():
        pass
    results = [r for r in splunk_results.JSONResultsReader(job.results(output_mode="json"))]
    if results:
        avg_daily = float(results[0].get("avg_daily", 0))
        peak_daily = float(results[0].get("peak_daily", 0))
        per_analyst = round(avg_daily / num_analysts)
        status = "严重" if per_analyst > 100 else "警告" if per_analyst > 50 else "健康"
        return {"avg_daily": avg_daily, "peak_daily": peak_daily,
                "per_analyst": per_analyst, "status": status}
    return None


def generate_rba_conversion_plan(noisy_rules):
    """生成将阈值告警转换为基于风险告警的方案。"""
    plan = []
    for rule in noisy_rules[:15]:
        plan.append({
            "rule_name": rule["rule_name"],
            "current_fp_rate": rule["fp_rate"],
            "action": "转换为风险贡献",
            "risk_score_suggestion": 10 if rule["fp_rate"] > 90 else 20 if rule["fp_rate"] > 70 else 30,
            "estimated_alert_reduction": f"每周期减少 {int(rule['total_alerts'] * rule['fp_rate'] / 100)} 条告警",
        })
    return plan


def generate_tuning_recommendations(noisy_rules):
    """为噪声规则生成调优建议。"""
    recommendations = []
    for rule in noisy_rules:
        rec = {"rule_name": rule["rule_name"], "fp_rate": rule["fp_rate"], "actions": []}
        if rule["fp_rate"] > 90:
            rec["actions"].append("禁用规则并替换为风险贡献")
            rec["actions"].append("调查主要误报来源作为白名单候选")
        elif rule["fp_rate"] > 70:
            rec["actions"].append("为已知合法来源添加排除列表")
            rec["actions"].append("通过额外过滤条件缩小检测范围")
        else:
            rec["actions"].append("与相关规则审查并合并")
        recommendations.append(rec)
    return recommendations


def build_fatigue_report(service, num_analysts=6):
    """构建综合告警疲劳减少报告。"""
    print(f"\n{'='*60}")
    print(f"  告警疲劳减少分析")
    print(f"  生成时间：{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    metrics = get_alert_quality_metrics(service)
    noisy = identify_noisy_rules(metrics)
    capacity = calculate_analyst_capacity(service, num_analysts)

    if capacity:
        print(f"--- 分析师容量 ---")
        print(f"  日均告警量：      {capacity['avg_daily']:.0f}")
        print(f"  峰值日均告警量：  {capacity['peak_daily']:.0f}")
        print(f"  每班每位分析师：  {capacity['per_analyst']} 条")
        print(f"  状态：            {capacity['status']}\n")

    print(f"--- 噪声最大的规则（已识别 {len(noisy)} 条）---")
    for r in noisy[:10]:
        print(f"  [{r['recommendation']}] {r['rule_name']}")
        print(f"    告警量：{r['total_alerts']}  误报率：{r['fp_rate']}%  信噪比：{r['signal_to_noise']}")

    rba_plan = generate_rba_conversion_plan(noisy)
    print(f"\n--- RBA 转换方案（{len(rba_plan)} 条规则）---")
    for p in rba_plan:
        print(f"  {p['rule_name']}：风险分数={p['risk_score_suggestion']}，"
              f"减少量={p['estimated_alert_reduction']}")

    tuning = generate_tuning_recommendations(noisy)
    print(f"\n--- 调优建议 ---")
    for t in tuning[:5]:
        print(f"  {t['rule_name']}（误报率：{t['fp_rate']}%）：")
        for a in t["actions"]:
            print(f"    -> {a}")

    print(f"\n{'='*60}\n")
    return {"metrics": metrics, "noisy_rules": noisy, "rba_plan": rba_plan, "tuning": tuning}


def main():
    parser = argparse.ArgumentParser(description="告警疲劳减少 Agent")
    parser.add_argument("--host", default="localhost", help="Splunk 主机")
    parser.add_argument("--port", type=int, default=8089, help="Splunk 管理端口")
    parser.add_argument("--username", default="admin", help="Splunk 用户名")
    parser.add_argument("--password", required=True, help="Splunk 密码")
    parser.add_argument("--analysts", type=int, default=6, help="每班 SOC 分析师人数")
    parser.add_argument("--output", help="将报告 JSON 保存到文件")
    args = parser.parse_args()

    service = connect_splunk(args.host, args.port, args.username, args.password)
    report = build_fatigue_report(service, args.analysts)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
