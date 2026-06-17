"""规则引擎分析 — 本地风险评分（不依赖 LLM）"""
import logging
from typing import Dict, List

logger = logging.getLogger(__name__)


def rule_engine_analyze(correlation_data_list: List[Dict]) -> List[Dict]:
    analyzed = []
    for data in correlation_data_list:
        ip = data["ip"]; stats = data["stats"]
        bypass_type = data.get("bypass_type", "safeline_flagged")
        bi = stats.get("bypass_indicators", {})
        risk_score, reasons = 0, []

        successful = bi.get("successful_attacks", 0)
        if successful > 0:
            risk_score += min(successful * 25, 50)
            reasons.append(f"{successful}个攻击请求获得2xx成功响应")

        if bi.get("brute_force_suspect"): risk_score += 25; reasons.append("疑似暴力破解")
        if bi.get("scanning_detected"): risk_score += 20; reasons.append("路径扫描探测")
        if bi.get("burst_detected"): risk_score += 15; reasons.append(f"请求突发(峰值{bi.get('max_rps',0)}rps)")
        if bi.get("data_leak_suspicious"): risk_score += 20; reasons.append(f"疑似数据泄露(最大{bi.get('max_response_kb',0)}KB)")

        ma = bi.get("method_anomaly_count", 0)
        if ma > 0: risk_score += min(ma*5, 15); reasons.append(f"{ma}次HTTP方法异常")

        slow = bi.get("slow_request_count", 0)
        if slow > 0: risk_score += min(slow*3, 10); reasons.append(f"{slow}个慢请求(>10s)")

        ua = bi.get("suspicious_ua_ratio", 0)
        if ua > 0.5: risk_score += 10; reasons.append("可疑User-Agent")

        if "waf_actions" in stats and successful > 0:
            risk_score += 15; reasons.append("WAF拦截记录存在但攻击仍成功")

        if bi.get("deny_passthrough"):
            risk_score += 25
            tc = bi.get("sensitive_table_count", 0)
            if tc > 0: risk_score += min(tc*5, 15); reasons.append(f"查询{tc}张敏感表")

        risk_score = min(risk_score, 100)
        level = ("critical" if risk_score >= 80 else "high" if risk_score >= 50
                 else "medium" if risk_score >= 25 else "low")
        bypass_detected = risk_score >= 30

        target_app = stats.get("target_app", "未知应用")
        paths = stats.get("request_paths", [])
        vuln_url = paths[0] if paths else stats.get("primary_path", "未明确路径")

        suggestions = []
        if successful > 0: suggestions.append("紧急: 检查对应应用是否存在漏洞")
        if bi.get("brute_force_suspect"): suggestions.append("启用账号登录失败锁定策略")
        if bi.get("scanning_detected"): suggestions.append("限制该IP访问频率或添加黑名单")
        if bi.get("deny_passthrough"):
            suggestions.append("Safeline deny规则失效, 排查WAF部署模式(旁路/串联)")
            if bi.get("sensitive_table_count", 0) > 0: suggestions.append("紧急: 检查敏感数据是否已泄露")
        if bypass_detected: suggestions.append("在Safeline中添加/修复拦截规则")
        if not suggestions: suggestions.append("持续监控该IP行为")

        analyzed.append({
            "ip": ip, "stats": stats,
            "analysis": {
                "risk_level": level, "risk_score": risk_score,
                "bypass_detected": bypass_detected,
                "target_app": target_app, "vulnerable_url": vuln_url,
                "bypass_summary": f"规则评分{risk_score}分, {'WAF绕过确认' if bypass_detected else '疑似威胁'} ({'; '.join(reasons[:3])})",
                "analysis_detail": f"绕过类型: {bypass_type} | 风险原因: {'; '.join(reasons)}",
                "vulnerability": _classify(bi, stats),
                "judgment_basis": reasons,
                "suggestions": suggestions,
            },
            "raw_attack_logs": data.get("attack_logs", []),
            "raw_nginx_logs": data.get("nginx_logs", []),
        })
    analyzed.sort(key=lambda x: x["analysis"]["risk_score"], reverse=True)
    return analyzed


def _classify(bi: dict, stats: dict) -> str:
    atypes = " ".join(stats.get("unique_attack_types", [])).lower()
    if bi.get("deny_passthrough"):
        if any(t in atypes for t in ["jeecg", "querytable", "nacos", "config"]):
            return "JeecgBoot/Nacos配置窃取 + WAF deny穿透"
        return "WAF deny拦截失效导致攻击穿透"
    if "jeecgboot" in atypes or "querytable" in atypes: return "JeecgBoot任意表查询漏洞"
    if "nacos" in atypes: return "Nacos配置信息泄露"
    if "sql" in atypes: return "SQL注入攻击绕过WAF"
    if "rce" in atypes or "command" in atypes: return "远程命令执行"
    return "WAF规则绕过/漏检"
