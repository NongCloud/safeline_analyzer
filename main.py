#!/usr/bin/env python3
"""
安全日志分析工具 v1.0 — Safeline WAF 安全分析

v1.0: 初始版本，完整功能
  - 飞书报告完全动态，基于分析结果自动生成，不硬编码任何 URL/IP/漏洞
  - 消息发送模块抽离到 output/notification.py
"""

import sys, os, logging
from datetime import datetime, timezone, timedelta

if __name__ == "__main__" and __package__ is None:
    _pkg_dir = os.path.dirname(os.path.abspath(__file__))
    _parent = os.path.dirname(_pkg_dir)
    if _parent not in sys.path: sys.path.insert(0, _parent)
    from safeline_analyzer.config import load_config
    from safeline_analyzer.data.utils import get_time_range
    from safeline_analyzer.data.es_client import get_es_client
    from safeline_analyzer.core.detectors import (query_safeline_attacks, fetch_nginx_logs_bulk,
                                                  build_correlation_data, detect_nginx_bypass_ips,
                                                  detect_deny_passthrough, detect_pure_bypass,
                                                  group_by_application, _is_public_ip)
    from safeline_analyzer.core.analyzer import rule_engine_analyze
    from safeline_analyzer.ai.analyzer import analyze_correlation
    from safeline_analyzer.output.output import print_report, export_pdf
    from safeline_analyzer.output.notification import send_report
else:
    from .config import load_config
    from .data.utils import get_time_range
    from .data.es_client import get_es_client
    from .core.detectors import (query_safeline_attacks, fetch_nginx_logs_bulk,
                                 build_correlation_data, detect_nginx_bypass_ips,
                                 detect_deny_passthrough, detect_pure_bypass,
                                 group_by_application, _is_public_ip)
    from .core.analyzer import rule_engine_analyze
    from .ai.analyzer import analyze_correlation
    from .output.output import print_report, export_pdf
    from .output.notification import send_report


def _normalize_for_ai(item: dict) -> dict:
    """将 correlation/passthrough/bypass 数据统一为 AI 分析器需要的格式"""
    stats = item.get("stats", {})
    return {
        "ip": item.get("ip", ""),
        "stats": {
            "target_app": stats.get("target_app", item.get("target_app", "")),
            "primary_path": stats.get("primary_path", item.get("vulnerable_url", "")),
            "attack_count": stats.get("attack_count", 0),
            "unique_attack_types": stats.get("unique_attack_types", item.get("attack_types", [])),
            "risk_levels": stats.get("risk_levels", [item.get("risk_level", "high")]),
            "waf_actions": stats.get("waf_actions", [item.get("bypass_type", "")]),
            "domains_safeline": stats.get("domains_safeline", []),
            "nginx_count": stats.get("nginx_count", 0),
        },
        "nginx_logs": item.get("nginx_logs", []),
        "attack_logs": item.get("attack_logs", []),
    }


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s",
                    datefmt="%Y-%m-%d %H:%M:%S")
logger = logging.getLogger("v1.0")

_beijing_tz = timezone(timedelta(hours=8))

def _to_beijing(dt):
    """将 datetime 转换为北京时间显示"""
    if dt.tzinfo is not None:
        return dt.astimezone(_beijing_tz)
    else:
        return dt.replace(tzinfo=timezone.utc).astimezone(_beijing_tz)


def main():
    cfg = load_config()
    try:
        start_time, end_time = get_time_range(cfg["START_TIME"], cfg["END_TIME"])
        mode_str = "规则引擎" if cfg.get("NO_AI") else "AI"
        public_only = cfg.get("PUBLIC_ONLY", False)
        beijing_start = _to_beijing(start_time)
        beijing_end = _to_beijing(end_time)

        logger.info(f"=== Safeline WAF 安全分析 v1.0 ===")
        logger.info(f"时间: {beijing_start.strftime('%Y-%m-%d %H:%M')} ~ {beijing_end.strftime('%Y-%m-%d %H:%M')} (北京时间) | 模式: {mode_str} | "
                    f"deny: {'全量' if cfg['MAX_DENY_IPS']==0 else str(cfg['MAX_DENY_IPS'])+'个'} | "
                    f"PDF: {'是' if cfg['EXPORT_PDF'] else '否'} | "
                    f"公网: {'是' if public_only else '否'}")

        es = get_es_client(cfg)

        # 1. Safeline 攻击 IP（有 deny/drop 等动作的）
        attack_by_ip = query_safeline_attacks(es, cfg, start_time, end_time)
        if not attack_by_ip:
            logger.info("无攻击日志"); return

        attack_ips = set(attack_by_ip.keys())

        # 过滤内网IP
        if public_only:
            filtered = {ip: data for ip, data in attack_by_ip.items() if _is_public_ip(ip)}
            removed = len(attack_by_ip) - len(filtered)
            attack_by_ip = filtered
            attack_ips = set(attack_by_ip.keys())
            logger.info(f"[IP过滤] 排除内网IP {removed}个, 保留公网IP {len(attack_ips)}个")

        logger.info(f"Safeline: {len(attack_ips)}个攻击IP")

        # 2. Nginx 日志 — 查询所有攻击IP的完整访问记录
        nginx_by_ip = fetch_nginx_logs_bulk(es, cfg, start_time, end_time, attack_ips)
        logger.info(f"[Nginx] 命中 {len(nginx_by_ip)} 个攻击IP")

        # 3. 关联分析
        correlation = build_correlation_data(attack_by_ip, nginx_by_ip)

        # 4. 反向检测 — Nginx中有攻击但Safeline无记录的IP（纯绕过候选）
        bypass_data = detect_nginx_bypass_ips(nginx_by_ip, attack_ips)

        # 5. 纯绕过检测 — 进一步分析Nginx中纯绕过IP的攻击详情
        pure_bypass = detect_pure_bypass(nginx_by_ip, attack_ips)
        logger.info(f"[纯绕过] {len(pure_bypass)}个纯绕过IP")

        # 6. deny穿透
        passthrough = detect_deny_passthrough(es, cfg, attack_by_ip, nginx_by_ip, start_time, end_time)

        # 7. 规则引擎分析
        all_targets = correlation + bypass_data + passthrough
        analyzed = rule_engine_analyze(all_targets)
        logger.info(f"分析完成: {len(analyzed)}个结果")

        # 7.5 AI 深度分析 (对所有攻击数据进行分析)
        ai_enhanced_count = 0
        if not cfg.get("NO_AI"):
            ai_targets = []
            for c in correlation:
                target = _normalize_for_ai(c)
                target["ai_source"] = "correlation"
                ai_targets.append(target)
            for pt in passthrough:
                target = _normalize_for_ai(pt)
                target["ai_source"] = "passthrough"
                ai_targets.append(target)
            for b in bypass_data + pure_bypass:
                target = _normalize_for_ai(b)
                target["ai_source"] = "bypass"
                ai_targets.append(target)
            logger.info(f"[AI] 开始深度分析 {len(ai_targets)} 条数据 (correlation={len(correlation)}, passthrough={len(passthrough)}, bypass={len(bypass_data)+len(pure_bypass)})...")
            ai_results = analyze_correlation(ai_targets, cfg)
            for item in ai_results:
                ip = item.get("ip", "")
                ai_info = item.get("ai_analysis", {})
                if ai_info.get("ai_applied") and ai_info.get("risk_level"):
                    src = item.get("ai_source", "")
                    if src == "correlation":
                        for a in analyzed:
                            if a["ip"] == ip and a.get("analysis", {}).get("target_app") == item.get("stats", {}).get("target_app"):
                                # 将 AI 结果写入 ai_analysis 嵌套结构，供 print_report 读取
                                if "ai_analysis" not in a["analysis"]:
                                    a["analysis"]["ai_analysis"] = {}
                                ai_analysis = a["analysis"]["ai_analysis"]
                                ai_analysis["ai_applied"] = True
                                ai_analysis["risk_level"] = ai_info["risk_level"]
                                ai_analysis["risk_assessment"] = ai_info.get("risk_assessment", "")
                                ai_analysis["suggestions"] = ai_info.get("suggestions", [])
                                ai_analysis["ai_confidence"] = "高"
                                ai_analysis["ai_source"] = src
                                ai_enhanced_count += 1
                                break
                    elif src == "passthrough":
                        # 注入到 analyzed（供规则引擎结果读取）
                        for a in analyzed:
                            if a["ip"] == ip and a.get("analysis", {}).get("target_app") == item.get("stats", {}).get("target_app"):
                                if "ai_analysis" not in a["analysis"]:
                                    a["analysis"]["ai_analysis"] = {}
                                ai_analysis = a["analysis"]["ai_analysis"]
                                ai_analysis["ai_applied"] = True
                                ai_analysis["risk_level"] = ai_info["risk_level"]
                                ai_analysis["risk_assessment"] = ai_info.get("risk_assessment", "")
                                ai_analysis["suggestions"] = ai_info.get("suggestions", [])
                                ai_analysis["ai_confidence"] = "高"
                                ai_analysis["ai_source"] = src
                                a["analysis"]["bypass_detected"] = True
                                ai_enhanced_count += 1
                                break
                        # 也注入到 passthrough 本身（print_report 遍历 passthrough 时依赖它）
                        for pt in passthrough:
                            if pt["ip"] == ip and pt.get("stats", {}).get("target_app") == item.get("stats", {}).get("target_app"):
                                if "ai_analysis" not in pt:
                                    pt["ai_analysis"] = {}
                                pt["ai_analysis"]["ai_applied"] = True
                                pt["ai_analysis"]["risk_level"] = ai_info["risk_level"]
                                pt["ai_analysis"]["risk_assessment"] = ai_info.get("risk_assessment", "")
                                pt["ai_analysis"]["suggestions"] = ai_info.get("suggestions", [])
                                pt["ai_analysis"]["ai_confidence"] = "高"
                                pt["ai_analysis"]["ai_source"] = src
                                ai_enhanced_count += 1
                                break
                    elif src in ("bypass", "pure_bypass"):
                        # bypass/pure_bypass 数据不写入 analyzed，而是注入到对应的 bypass_data/pure_bypass 列表中
                        is_pure = (src == "pure_bypass")
                        target_list = pure_bypass if is_pure else bypass_data
                        for item_in_list in target_list:
                            if item_in_list["ip"] == ip:
                                # 将 AI 结果注入到 bypass 条目中
                                if "ai_analysis" not in item_in_list:
                                    item_in_list["ai_analysis"] = {}
                                item_in_list["ai_analysis"]["ai_applied"] = True
                                item_in_list["ai_analysis"]["risk_level"] = ai_info["risk_level"]
                                item_in_list["ai_analysis"]["risk_assessment"] = ai_info.get("risk_assessment", "")
                                item_in_list["ai_analysis"]["suggestions"] = ai_info.get("suggestions", [])
                                item_in_list["ai_analysis"]["ai_confidence"] = "高"
                                item_in_list["ai_analysis"]["ai_source"] = src
                                ai_enhanced_count += 1
                                break
            logger.info(f"[AI] 增强完成: {ai_enhanced_count} 条结果已用 AI 分析优化")
        else:
            logger.info("[AI] 跳过: 未启用 AI 模式")

        # 8. 按应用分组
        app_groups = group_by_application(correlation, bypass_data, passthrough)
        
        # 也加入纯绕过
        for pb in pure_bypass:
            app_groups.setdefault(pb["stats"]["target_app"], []).append(pb)
        
        logger.info(f"[分组] {len(app_groups)}个应用")
        
        # 计算 WAF 拦截统计
        deny_count = 0
        for ip, adata in attack_by_ip.items():
            if isinstance(adata, dict):
                deny_count += adata.get("safeline_count", 0)
            else:
                deny_count += len(adata)
        
        # success_2xx 只统计实际穿透的攻击请求（passthrough 中的 2xx），
        # 不包括攻击 IP 的正常业务访问（CSS/JS/正常 API 等也返回 2xx，不应计入）
        success_2xx = 0
        for item in passthrough:
            success_2xx += item.get("nginx_success_2xx", 0)
        
        # 额外统计 bypass_data 中成功穿透的攻击请求
        for item in bypass_data:
            indicators = item.get("stats", {}).get("bypass_indicators", {})
            success_2xx += indicators.get("successful_attacks", 0)
        
        # 额外统计 pure_bypass 中成功穿透的攻击请求
        for item in pure_bypass:
            success_2xx += item.get("stats", {}).get("successful_attacks", 0)
        
        if (deny_count + success_2xx) > 0:
            success_rate = round(deny_count / (deny_count + success_2xx) * 100, 1)
        else:
            success_rate = 0
        
        waf_stats = {
            "deny_count": deny_count,
            "success_2xx": success_2xx,
            "total": deny_count + success_2xx,
            "success_rate": success_rate,
            "denied": deny_count,
            "blocked_by_waf": deny_count,
            "bypassed": success_2xx,
            "all_requests": deny_count + success_2xx,
        }
        logger.info(f"[WAF统计] deny={deny_count}, 攻击成功={success_2xx}, 成功率={success_rate}%, 总攻击请求={deny_count + success_2xx}")

        # 9. WAF 联动封禁（AI分析后执行）
        from waf.block import waf_block
        waf_result = waf_block(analyzed, cfg)
        if waf_result.get("blocked", 0) > 0:
            logger.info(f"[WAF封禁] 已将 {waf_result['blocked']} 个高危IP加入黑名单")
        elif waf_result.get("failed", 0) > 0:
            logger.warning(f"[WAF封禁] {waf_result.get('error', '未知错误')}")

        # 10. 详细输出
        unique = print_report(analyzed, passthrough, bypass_data, pure_bypass, start_time, end_time, app_groups)
        
        # 11. 发送报告（使用通知模块）
        if unique:
            if ai_enhanced_count > 0 and not cfg.get("NO_AI"):
                logger.info(f"[通知] 使用 AI 模板发送报告 ({ai_enhanced_count}条AI增强)")
                send_report(unique, passthrough, bypass_data, pure_bypass, analyzed, start_time, end_time, cfg, waf_stats, template="ai", waf_result=waf_result)
            else:
                logger.info("[通知] 使用默认模板发送报告")
                send_report(unique, passthrough, bypass_data, pure_bypass, analyzed, start_time, end_time, cfg, waf_stats, template="default", waf_result=waf_result)

        # 12. PDF 导出
        if cfg["EXPORT_PDF"]:
            result = export_pdf(analyzed, passthrough, bypass_data, start_time, end_time, mode_str, cfg["PDF_OUTPUT"], cfg)
            logger.info(f"PDF: {result}")

        logger.info("=== 完成 ===")
    except Exception as e:
        logger.error(f"异常: {e}", exc_info=True)


if __name__ == "__main__":
    main()
