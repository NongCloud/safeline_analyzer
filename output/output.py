"""控制台输出 + PDF 导出"""
import os, logging
from datetime import datetime, timezone, timedelta

try:
    from ..core.patterns import classify_vulnerability
except ImportError:
    from core.patterns import classify_vulnerability

from collections import defaultdict, Counter
from typing import Dict, List, Tuple

logger = logging.getLogger(__name__)

_beijing_tz = timezone(timedelta(hours=8))

def _to_beijing(dt):
    """将 datetime 转换为北京时间显示"""
    if dt.tzinfo is not None:
        return dt.astimezone(_beijing_tz)
    else:
        return dt.replace(tzinfo=timezone.utc).astimezone(_beijing_tz)


def print_report(analyzed: List[Dict], passthrough: List[Dict],
                 bypass_data: List[Dict], pure_bypass: List[Dict],
                 start_time: datetime, end_time: datetime,
                 app_groups: Dict[str, List] = None):
    """v1.0: 按应用分组详细展示，包含完整攻击细节 + IP 地理信息 + AI 评估"""
    
    # 收集所有 IP 的地理信息（从 correlation/bypass/passthrough 条目中）
    ip_geo_map = {}
    for item in analyzed:
        geo = item.get("geo", item.get("analysis", {}).get("geo", {}))
        if geo and geo.get("country_name"):
            ip_geo_map[item["ip"]] = _format_geo(geo)
    for item in passthrough:
        geo = item.get("geo", {})
        if geo and geo.get("country_name"):
            ip_geo_map[item["ip"]] = _format_geo(geo)
    for item in bypass_data:
        geo = item.get("geo", {})
        if geo and geo.get("country_name"):
            ip_geo_map[item["ip"]] = _format_geo(geo)
    for item in pure_bypass:
        geo = item.get("geo", {})
        if geo and geo.get("country_name"):
            ip_geo_map[item["ip"]] = _format_geo(geo)
    
    # 收集所有异常事件
    anomalies = []
    
    # 规则引擎结果
    for r in analyzed:
        a = r.get("analysis", {})
        ip = r["ip"]
        geo = ip_geo_map.get(ip, {})
        # 规则引擎结果 — 如果有 AI 分析结果，以 AI 评估为准
        ai_info = r.get("analysis", {}).get("ai_analysis", {})
        if ai_info.get("ai_applied") and ai_info.get("risk_level"):
            ai_risk = ai_info["risk_level"]
            # AI 判定 low → 跳过
            if ai_risk == "low":
                continue
            # AI 判定为 medium/high/critical，加入 anomalies 由 _filter_out_report_items 二次过滤
            anom = _make_anomaly("AI分析", r, ai_info, geo)
            anom["ai_assessment"] = ai_info.get("risk_assessment", "")
            anom["ai_suggestions"] = ai_info.get("suggestions", [])
            anomalies.append(anom)
        elif a.get("risk_level") in ("critical", "high") and a.get("bypass_detected"):
            anom = _make_anomaly("规则引擎", r, a, geo)
            anomalies.append(anom)
    
    # deny穿透事件 — 按 deny_passthrough 结果逐条汇总报告
    for item in passthrough:
        types = item.get("attack_types", [])
        vuln = classify_vulnerability(types, item.get("vulnerable_url", ""))
        geo = ip_geo_map.get(item["ip"], {})
        # 检查是否有 AI 分析结果
        ai_info = item.get("ai_analysis", {})
        ai_applied = ai_info.get("ai_applied", False)
        if ai_applied and ai_info.get("risk_level"):
            ai_risk = ai_info["risk_level"]
            # AI 判定 low → 跳过，不加入 anomalies
            if ai_risk == "low":
                continue
            src = "AI分析"
            risk = ai_risk
            anom = {
                "src": src, "ip": item["ip"],
                "risk": risk,
                "score": item.get("risk_score", 0),
                "app": item.get("target_app", "未知"),
                "url": item.get("vulnerable_url", ""),
                "full_url": item.get("vulnerable_url", ""),
                "method": "",
                "atypes": types,
                "vuln": vuln,
                "basis": ai_info.get("risk_assessment", ""),
                "sugg": ai_info.get("suggestions", []),
                "ts": "",
                "status": "2xx",
                "bytes": item.get("nginx_total", 0),
                "domain": item.get("target_app", ""),
                "ai_assessment": ai_info.get("risk_assessment", ""),
                "ai_suggestions": ai_info.get("suggestions", []),
                **geo,
            }
        else:
            # 没有 AI 分析结果，跳过（不硬编码为 high）
            continue
    
    # 反向检测/纯绕过
    for item in bypass_data:
        if item.get("stats", {}).get("bypass_indicators", {}).get("successful_attacks", 0) > 0:
            indicators = item["stats"]["bypass_indicators"]
            geo = ip_geo_map.get(item["ip"], {})
            # 检查是否有 AI 分析结果
            ai_info = item.get("ai_analysis", {})
            ai_applied = ai_info.get("ai_applied", False)
            if ai_applied and ai_info.get("risk_level"):
                ai_risk = ai_info["risk_level"]
                # AI 判定 low → 跳过
                if ai_risk == "low":
                    continue
                anom = {
                    "src": "AI分析",
                    "ip": item["ip"],
                    "risk": ai_risk,
                    "score": indicators["successful_attacks"] * 2,
                    "app": item.get("target_app", "未知"),
                    "url": item.get("primary_path", ""),
                    "full_url": "", "method": "",
                    "atypes": item["stats"].get("unique_attack_types", []),
                    "vuln": classify_vulnerability(item["stats"].get("unique_attack_types", []), ""),
                    "basis": ai_info.get("risk_assessment", ""),
                    "sugg": ai_info.get("suggestions", []),
                    "ts": "", "status": "", "bytes": indicators.get("max_response_kb", 0) * 1024,
                    "domain": "",
                    "ai_assessment": ai_info.get("risk_assessment", ""),
                    "ai_suggestions": ai_info.get("suggestions", []),
                    **geo,
                }
            else:
                # 没有 AI 分析结果，跳过
                continue
    
    # 纯绕过事件（带URL详情）
    for item in pure_bypass:
        stats = item["stats"]
        url_details = item.get("url_details", {})
        geo = ip_geo_map.get(item["ip"], {})
        # 检查是否有 AI 分析结果
        ai_info = item.get("ai_analysis", {})
        ai_applied = ai_info.get("ai_applied", False)
        if ai_applied and ai_info.get("risk_level"):
            ai_risk = ai_info["risk_level"]
            # AI 判定 low → 跳过
            if ai_risk == "low":
                continue
            reasons = [ai_info.get("risk_assessment", "")]
            anom = {
                "src": "AI分析",
                "ip": item["ip"],
                "risk": ai_risk,
                "score": stats.get("successful_attacks", 0) * 3 + 50,
                "app": stats["target_app"],
                "url": stats.get("unique_urls", 0),
                "full_url": f"共{stats.get('unique_urls', 0)}个不同URL",
                "method": "", "atypes": stats.get("unique_attack_types", []),
                "vuln": classify_vulnerability(stats.get("unique_attack_types", []), ""),
                "basis": reasons,
                "sugg": ai_info.get("suggestions", []),
                "ts": "", "status": "",
                "bytes": stats.get("max_response_kb", 0) * 1024,
                "domain": "",
                "url_details": url_details,
                "ai_assessment": ai_info.get("risk_assessment", ""),
                "ai_suggestions": ai_info.get("suggestions", []),
                **geo,
            }
        else:
            # 没有 AI 分析结果，跳过
            continue
    
    # 去重
    seen = set()
    unique = []
    for a in anomalies:
        k = (a["ip"], a.get("url", ""), a.get("vuln", ""), a.get("src", ""))
        if k not in seen:
            seen.add(k)
            unique.append(a)
    
    # 过滤低威胁和误报项
    report_items, filtered_items = _filter_out_report_items(unique)
    total_filtered = len(filtered_items)
    
    if not report_items:
        logger.info(f"\n{'='*70}\n  ✅ {_to_beijing(start_time).strftime('%Y-%m-%d %H:%M')} ~ {_to_beijing(end_time).strftime('%Y-%m-%d %H:%M')}\n  未检测到需要报告的真实威胁（全部为误报或低危）\n  共过滤 {total_filtered} 条低危/误报\n{'='*70}")
        return unique
    
    # 始终从 report_items 重建 app_groups，确保字段完整
    app_groups = defaultdict(list)
    for a in report_items:
        app_groups[a["app"]].append(a)
    
    total_critical = sum(1 for a in report_items if a.get("risk") == "critical")
    total_high = sum(1 for a in report_items if a.get("risk") == "high")
    
    logger.info(f"\n{'='*70}")
    logger.info(f"  🚨 {len(report_items)}个真实威胁（原始{len(unique)}个，过滤{total_filtered}条低危/误报）| 🔴严重:{total_critical} 🟠高危:{total_high}")
    logger.info(f"  deny穿透IP={len(passthrough)} | 绕过IP={len(bypass_data)} | 纯绕过={len(pure_bypass)} | 入侵应用={len(app_groups)}")
    logger.info(f"{'='*70}")
    
    # 按应用详细展示
    for app, recs in sorted(app_groups.items(), key=lambda x: -len(x[1])):
        app_critical = sum(1 for r in recs if r.get("risk") == "critical")
        app_high = sum(1 for r in recs if r.get("risk") == "high")
        app_ips = list(set(r["ip"] for r in recs))
        
        # 收集所有URL
        all_urls = []
        for r in recs:
            if r.get("full_url"):
                url = r["full_url"][:100]
                if url not in all_urls:
                    all_urls.append(url)
            elif r.get("url"):
                u = r["url"][:100]
                if u and u not in all_urls:
                    all_urls.append(u)
        
        all_types = list(set(t for r in recs for t in r.get("atypes", [])))
        
        logger.info(f"\n{'─'*70}")
        logger.info(f"📌 【{app}】 {len(recs)}个异常 | 🔴{app_critical} 🟠{app_high}")
        logger.info(f"   攻击IP ({len(app_ips)}): {', '.join(app_ips[:15])}")
        if all_urls:
            logger.info(f"   目标URL ({len(all_urls)}):")
            for u in all_urls[:20]:
                logger.info(f"      {u}")
        if all_types:
            logger.info(f"   攻击类型: {', '.join(all_types[:10])}")
        logger.info(f"{'─'*70}")
        
        for i, r in enumerate(recs, 1):
            em = "🔴" if r.get("risk") == "critical" else "🟠"
            logger.info(f"\n  {em} #{i}: {r.get('vuln', '?')}")
            logger.info(f"      攻击IP: {r['ip']}")
            logger.info(f"      目标URL: {r.get('url', 'N/A')}")
            if r.get("full_url") and r["full_url"] != r.get("url", ""):
                logger.info(f"      完整请求: {r['full_url'][:200]}")
            logger.info(f"      攻击类型: {', '.join(r.get('atypes', ['HTTP请求']))}")
            logger.info(f"      响应: {r.get('status', 'N/A')} | 大小: {r.get('bytes', 0)}字节")
            if r.get("ts"):
                logger.info(f"      时间: {r['ts']}")
            if r.get("basis"):
                logger.info(f"      判断依据:")
                for b in r["basis"]:
                    logger.info(f"        • {b}")
            if r.get("sugg"):
                logger.info(f"      建议:")
                for s in r["sugg"]:
                    logger.info(f"        • {s}")
            # 纯绕过的URL详情
            if r.get("url_details"):
                logger.info(f"      URL访问详情:")
                for url, info in sorted(r["url_details"].items(), key=lambda x: -x[1]["count"])[:15]:
                    logger.info(f"        {url}: {info['count']}次, 最大响应{info['max_bytes']/1024:.1f}KB")
    
    # 汇总
    logger.info(f"\n{'='*70}")
    logger.info("【异常事件汇总（真实威胁）】")
    for i, a in enumerate(sorted(report_items, key=lambda x: -x.get("score", 0))[:30], 1):
        em = "🔴" if a.get("risk") == "critical" else "🟠"
        url = a.get("url", "N/A")
        if isinstance(url, str) and len(url) > 60:
            url = url[:60] + "..."
        logger.info(f"  {em} {i}. [{a['app']}] {url} | IP:{a['ip']} | {a.get('vuln', '?')}")
    logger.info(f"{'='*70}")
    
    return unique


def _format_geo(geo: Dict) -> Dict:
    """格式化 geo 信息为扁平字段，供 anomaly 使用"""
    if not geo or not isinstance(geo, dict):
        return {"geo_country": "未知", "geo_region": "", "geo_city": "", "geo_display": "未知"}
    # 支持嵌套 geoip.geo 或扁平 country_name
    # geoip 格式: {"geoip": {"geo": {"country_name": "China", ...}}}
    # 扁平格式: {"country_name": "China", "region_name": "", "city_name": ""}
    g = geo.get("geo", {}) if isinstance(geo.get("geo"), dict) else {}
    if not g:
        g = geo.get("geoip", {}).get("geo", {}) if isinstance(geo.get("geoip"), dict) else {}
    country = g.get("country_name") or geo.get("country_name", "未知")
    region = g.get("region_name") or geo.get("region_name", "")
    city = g.get("city_name") or geo.get("city_name", "")
    display = country
    if city and city != "未知":
        display += f"/{city}"
    if region and region != "未知":
        display += f"/{region}"
    return {"geo_country": country, "geo_region": region, "geo_city": city, "geo_display": display}


def _make_anomaly(src: str, r: Dict, a: Dict, geo: Dict = None) -> Dict:
    """从分析结果构建异常事件"""
    # 如果是 AI 分析结果，使用原分析中的漏洞名称
    vuln = a.get("vulnerability", a.get("bypass_summary", ""))
    if not vuln:
        vuln = r.get("analysis", {}).get("vulnerability", "AI风险评估")
    geo_fmt = _format_geo(geo) if geo else _format_geo({})
    return {
        "src": src, "ip": r["ip"],
        "risk": a.get("risk_level", "high"),
        "score": a.get("risk_score", 0),
        "app": a.get("target_app", r.get("analysis", {}).get("target_app", "未知")),
        "url": a.get("vulnerable_url", r.get("analysis", {}).get("vulnerable_url", "")),
        "full_url": "", "method": "",
        "atypes": a.get("atypes", []),
        "vuln": vuln,
        "basis": a.get("judgment_basis", [a.get("risk_assessment", "")]),
        "sugg": a.get("suggestions", a.get("sugg", [])),
        "ts": "", "status": "", "bytes": 0, "domain": "",
        **geo_fmt,
    }


def _collect_anomalies(analyzed: List[Dict], passthrough: List[Dict],
                       bypass_data: List[Dict], pure_bypass: List[Dict] = None) -> tuple:
    """统一收集异常事件（用于PDF）"""
    anomalies = []
    for r in analyzed:
        a = r.get("analysis", {})
        if a.get("risk_level") in ("critical", "high") and a.get("bypass_detected"):
            anomalies.append({
                "src": "规则引擎", "ip": r["ip"],
                "risk": a.get("risk_level", "high"), "score": a.get("risk_score", 0),
                "app": a.get("target_app", "未知"),
                "url": a.get("vulnerable_url", ""),
                "vuln": a.get("vulnerability", a.get("bypass_summary", "")),
                "basis": a.get("judgment_basis", []),
                "sugg": a.get("suggestions", []),
                "atypes": [], "full_url": "", "ts": "", "status": "", "bytes": 0,
            })
    for item in passthrough:
        types = item.get("attack_types", [])
        vuln = classify_vulnerability(types, item.get("vulnerable_url", ""))
        anomalies.append({
            "src": "deny穿透", "ip": item["ip"],
            "risk": item.get("risk_level", "high"), "score": item.get("risk_score", 0),
            "app": item.get("target_app", "未知"),
            "url": item.get("vulnerable_url", ""),
            "vuln": vuln,
            "basis": item.get("judgment", [])[:5],
            "sugg": [f"WAF deny未生效: Nginx 2xx={item.get('nginx_success_2xx',0)} 总={item.get('nginx_total',0)}",
                     f"Safeline: deny={item.get('safeline_deny_count',0)} 总攻击={item.get('safeline_total',0)}"],
            "atypes": types, "full_url": "", "ts": "", "status": "2xx", "bytes": 0,
        })
    for item in bypass_data:
        if item.get("stats", {}).get("bypass_indicators", {}).get("successful_attacks", 0) > 0:
            anomalies.append({
                "src": "反向检测", "ip": item["ip"],
                "risk": "critical" if item["stats"]["bypass_indicators"]["successful_attacks"] > 100 else "high",
                "score": item["stats"]["bypass_indicators"]["successful_attacks"] * 2,
                "app": item["stats"]["target_app"],
                "url": item.get("primary_path", ""),
                "vuln": classify_vulnerability(item["stats"].get("unique_attack_types", []), ""),
                "basis": [f"{item['stats']['bypass_indicators']['successful_attacks']}次2xx成功"],
                "sugg": [], "atypes": item["stats"].get("unique_attack_types", []),
                "full_url": "", "ts": "", "status": "", "bytes": 0,
            })
    if pure_bypass:
        for item in pure_bypass:
            stats = item["stats"]
            anomalies.append({
                "src": "纯绕过", "ip": item["ip"],
                "risk": "critical" if stats.get("successful_attacks", 0) > 50 else "high",
                "score": stats.get("successful_attacks", 0) * 3 + 50,
                "app": stats["target_app"],
                "url": f"共{stats.get('unique_urls', 0)}个URL",
                "vuln": classify_vulnerability(stats.get("unique_attack_types", []), ""),
                "basis": [f"Safeline无记录，Nginx{stats['successful_attacks']}次成功"],
                "sugg": ["排查应用接口遍历"], "atypes": stats.get("unique_attack_types", []),
                "full_url": "", "ts": "", "status": "", "bytes": stats.get("max_response_kb", 0) * 1024,
            })
    
    seen = set()
    unique = []
    for a in anomalies:
        k = (a["ip"], a.get("url", ""), a.get("vuln", ""))
        if k not in seen:
            seen.add(k)
            unique.append(a)
    
    app_groups = defaultdict(list)
    for a in unique:
        app_groups[a["app"]].append(a)
    
    return unique, app_groups


def _filter_out_report_items(unique: list) -> tuple:
    """过滤掉低威胁和WAF误报项，只保留需要报告的真实威胁。
    
    返回: (报告用列表, 过滤掉的列表)
    过滤规则:
    - 仅含 info_leak/encoding_bypass/unknown 等低危类型 → 排除
    - AI 判定 is_false_positive=true → 排除
    - AI 判定 is_app_development_issue=true → 排除
    - risk_level=low/medium 且无 AI 判定为真实攻击 → 排除
    - 无 AI 判定 + 静态资源/正常 API URL + 少量 2xx → 排除
    - 无 AI 判定 + 攻击类型只有 xss/unknown + 少量 2xx (<5) → 排除
    - 无 AI 判定 + 成功 2xx 数量极少（<=3）→ 排除
    """
    LOW_RISK_TYPES = {"info_leak", "encoding_bypass", "unknown"}
    # Safeline 对正常业务 URL 经常误报的类型
    FALSE_POSITIVE_TYPES = {"webshell_access"}
    # 真实恶意攻击类型
    REAL_ATTACK_TYPES = {"sql_injection", "xss", "command_injection", "rce", "path_traversal",
                         "lfi_rfi", "jeecgboot_query_table", "nacos_config_theft",
                         "backdoor_account", "sensitive_file_access", "http_method_abuse"}
    # 正常业务 URL 后缀/模式（误报高发区）
    STATIC_EXTENSIONS = {".js", ".css", ".png", ".jpg", ".ico", ".svg", ".woff", ".ttf", ".eot", ".map", ".json"}
    NORMAL_API_PATHS = {"/collections/anonymous/bi/collector", "/bffmall/anonymous/public/commodity/listCatalogByCondition"}
    NORMAL_URL_PATTERNS = [
        "/static/", "/favicon.ico", "/api/", "/auth/", "/oauth/", "/ucenterapi/",
        "/designercenter", "/confirmCustomerInfo", "/op/decision/",
        "/loginQrCode/", "/login", "/logout", "/register",
    ]
    
    report = []
    filtered = []
    
    for a in unique:
        ai = a.get("ai_analysis", {})
        # 直接从 anom 对象的 risk 字段获取 AI 判定（print_report 已将 AI risk 写入 a["risk"]）
        ai_risk = a.get("risk") or ai.get("risk_level")
        attack_types = a.get("atypes", a.get("attack_types", []))
        if isinstance(attack_types, str):
            attack_types = [t.strip() for t in attack_types.split(",") if t.strip()]
        elif not isinstance(attack_types, list):
            attack_types = []
        
        url = a.get("url", "")
        full_url = a.get("full_url", "")
        target_url = url or full_url
        bypass_2xx = a.get("bypass_indicators", {}).get("successful_attacks", 0)
        
        # 判断是否有 AI 分析结果
        has_ai = ai.get("ai_applied") is True or ai_risk in ("medium", "high", "critical")
        
        # ==================== 第1层：攻击类型静态过滤 ====================
        # AI 已判定 medium/high/critical 的项，跳过静态类型过滤
        if not has_ai and attack_types:
            high_risk_found = any(t in REAL_ATTACK_TYPES for t in attack_types)
            if not high_risk_found:
                filtered.append(a)
                continue
        
        # ==================== 第2层：AI 判定 ====================
        # AI 判定 risk_level 为 low → 排除
        if ai_risk == "low":
            filtered.append(a)
            continue
        # AI 判定 is_false_positive/is_app_development_issue → 排除
        if ai.get("is_false_positive") is True or ai.get("is_app_development_issue") is True:
            filtered.append(a)
            continue
        # AI 判定 medium → 排除（除非成功穿透严重）
        if ai_risk == "medium":
            if bypass_2xx < 5 and a.get("bypass_indicators", {}).get("sensitive_table_count", 0) == 0:
                filtered.append(a)
                continue
        # high/critical → 直接保留
        if ai_risk in ("high", "critical"):
            report.append(a)
            continue
        
        # ==================== 第3层：无 AI 判定的兜底过滤 ====================
        no_ai = not has_ai
        if no_ai:
            # 3a. 静态资源/正常 URL 误报高发，直接过滤
            url_lower = target_url.lower()
            is_static_resource = any(url_lower.endswith(ext) for ext in STATIC_EXTENSIONS)
            is_normal_url = any(url_lower.startswith(p) for p in NORMAL_URL_PATTERNS)
            is_known_normal_api = url_lower in {p.lower() for p in NORMAL_API_PATHS}
            if is_static_resource or is_normal_url or is_known_normal_api:
                filtered.append(a)
                continue
            
            # 3b. 无 AI + 攻击类型只有 xss/unknown + 少量 2xx → 排除
            if len(attack_types) == 1 and attack_types[0] in ("xss", "unknown"):
                if bypass_2xx < 50:
                    filtered.append(a)
                    continue
            
            # 3c. 无 AI + 成功 2xx 数量极少（<=3）→ 排除
            if bypass_2xx <= 3:
                filtered.append(a)
                continue
        
        report.append(a)
    
    return report, filtered


def _build_pdf_html(analyzed: List[Dict], passthrough: List[Dict],
                    bypass_data: List[Dict], start_time: datetime,
                    end_time: datetime, mode_str: str,
                    unique: list, app_groups: dict, cfg: dict = None) -> str:
    """构建 PDF HTML 内容"""
    # 过滤掉低威胁和误报项
    report_items, filtered_items = _filter_out_report_items(unique)
    
    # 更新统计
    total_critical = sum(1 for a in report_items if a.get("risk") == "critical")
    total_high = sum(1 for a in report_items if a.get("risk") == "high")
    total_filtered = len(filtered_items)
    
    # 重新计算 app_groups
    filtered_app_groups = defaultdict(list)
    for a in report_items:
        filtered_app_groups[a["app"]].append(a)
    
    beijing_start = _to_beijing(start_time).strftime('%Y-%m-%d %H:%M')
    beijing_end = _to_beijing(end_time).strftime('%Y-%m-%d %H:%M')
    
    report_org = (cfg or {}).get("REPORT_ORG", "某某集团")
    report_dept = (cfg or {}).get("REPORT_DEPT", "IT安全运营部")
    report_title = (cfg or {}).get("REPORT_TITLE", "WAF安全分析报告")

    h = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<style>
@page {{ size: A4 landscape; margin: 28pt 22pt; }}
body {{ font-family: "SimHei", "WenQuanYi Zen Hei", sans-serif; font-size: 8pt; color: #222; line-height: 1.4; }}
h1 {{ font-size: 14pt; color: #c0392b; border-bottom: 3pt solid #c0392b; padding-bottom: 6pt; margin-bottom: 8pt; }}
h2 {{ font-size: 11pt; color: #1a3a5c; border-bottom: 1.5pt solid #ddd; padding-bottom: 3pt; margin-top: 16pt; }}
.app-hdr {{ background: linear-gradient(135deg, #1a3a5c, #2980b9); color: white; padding: 5pt 10pt; margin: 10pt 0 4pt 0; font-weight: bold; }}
table {{ border-collapse: collapse; width: 100%; margin: 4pt 0; font-size: 7pt; }}
th {{ background: #1a3a5c; color: white; padding: 3pt 4pt; text-align: left; }}
td {{ padding: 2pt 4pt; border-bottom: 1px solid #e0e0e0; word-break: break-all; }}
tr.critical {{ background: #ffebee; }} tr.high {{ background: #fff3e0; }}
.risk-badge {{ display: inline-block; padding: 1pt 4pt; border-radius: 2pt; font-weight: bold; font-size: 6.5pt; color: white; }}
.risk-critical {{ background: #c0392b; }} .risk-high {{ background: #e67e22; }}
.note {{ font-size: 6pt; color: #999; margin-top: 16pt; text-align: center; }}
.filter-note {{ background: #fff9e6; padding: 8pt; border-radius: 4pt; margin: 8pt 0; font-size: 7pt; color: #666; }}
</style></head><body>
<h1>🚨 {report_title} v1.0</h1>
<p style="font-size:8pt; color:#666;">
时间: {beijing_start} ~ {beijing_end} (北京时间) |
原始异常:{len(unique)} | 🔴严重:{total_critical} 🟠高危:{total_high} | 应用:{len(filtered_app_groups)}
{f' | 📌已过滤低危/误报 {total_filtered} 条' if total_filtered > 0 else ''}
</p>

<h2>一、异常事件汇总表（真实威胁）</h2>
<table><tr><th>#</th><th>IP</th><th>应用</th><th>漏洞</th><th>URL</th><th>类型</th><th>状态</th><th>大小</th><th>风险</th></tr>"""
    
    for i, a in enumerate(report_items, 1):
        risk = a.get("risk", "high")
        cls = "critical" if risk == "critical" else "high"
        h += f'<tr class="{cls}"><td>{i}</td><td>{a["ip"]}</td><td>{a["app"]}</td>'
        h += f'<td>{a.get("vuln","")[:35]}</td><td>{a.get("full_url", a.get("url",""))[:70]}</td>'
        h += f'<td>{",".join(a.get("atypes",[]))[:45]}</td><td>{a.get("status","?")}</td>'
        h += f'<td>{a.get("bytes",0)}</td><td><span class="risk-badge risk-{risk}">{risk.upper()}</span></td></tr>'
    h += "</table>"
    
    if total_filtered > 0:
        h += f'<div class="filter-note">📌 已自动过滤 {total_filtered} 条低危/WAF误报项（AI判定为误报、应用开发问题或低风险）</div>'
    
    h += "<h2>二、按应用详细分析（真实威胁）</h2>"
    for app, recs in sorted(filtered_app_groups.items(), key=lambda x: -len(x[1])):
        app_crit = sum(1 for r in recs if r.get("risk") == "critical")
        app_high = sum(1 for r in recs if r.get("risk") == "high")
        h += f'<div class="app-hdr">📌 {app} — {len(recs)}个真实威胁（🔴{app_crit} 🟠{app_high}）</div>'
        h += '<table><tr><th>#</th><th>IP</th><th>漏洞</th><th>URL</th><th>类型</th><th>依据</th><th>建议</th></tr>'
        for i, r in enumerate(recs, 1):
            basis = "<br>".join(f"{j+1}. {b}" for j, b in enumerate(r.get("basis", [])[:3]))
            suggs = "<br>".join(f"{j+1}. {s}" for j, s in enumerate(r.get("sugg", [])[:3]))
            h += f'<tr><td>{i}</td><td>{r["ip"]}</td><td>{r.get("vuln","")}</td>'
            h += f'<td>{r.get("full_url", r.get("url",""))[:75]}</td>'
            h += f'<td>{",".join(r.get("atypes",[]))[:35]}</td><td>{basis}</td><td>{suggs}</td></tr>'
        h += "</table>"
    
    h += "<h2>三、deny穿透统计（全部）</h2>"
    h += '<table><tr><th>IP</th><th>deny数</th><th>攻击数</th><th>Nginx访问</th><th>2xx成功</th><th>风险</th><th>应用</th></tr>'
    for item in sorted(passthrough, key=lambda x: x.get("risk_score", 0), reverse=True):
        h += f'<tr><td>{item["ip"]}</td><td>{item.get("safeline_deny_count",0)}</td>'
        h += f'<td>{item.get("safeline_total",0)}</td><td>{item.get("nginx_total",0)}</td>'
        h += f'<td>{item.get("nginx_success_2xx",0)}</td><td>{item.get("risk_score",0)}</td>'
        h += f'<td>{item.get("target_app","未知")}</td></tr>'
    h += "</table>"
    
    h += f'<p class="note">WAF安全分析工具 v1.0 | {report_org}{report_dept} | {datetime.now().strftime("%Y-%m-%d %H:%M")}</p></body></html>'
    return h


def export_pdf(analyzed: List[Dict], passthrough: List[Dict],
               bypass_data: List[Dict], start_time: datetime,
               end_time: datetime, mode_str: str, output_path: str, cfg: dict = None):
    """PDF 报告导出"""
    unique, app_groups = _collect_anomalies(analyzed, passthrough, bypass_data)
    
    h = _build_pdf_html(analyzed, passthrough, bypass_data,
                        start_time, end_time, mode_str,
                        unique, app_groups, cfg)
    
    html_path = output_path.replace(".pdf", ".html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(h)
    
    try:
        from weasyprint import HTML
        HTML(html_path).write_pdf(output_path)
        logger.info(f"[PDF] {output_path} ({os.path.getsize(output_path)/1024:.0f}KB)")
        return output_path
    except Exception as e:
        logger.warning(f"[PDF] weasyprint失败: {e}, 已生成HTML报告")
        return html_path
