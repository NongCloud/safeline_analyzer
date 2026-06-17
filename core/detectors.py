"""核心检测模块"""
import logging
import time
import re as _re
from datetime import datetime
from collections import defaultdict, Counter
from typing import Dict, List, Set

try:
    from ..data.utils import safe_get, clean_host, analyze_request_burst, analyze_response_sizes
except ImportError:
    from data.utils import safe_get, clean_host, analyze_request_burst, analyze_response_sizes
from .patterns import (detect_attack_patterns, detect_suspicious_ua,
                        detect_http_method_anomaly, classify_vulnerability)

logger = logging.getLogger(__name__)

# Safeline 低置信度告警类型，大量误报，直接排除
# unknown 不是误报（自定义规则拦截），保留分析
LOW_CONFIDENCE_TYPES = {"info_leak", "encoding_bypass"}

def _is_public_ip(ip: str) -> bool:
    if not ip: return False
    parts = ip.split(".")
    if len(parts) != 4: return True
    try:
        first = int(parts[0])
        second = int(parts[1])
    except ValueError:
        return True
    if first == 10: return False
    if first == 172 and 16 <= second <= 31: return False
    if first == 192 and second == 168: return False
    return True


def _filter_public(ips: set) -> set:
    return {ip for ip in ips if _is_public_ip(ip)}


BASE_NGINX_SOURCE = ["@timestamp", "client_ip", "request", "status", "request_time",
                     "client_agent", "domain", "mothod", "body_bytes_sent", "upstream_addr",
                     "geoip"]


def query_safeline_attacks(es, cfg: dict,
                           start_time: datetime, end_time: datetime) -> Dict[str, Dict]:
    """查询被 Safeline 拦截的攻击日志。排除白名单放行和仅记录的低危日志。"""
    # 只分析被实际拦截的日志 (deny/drop/block)
    # 排除 allow（白名单放行）、log（仅记录不拦截）
    action_filter = cfg.get("SAFELINE_INTERCEPT_ACTIONS", ["deny", "drop", "block", "reject"])
    action_terms = {"action": action_filter, "parsed.action": action_filter}
    
    query_body = {
        "query": {"bool": {
            "must": [
                {"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": end_time.isoformat()}}}
            ],
            "should": [
                {"terms": {"action": action_filter}},
                {"terms": {"parsed.action": action_filter}},
            ],
            "minimum_should_match": 1,
            # 排除白名单放行和仅记录
            "must_not": [
                {"terms": {"action": ["allow", "log", "bypass"]}},
                {"terms": {"parsed.action": ["allow", "log", "bypass"]}},
            ]
        }},
        "aggs": {
            "by_ip": {
                "terms": {"field": "parsed.src_ip.keyword", "size": cfg["MAX_IPS_TO_ANALYZE"]},
                "aggs": {
                    "domains_attacked": {"terms": {"field": "parsed.host.keyword", "size": 20}},
                    "latest_logs": {
                        "top_hits": {
                            "size": 20, "sort": [{"@timestamp": {"order": "desc"}}],
                            "_source": ["@timestamp", "parsed.src_ip", "src_ip",
                                        "parsed.urlpath", "urlpath", "parsed.host", "host",
                                        "parsed.site_url", "site_url", "parsed.action", "action",
                                        "parsed.risk_level", "risk_level",
                                        "parsed.attack_type", "attack_type",
                                        "parsed.req_payload", "req_payload",
                                        "parsed.upstream_addr", "user_agent"]
                        }
                    }
                }
            }
        }, "size": 0
    }
    result = es.search(index=",".join(cfg["SAFELINE_INDICES"]), body=query_body, ignore_unavailable=True)
    attack_by_ip = {}
    for bucket in result.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
        ip = bucket["key"]
        logs = [hit["_source"] for hit in bucket.get("latest_logs", {}).get("hits", {}).get("hits", [])]
        if not logs: continue
        # 过滤 low-confidence 类型（info_leak/unknown/encoding_bypass），这些 Safeline 经常误报
        filtered_logs = []
        for log in logs:
            attack_types = []
            for key in ("attack_type", "parsed.attack_type"):
                raw = log.get(key)
                if isinstance(raw, str) and raw:
                    attack_types.extend(t.strip() for t in raw.split(",") if t.strip())
                elif isinstance(raw, list):
                    attack_types.extend(t.strip() for t in raw if t.strip())
            if attack_types:
                if any(t in LOW_CONFIDENCE_TYPES for t in attack_types):
                    continue  # 低危类型跳过
            # 无攻击类型或高危类型 → 保留
            filtered_logs.append(log)
        if not filtered_logs: continue
        for log in filtered_logs:
            parsed = log.get("parsed", {})
            if parsed:
                log["src_ip"] = parsed.get("src_ip")
                log["urlpath"] = parsed.get("urlpath")
                log["host"] = parsed.get("host")
                log["site_url"] = parsed.get("site_url")
                log["action"] = parsed.get("action", parsed.get("req_action"))
                log["risk_level"] = parsed.get("risk_level", parsed.get("req_risk_level"))
                log["attack_type"] = parsed.get("attack_type", parsed.get("req_attack_type"))
                log["user_agent"] = parsed.get("user_agent")
                log["upstream_addr"] = parsed.get("upstream_addr")
                log["req_payload"] = parsed.get("req_payload") or log.get("req_payload", "")
        domains = [d["key"] for d in bucket.get("domains_attacked", {}).get("buckets", [])]
        attack_by_ip[ip] = {"logs": logs, "domains_safeline": domains, "safeline_count": bucket["doc_count"]}
    logger.info(f"[Safeline] {len(attack_by_ip)} 个攻击IP")
    for ip, d in sorted(attack_by_ip.items(), key=lambda x: x[1]["safeline_count"], reverse=True)[:5]:
        logger.info(f"  🔴 {ip}: {d['safeline_count']}条, {len(d['domains_safeline'])}个域名")
    return attack_by_ip




def query_nginx_paginated(es, ip: str, cfg: dict,
                          start_time: datetime, end_time: datetime,
                          page_size: int = 1000) -> List[Dict]:
    """v1.0: search_after 深度分页"""
    logs = []
    q = {
        "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": end_time.isoformat()}}},
            {"term": {"client_ip": ip}}
        ]}},
        "size": page_size, "sort": [{"@timestamp": "asc"}], "_source": BASE_NGINX_SOURCE
    }
    pg = 0
    while True:
        try:
            r = es.search(index=",".join(cfg["NGINX_INDICES"]), body=q)
            hits = r.get("hits", {}).get("hits", [])
            if not hits: break
            logs.extend([h["_source"] for h in hits])
            pg += 1
            last = hits[-1].get("sort")
            if not last or len(hits) < page_size: break
            q["search_after"] = last
            time.sleep(0.1)
        except Exception as e:
            logger.error(f"  分页异常(第{pg+1}页): {e}"); break
    if pg > 1: logger.info(f"  {ip}: {len(logs)}条({pg}页)")
    return logs


def fetch_nginx_logs_bulk(es, cfg: dict,
                          start_time: datetime, end_time: datetime,
                          attack_ips: Set[str]) -> Dict[str, List[Dict]]:
    """优化版: 先聚合统计,只查重要IP,避免全量超时"""
    logger.info(f"[Nginx] 索引: {','.join(cfg['NGINX_INDICES'])}")
    nginx_by_ip = defaultdict(list)
    # 无每IP日志条数限制，查询全部

    if attack_ips:
        ip_list = list(attack_ips)
        logger.info(f"[Nginx] 聚合查询 {len(ip_list)} 个IP的访问量")
        
        # Step 1: 聚合统计 - 快速获取每个IP的访问量和域名
        agg_body = {
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": end_time.isoformat()}}},
                {"terms": {"client_ip.keyword": ip_list[:200]}}
            ]}},
            "aggs": {
                "by_ip": {
                    "terms": {"field": "client_ip.keyword", "size": len(ip_list)},
                    "aggs": {
                        "domains": {"terms": {"field": "domain.keyword", "size": 3}},
                        "latest_ts": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["@timestamp"]}}
                    }
                }
            }
        }
        
        ip_stats = {}
        try:
            r = es.search(index=",".join(cfg["NGINX_INDICES"]), body=agg_body, ignore_unavailable=True)
            for bucket in r.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
                ip = bucket["key"]
                doc_count = bucket["doc_count"]
                domains = [d["key"] for d in bucket.get("domains", {}).get("buckets", [])]
                ts = ""
                hits = bucket.get("latest_ts", {}).get("hits", {}).get("hits", [])
                if hits:
                    ts = hits[0]["_source"].get("@timestamp", "")
                ip_stats[ip] = {
                    "count": doc_count,
                    "domains": domains,
                    "latest_ts": ts,
                    "is_high_volume": doc_count > 50,
                }
            logger.info(f"[Nginx] 聚合完成: {len(ip_stats)}个IP命中")
            for ip, st in sorted(ip_stats.items(), key=lambda x: -x[1]["count"])[:10]:
                logger.info(f"  {ip}: {st['count']}条, 域名 {', '.join(st['domains'][:2])}")
        except Exception as e:
            logger.error(f"聚合查询失败: {e}, 改用逐IP查询")
        
        # Step 2: 查询所有聚合到的IP（不再限制数量）
        query_list = []
        for ip in ip_list:
            if ip not in ip_stats:
                continue
            st = ip_stats[ip]
            count = st["count"]
            domains = st["domains"]
            
            biz_domains = cfg.get("BIZ_DOMAINS", [])
            is_biz_domain = any(d == bd or d.endswith("." + bd) for d in domains for bd in biz_domains)
            is_high_volume = count > 50
            is_higher_volume = count > 200
            
            if is_higher_volume or (is_biz_domain and count > 10):
                query_list.append((ip, count, domains, 
                                   3 if is_higher_volume else 2 if is_biz_domain else 1))
            elif is_high_volume:
                query_list.append((ip, count, domains, 2))
        
        query_list.sort(key=lambda x: (-x[3], -x[1]))
        logger.info(f"[Nginx] 将查询 {len(query_list)} 个IP的日志")
        
        # Step 3: 逐IP查询（带search_after分页，无条数限制）
        page_size = 1000
        for idx, (ip, count, domains, priority) in enumerate(query_list):
            q = {
                "query": {"bool": {"filter": [
                    {"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": end_time.isoformat()}}},
                    {"term": {"client_ip.keyword": ip}}
                ]}},
                "size": page_size,
                "sort": [{"@timestamp": "asc"}],
                "_source": BASE_NGINX_SOURCE
            }
            try:
                total_logs = []
                pg = 0
                while True:
                    r = es.search(index=",".join(cfg["NGINX_INDICES"]), body=q)
                    hits = r.get("hits", {}).get("hits", [])
                    if not hits: break
                    total_logs.extend([h["_source"] for h in hits])
                    pg += 1
                    
                    last = hits[-1].get("sort")
                    if not last or len(hits) < page_size: break
                    q["search_after"] = last
                    time.sleep(0.05)
                
                if total_logs:
                    nginx_by_ip[ip] = total_logs
                    logger.info(f"  {ip}: {len(total_logs)}条({pg}页), 域名 {', '.join(domains[:2])} (ES总{count}条)")
            except Exception as e:
                logger.error(f"  {ip} 查询异常: {e}")
            if idx % 10 == 0 and idx > 0: time.sleep(0.1)

    logger.info(f"[Nginx] 总计: {sum(len(v) for v in nginx_by_ip.values())}条, {len(nginx_by_ip)}个IP")
    return dict(nginx_by_ip)


def _extract_geo_from_logs(logs: List[Dict]) -> Dict:
    """从 Nginx 日志中提取 IP → 地理信息映射"""
    geo_map = {}
    for log in logs:
        ip = log.get("client_ip")
        if not ip: continue
        if ip in geo_map: continue
        geo = log.get("geoip", {}).get("geo", {})
        if geo:
            geo_map[ip] = {
                "country_name": geo.get("country_name", "未知"),
                "region_name": geo.get("region_name", ""),
                "city_name": geo.get("city_name", ""),
            }
    return geo_map


def build_correlation_data(attack_by_ip: Dict, nginx_by_ip: Dict) -> List[Dict]:
    result = []
    # 全局 IP→地理映射
    global_geo = {}
    for ip, logs in nginx_by_ip.items():
        m = _extract_geo_from_logs(logs)
        global_geo.update(m)

    for ip, adata in attack_by_ip.items():
        alogs = adata.get("logs", []) if isinstance(adata, dict) else adata
        domains_sl = adata.get("domains_safeline", []) if isinstance(adata, dict) else []
        sl_count = adata.get("safeline_count", len(alogs)) if isinstance(adata, dict) else len(alogs)
        nlogs = nginx_by_ip.get(ip, [])
        raw_host = safe_get(alogs[0], "host", "site_url") if alogs else None
        if not raw_host and nlogs: raw_host = safe_get(nlogs[0], "domain")
        if not raw_host and domains_sl: raw_host = domains_sl[0]
        target_app = clean_host(raw_host)
        primary_path = safe_get(alogs[0], "urlpath") if alogs else None
        if not primary_path and nlogs:
            primary_path = (safe_get(nlogs[0], "request") or "").split("?")[0]
        stats = {
            "attack_count": sl_count, "nginx_count": len(nlogs),
            "latest_attack_time": max([l.get("@timestamp", "") for l in alogs]) if alogs else "",
            "unique_attack_types": list(set([safe_get(l, "attack_type") or "未知" for l in alogs])),
            "risk_levels": list(set([safe_get(l, "risk_level") for l in alogs if safe_get(l, "risk_level")])),
            "waf_actions": list(set([safe_get(l, "action") for l in alogs if safe_get(l, "action")])),
            "response_statuses": [int(safe_get(l, "status")) for l in nlogs if safe_get(l, "status")],
            "request_paths": list(set([
                safe_get(l, "urlpath") or (safe_get(l, "request") or "").split("?")[0]
                for l in (alogs + nlogs)
            ])),
            "target_app": target_app, "primary_path": primary_path,
            "domains_safeline": domains_sl,
        }
        geo = global_geo.get(ip, {"country_name": "未知"})
        result.append({
            "ip": ip, "attack_logs": alogs, "nginx_logs": nlogs,
            "stats": stats, "geo": geo,
        })
    result.sort(key=lambda x: x["stats"]["attack_count"], reverse=True)
    return result


def _get_geo_from_logs(nginx_logs: List[Dict]) -> Dict:
    """从 Nginx 日志列表提取 geo 信息"""
    for log in nginx_logs:
        g = log.get("geoip", {}).get("geo", {})
        if g:
            return {"country_name": g.get("country_name", "未知"),
                    "region_name": g.get("region_name", ""),
                    "city_name": g.get("city_name", "")}
    return {"country_name": "未知"}


def detect_nginx_bypass_ips(nginx_by_ip: Dict, attack_ips: set) -> List[Dict]:
    bypass_candidates = []
    for ip, nginx_logs in nginx_by_ip.items():
        if ip in attack_ips: continue
        geo = _get_geo_from_logs(nginx_logs)

        attack_requests, suspicious_ua_count, method_anomaly_count, slow_requests = [], 0, 0, 0
        for log in nginx_logs:
            request = safe_get(log, "request", "") or ""
            atypes = detect_attack_patterns(request)
            if detect_http_method_anomaly(request):
                method_anomaly_count += 1
                if "http_method_abuse" not in atypes: atypes.append("http_method_abuse")
            if detect_suspicious_ua(safe_get(log, "client_agent", "")): suspicious_ua_count += 1
            rt = safe_get(log, "request_time")
            if rt:
                try:
                    if float(rt) > 10.0: slow_requests += 1
                except: pass
            if atypes:
                attack_requests.append({"log": log, "attack_types": atypes,
                                        "request": request, "status": safe_get(log, "status")})
        if not attack_requests and method_anomaly_count == 0 and suspicious_ua_count == 0: continue

        def _path(req_str):
            parts = req_str.split(); return parts[1].split("?")[0] if len(parts) >= 2 else ""

        unique_paths = len(set(_path(r["request"]) for r in attack_requests))
        total = len(nginx_logs)
        ratio = len(attack_requests) / max(total, 1)
        is_scanning = unique_paths > 10 and total > 20
        successful = [r for r in attack_requests if str(r["status"]).startswith("2")]
        auth_failures = sum(1 for r in attack_requests if str(r["status"]) in ("401", "403"))
        burst = analyze_request_burst(nginx_logs)
        resp = analyze_response_sizes(nginx_logs)
        stats = {
            "attack_count": len(attack_requests), "nginx_count": total,
            "unique_attack_types": list(set(t for r in attack_requests for t in r["attack_types"])),
            "response_statuses": [int(r["status"]) for r in attack_requests if r["status"]],
            "bypass_indicators": {
                "scanning_detected": is_scanning, "successful_attacks": len(successful),
                "attack_ratio": round(ratio, 3), "unique_paths_scanned": unique_paths,
                "suspicious_ua_ratio": round(suspicious_ua_count / max(total, 1), 3),
                "method_anomaly_count": method_anomaly_count,
                "slow_request_count": slow_requests,
                "brute_force_suspect": auth_failures > 10,
                "burst_detected": burst.get("burst_detected", False),
                "max_rps": burst.get("max_rps", 0),
                "data_leak_suspicious": resp.get("data_leak_suspicious", False),
                "max_response_kb": resp.get("max_size_kb", 0),
            },
            "target_app": clean_host(safe_get(nginx_logs[0], "domain") if nginx_logs else None),
            "primary_path": (safe_get(attack_requests[0]["log"], "request", "").split("?")[0][:50]
                             if attack_requests else "N/A"),
        }
        bt = "waf_bypass" if len(successful) > 0 else ("brute_force" if auth_failures > 10 else "waf_false_negative")
        bypass_candidates.append({
            "ip": ip, "attack_logs": [], "nginx_logs": nginx_logs,
            "attack_requests": attack_requests, "stats": stats, "bypass_type": bt,
            "geo": geo,
        })
    bypass_candidates.sort(key=lambda c: (
        c["stats"]["bypass_indicators"]["successful_attacks"] * 100
        + (50 if c["stats"]["bypass_indicators"]["brute_force_suspect"] else 0)
    ), reverse=True)
    logger.info(f"[反向检测] {len(bypass_candidates)}个绕过IP (高危{sum(1 for c in bypass_candidates if c['stats']['bypass_indicators']['successful_attacks']>0)})")
    return bypass_candidates


def detect_pure_bypass(nginx_by_ip: Dict, attack_ips: set) -> List[Dict]:
    """纯绕过检测: Nginx有攻击特征但Safeline无记录的IP"""
    bypass_candidates = []
    for ip, nginx_logs in nginx_by_ip.items():
        if ip in attack_ips: continue

        geo = _get_geo_from_logs(nginx_logs)

        attack_requests = []
        domains = set()
        for log in nginx_logs:
            req = safe_get(log, "request", "") or ""
            if not req: continue
            domain = safe_get(log, "domain", "")
            if domain: domains.add(domain)

            atypes = detect_attack_patterns(req)
            status = str(safe_get(log, "status", ""))

            if atypes or (status.startswith("2") and req):
                attack_requests.append({
                    "log": log, "attack_types": atypes,
                    "request": req, "status": status
                })

        if not attack_requests: continue

        successful = [r for r in attack_requests if str(r["status"]).startswith("2")]
        if not successful: continue

        # 按URL分组统计
        url_stats = defaultdict(lambda: {"count": 0, "ips": set(), "max_bytes": 0})
        for r in attack_requests:
            req = r["request"]
            parts = req.split()
            url = parts[1].split("?")[0] if len(parts) >= 2 else req.split("?")[0]
            url_stats[url]["count"] += 1
            url_stats[url]["ips"].add(ip)
            bb = safe_get(r["log"], "body_bytes_sent", 0)
            if bb:
                url_stats[url]["max_bytes"] = max(url_stats[url]["max_bytes"], int(bb))

        unique_urls = len(url_stats)
        max_resp_kb = max((u["max_bytes"] for u in url_stats.values()), default=0) / 1024
        is_data_leak = max_resp_kb > 5 or unique_urls > 5
        is_enum = any("order" in u or "page" in u or "list" in u or "prod" in u for u in url_stats)

        all_types = list(set(t for r in attack_requests for t in r["attack_types"]))

        stats = {
            "attack_count": len(attack_requests),
            "nginx_count": len(nginx_logs),
            "unique_attack_types": all_types,
            "successful_attacks": len(successful),
            "unique_urls": unique_urls,
            "max_response_kb": max_resp_kb,
            "data_leak_suspect": is_data_leak,
            "enumeration_suspect": is_enum,
            "target_app": sorted(domains)[0] if domains else "未知",
        }

        bypass_candidates.append({
            "ip": ip, "attack_logs": [], "nginx_logs": nginx_logs,
            "attack_requests": attack_requests, "stats": stats,
            "bypass_type": "纯绕过", "url_details": dict(url_stats),
            "geo": geo,
        })

    bypass_candidates.sort(
        key=lambda c: (
            c["stats"]["successful_attacks"] * 10
            + (50 if c["stats"]["data_leak_suspect"] else 0)
            + (30 if c["stats"]["enumeration_suspect"] else 0)
        ), reverse=True
    )

    high_w = sum(1 for c in bypass_candidates if c["stats"]["successful_attacks"] > 50)
    logger.info(f"[纯绕过检测] {len(bypass_candidates)}个IP (高危{high_w}个)")
    return bypass_candidates


def group_by_application(correlation: List[Dict], bypass_data: List[Dict],
                         passthrough: List[Dict]) -> Dict[str, List[Dict]]:
    groups = defaultdict(list)

    for item in correlation:
        app = item["stats"]["target_app"]
        groups[app].append(item)

    for item in bypass_data:
        app = item["stats"]["target_app"]
        groups[app].append(item)

    for item in passthrough:
        app = item["target_app"]
        groups[app].append(item)

    return dict(groups)


def detect_deny_passthrough(es, cfg: dict,
                            attack_by_ip: Dict, nginx_by_ip: Dict,
                            start_time: datetime, end_time: datetime) -> List[Dict]:
    max_ips = cfg.get("MAX_DENY_IPS", 200)
    page_size = cfg.get("DENY_PAGE_SIZE", 1000)

    deny_ips = []
    for ip, adata in attack_by_ip.items():
        if isinstance(adata, dict):
            logs = adata.get("logs", []); sl_count = adata.get("safeline_count", 0)
        else:
            logs = adata if isinstance(adata, list) else []; sl_count = len(logs)
        deny_cnt = 0
        for log in logs:
            action = safe_get(log, "action") or safe_get(log, "parsed.action", "")
            if action and "deny" in str(action).lower(): deny_cnt += 1
        if deny_cnt > 0:
            deny_ips.append((ip, adata, deny_cnt, sl_count, logs))
    deny_ips.sort(key=lambda x: x[3], reverse=True)
    total = len(deny_ips)
    if max_ips > 0 and len(deny_ips) > max_ips: deny_ips = deny_ips[:max_ips]
    logger.info(f"[deny v1.0] {total}个deny IP, 分析{len(deny_ips)}个")

    results = []
    for idx, (ip, adata, deny_cnt, sl_cnt, sl_logs) in enumerate(deny_ips):
        cached = nginx_by_ip.get(ip, [])
        if len(cached) < 100 and deny_cnt > 50:
            nginx_logs = query_nginx_paginated(es, ip, cfg, start_time, end_time, page_size)
        else:
            nginx_logs = cached
        if not nginx_logs: continue
        # 按 Nginx domain 字段分组
        logs_by_domain: Dict[str, list] = {}
        for log in nginx_logs:
            domain = clean_host(str(safe_get(log, "domain", "") or "")).strip()
            if not domain: domain = "__no_domain__"
            logs_by_domain.setdefault(domain, []).append(log)

        # 从 Safeline 日志中提取所有攻击类型（不依赖域名，因为不同系统域名字段可能不一致）
        sl_types = set()
        for l in sl_logs:
            at = safe_get(l, "attack_type") or safe_get(l, "parsed.attack_type", "")
            if at: sl_types.add(at)

        # 对 Nginx 中的每个域名独立分析
        # 不再要求域名严格匹配，只要 IP 被 Safeline deny 且 Nginx 有 2xx 就报告
        for domain_name, domain_logs in sorted(logs_by_domain.items()):
            if domain_name == "__no_domain__": continue

            # 只统计有攻击特征的 2xx 日志（排除正常业务请求如 CSS/JS/正常 API）
            success_2xx = [l for l in domain_logs
                           if str(safe_get(l, "status", "")).startswith("2")
                           and (detect_attack_patterns(safe_get(l, "request", "") or "")
                                or detect_attack_patterns(
                                    (safe_get(l, "request", "") or "").split()[1]
                                    if len((safe_get(l, "request", "") or "").split()) >= 2 else ""))]
            if not success_2xx: continue

            events, patterns_all, tables_all = [], set(), set()
            for log in domain_logs:
                req = safe_get(log, "request", "") or ""
                if not req: continue
                status = str(safe_get(log, "status", ""))
                # 兼容两种格式： "GET /path HTTP/1.1" 或 "/path"
                req_parts = req.split()
                if len(req_parts) >= 3:
                    method = req_parts[0]
                    url_full = req_parts[1]
                elif len(req_parts) == 1:
                    method = "GET"
                    url_full = req_parts[0]
                else:
                    method = "GET"
                    url_full = ""
                url_path = url_full.split("?")[0] if "?" in url_full else url_full
                matched = detect_attack_patterns(req) or detect_attack_patterns(url_full)
                for t in _re.findall(r'table=([^&]+)', req):
                    if t and t != 'no_table': tables_all.add(t)
                if matched or status.startswith("2"):
                    events.append({"time": str(safe_get(log, "@timestamp", ""))[:19],
                                   "method": method, "url": url_full[:250], "url_path": url_path[:120],
                                   "status": status, "attack_types": matched, "domain": domain_name,
                                   "body_bytes": safe_get(log, "body_bytes_sent", 0) or 0,
                                   "ua": str(safe_get(log, "client_agent", ""))[:80]})
                    patterns_all.update(matched)

            # 不跳过：即使 Nginx 无攻击特征，只要 Safeline 有 deny 且 Nginx 有 2xx，就是 deny 穿透
            # patterns_all 来自 detect_attack_patterns() 检测请求体，但攻击可能在查询参数中

            url_counter = Counter(e["url_path"] for e in events if e["status"].startswith("2"))
            vuln_url = url_counter.most_common(1)[0][0] if url_counter else "未识别"

            # 收集该域名在 Safeline 中的日志（如果域名在 SL 中存在）
            domain_sl_logs = [l for l in sl_logs
                              if clean_host(str(safe_get(l, "site_url") or safe_get(l, "parsed.site_url", "")
                                        or safe_get(l, "host") or safe_get(l, "parsed.host", ""))).strip() == domain_name]
            domain_sl_cnt = len(domain_sl_logs)

            all_types = list(sl_types | patterns_all)
            deny_count_all = deny_cnt  # 整个 IP 的 deny 次数（不同域名可能不在同一系统中记录）

            judgment = [
                f"Safeline({domain_name}): {domain_sl_cnt}条攻击, 该IP总计{deny_cnt}次deny ({sl_cnt}条)",
                f"Nginx({domain_name}): {len(success_2xx)}次2xx成功 (共{len(domain_logs)}条)",
                f"攻击类型: {', '.join(all_types[:5]) or '未知'}",
            ]
            if tables_all: judgment.append(f"查询敏感表: {', '.join(list(tables_all)[:5])}")
            if domain_sl_cnt > 0:
                judgment.append("判定: WAF deny未拦截 → 攻击穿透到后端")
            else:
                judgment.append("判定: 该域名无Safeline记录，但IP被WAF deny且Nginx有2xx成功")

            risk = min((len(success_2xx)/max(deny_cnt,1))*40 + min(len(patterns_all)*5,20)
                       + (20 if tables_all else 0) + (10 if domain_sl_cnt == 0 else 0), 100)
            level = "critical" if risk >= 75 else "high" if risk >= 50 else "medium"

            # 提取 geo 信息
            result_geo = _get_geo_from_logs(domain_logs)
            
            results.append({
                "ip": ip, "bypass_type": "deny_passthrough",
                "safeline_deny_count": deny_cnt, "safeline_total": sl_cnt,
                "nginx_total": len(domain_logs), "nginx_success_2xx": len(success_2xx),
                "attack_types": all_types, "sensitive_tables": list(tables_all),
                "target_app": domain_name, "vulnerable_url": vuln_url,
                "risk_score": round(risk, 1), "risk_level": level,
                "judgment": judgment, "attack_events": events[:200],
                "domains": [domain_name],
                "attack_logs": sl_logs, "nginx_logs": domain_logs[:1000],
                "geo": result_geo,
                "stats": {
                    "attack_count": sl_cnt, "nginx_count": len(domain_logs),
                    "unique_attack_types": all_types, "risk_levels": [level],
                    "waf_actions": ["deny"], "response_statuses": [200]*len(success_2xx),
                    "request_paths": [vuln_url], "target_app": domain_name,
                    "primary_path": vuln_url, "judgment": judgment,
                    "bypass_indicators": {
                        "successful_attacks": len(success_2xx),
                        "deny_passthrough": True,
                        "data_leak_suspicious": len(tables_all) > 0,
                        "sensitive_table_count": len(tables_all),
                        "max_response_kb": max([safe_get(l, "body_bytes_sent", 0) or 0 for l in domain_logs[:100]])/1024,
                    }
                }
            })

    results.sort(key=lambda x: x["risk_score"], reverse=True)
    logger.info(f"[deny v1.0] ⚠️ {len(results)}个假拦截IP")
    for r in results[:5]:
        logger.info(f"  🔴 {r['ip']}: {r['risk_score']:.0f}分, deny={r['safeline_deny_count']}, "
                    f"2xx={r['nginx_success_2xx']}, {r['target_app']}")
    return results
