"""WAF 联动封禁模块 - 将攻击者 IP 加入 Safeline 黑名单

职责:
1. 从 AI 应急响应建议中提取需要封禁的 IP
2. 调用 Safeline 开放 API 批量封禁
3. 去重、限流、记录日志

前提: 必须在 AI 分析完成后执行，只封禁 AI 建议中明确提到的 IP
"""

import json
import logging
import requests
from typing import List, Dict

logger = logging.getLogger(__name__)

# 内网/保留 IP 前缀，排除这些不封禁
_PRIVATE_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "192.168.", "127.", "0.",
    "169.254.", "100.64.",
)


def _is_private_ip(ip: str) -> bool:
    """判断是否为内网/保留 IP"""
    return ip.startswith(_PRIVATE_PREFIXES)


def collect_block_ips(analyzed: List[Dict], cfg: dict) -> List[str]:
    """从 AI 分析结果中收集需要封禁的 IP

    规则:
    - 必须有 AI 分析结果 (ai_applied=True)
    - 风险等级 >= WAF_BLOCK_THRESHOLD (default: high)
    - 不是误报 (is_false_positive=false)
    - 排除内网 IP
    - 去重后返回 IP 列表

    Args:
        analyzed: 规则引擎分析结果列表
        cfg: 配置字典

    Returns:
        需要封禁的去重 IP 列表
    """
    threshold = cfg.get("WAF_BLOCK_THRESHOLD", "high")
    level_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    min_level = level_order.get(threshold, 2)

    ips = set()
    blocked_ips_detail = []

    for a in analyzed:
        # AI 结果可能嵌套在 analysis.ai_analysis 或直接在 ai_analysis
        ai = a.get("analysis", {}).get("ai_analysis", {}) or a.get("ai_analysis", {})
        if not ai.get("ai_applied"):
            continue

        # 如果是误报，跳过
        if ai.get("is_false_positive"):
            continue

        risk = ai.get("risk_level", "high")
        if level_order.get(risk, 2) < min_level:
            continue

        ip = a.get("ip")
        if ip and not _is_private_ip(ip):
            ips.add(ip)
            blocked_ips_detail.append({
                "ip": ip,
                "risk": risk,
                "app": a.get("app", ""),
            })

    logger.info(f"[WAF封禁] 从AI分析中收集到 {len(ips)} 个待封禁 IP (阈值={threshold})")
    return sorted(ips)


def block_ips_safeline(ips: List[str], cfg: dict) -> Dict:
    """调用 Safeline 开放 API 将 IP 加入黑名单

    API: POST {WAF_HOST}/api/open/ipgroup/append
    Headers: X-SLCE-API-TOKEN, Content-Type: application/json
    Body: { "ip_group_ids": [WAF_IP_GROUP_ID], "ips": [...] }

    Args:
        ips: IP 列表
        cfg: 配置字典

    Returns:
        { "success": bool, "blocked": int, "failed": int, "error": str, "ips": [...] }
    """
    if not ips:
        return {"success": True, "blocked": 0, "failed": 0, "error": "", "ips": []}

    waf_host = cfg.get("WAF_HOST", "")
    api_token = cfg.get("WAF_API_TOKEN", "")
    ip_group_id = cfg.get("WAF_IP_GROUP_ID", 10)

    if not waf_host or not api_token:
        logger.warning("[WAF封禁] 跳过: WAF_HOST 或 WAF_API_TOKEN 未配置")
        return {"success": False, "blocked": 0, "failed": 0, "error": "WAF_HOST 或 WAF_API_TOKEN 未配置", "ips": ips}

    url = f"{waf_host.rstrip('/')}/api/open/ipgroup/append"
    headers = {
        "X-SLCE-API-TOKEN": api_token,
        "Content-Type": "application/json",
    }
    payload = {
        "ip_group_ids": [ip_group_id],
        "ips": ips,
    }

    logger.info(f"[WAF封禁] 调用 Safeline API 封禁 {len(ips)} 个 IP -> {url}")
    logger.info(f"[WAF封禁] 请求 payload: {json.dumps(payload, ensure_ascii=False)}")

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=30, verify=False)
        logger.info(f"[WAF封禁] HTTP 响应: {resp.status_code}")

        try:
            data = resp.json()
            logger.info(f"[WAF封禁] API 响应体: {json.dumps(data, ensure_ascii=False)[:500]}")
        except Exception:
            data = {}
            logger.info(f"[WAF封禁] API 响应体(非JSON): {resp.text[:500]}")

        if resp.status_code == 200:
            # Safeline API 响应码有多种可能，尝试多个字段
            code = data.get("code")
            if code is None:
                code = data.get("status_code")
            if code is None:
                code = data.get("ret")

            msg = data.get("msg") or data.get("message") or data.get("error") or ""

            # code=0 表示成功（Safeline 标准），或者 code 不存在但 HTTP 200 也视为成功
            # code=1 或 code=3 可能表示 IP 已在组中（幂等，视为成功）
            if code is None or code in (0, 1, 3):
                logger.info(f"[WAF封禁] 成功: {len(ips)} 个 IP 已加入黑名单 (code={code}, group_id={ip_group_id})")
                return {"success": True, "blocked": len(ips), "failed": 0, "error": "", "ips": ips}
            else:
                logger.warning(f"[WAF封禁] API 返回异常: code={code}, msg={msg}")
                return {"success": False, "blocked": 0, "failed": len(ips), "error": f"API error: {code} {msg}", "ips": ips}
        else:
            logger.warning(f"[WAF封禁] HTTP {resp.status_code}: {resp.text[:500]}")
            return {"success": False, "blocked": 0, "failed": len(ips), "error": f"HTTP {resp.status_code}", "ips": ips}
    except Exception as e:
        logger.error(f"[WAF封禁] 请求异常: {e}")
        return {"success": False, "blocked": 0, "failed": len(ips), "error": str(e), "ips": ips}


def waf_block(analyzed: List[Dict], cfg: dict) -> Dict:
    """WAF 联动封禁入口

    Args:
        analyzed: 规则引擎分析结果
        cfg: 配置字典

    Returns:
        封禁结果字典，包含:
        - success: 是否成功
        - blocked: 成功封禁的IP数
        - failed: 封禁失败的IP数
        - error: 错误信息
        - ips: 实际尝试封禁的IP列表
    """
    if not cfg.get("WAF_BLOCK_ENABLED", False):
        logger.info("[WAF封禁] 未启用 (WAF_BLOCK_ENABLED=false)")
        return {"success": False, "blocked": 0, "failed": 0, "error": "未启用", "ips": []}

    ips = collect_block_ips(analyzed, cfg)
    if not ips:
        logger.info("[WAF封禁] 无需要封禁的 IP")
        return {"success": True, "blocked": 0, "failed": 0, "error": "", "ips": []}

    result = block_ips_safeline(ips, cfg)
    return result
