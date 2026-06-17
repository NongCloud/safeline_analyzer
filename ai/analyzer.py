"""AI 分析模块 - 调用 vLLM/OpenAI 兼容 API 进行深度安全分析

功能:
1. 按应用分组，每组独立调用 AI
2. 发送原始日志 + 关键统计（自动按大小分批）
3. 使用流式请求，避免大 prompt 超时
4. 智能提取 JSON 输出
"""
import json
import time
import re
import logging
import urllib.parse
import base64
from typing import Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from .client import chat_completion

logger = logging.getLogger(__name__)

# 单个 AI 请求最大字符数（可通过环境变量 AI_CONTEXT_LENGTH 或 config 覆盖，单位：字符）
DEFAULT_CONTEXT_LENGTH = 262144
# 每个批次最多处理的 IP 数（降到 2 降低显存压力，35B 模型并发 4 会 KV cache 溢出）
MAX_ITEMS_PER_BATCH = 4

def analyze_correlation(correlation: List[dict], cfg: dict) -> List[dict]:
    """
    调用 AI 对关联分析结果进行深度评估。
    每条 correlation 对象会被原地加上 ai_analysis 字段。
    """
    if cfg.get("NO_AI"):
        logger.info("[AI] 已禁用 (--no-ai)，跳过")
        return []

    ai_base_url = cfg.get("AI_BASE_URL", "").strip()
    ai_provider = cfg.get("AI_PROVIDER", "").strip()
    ai_api_key = cfg.get("AI_API_KEY", "").strip()
    if not ai_base_url and not ai_provider and not ai_api_key:
        logger.info("[AI] 未配置 AI 相关参数，跳过")
        return []

    model = cfg.get("AI_MODEL", "qwen3.6-35b")
    context_length = cfg.get("AI_CONTEXT_LENGTH", DEFAULT_CONTEXT_LENGTH)

    # 按应用分组
    groups: Dict[str, List[dict]] = {}
    for item in correlation:
        app = item["stats"].get("target_app", "unknown")
        groups.setdefault(app, []).append(item)

    # 每批 IP 数量硬上限（3，35B 模型 KV cache 有限）
    actual_batch = min(MAX_ITEMS_PER_BATCH, 3)

    # 收集所有批次任务：(app, batch_items)
    all_tasks = []
    for app, items in groups.items():
        batch_groups = _split_if_needed(items, app, context_length)
        for batch_idx, batch_items in enumerate(batch_groups):
            for i in range(0, len(batch_items), actual_batch):
                all_tasks.append((app, batch_items[i:i + actual_batch]))

    max_workers = cfg.get("AI_CONCURRENCY", 4)
    logger.info(f"[AI] 共 {len(all_tasks)} 个批次，每批最多 {actual_batch} 个IP，并发度 {max_workers}")
    start_time = time.time()
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(_analyze_batch, batch_items, app, cfg): app
            for app, batch_items in all_tasks
        }
        for future in as_completed(futures):
            app = futures[future]
            try:
                future.result()  # 如果有异常会在这里抛出
            except Exception as e:
                logger.error(f"[AI] {app} 分析失败: {e}")
    
    elapsed = time.time() - start_time
    logger.info(f"[AI] 所有批次完成，耗时 {elapsed:.1f}秒")

    return correlation


def _split_if_needed(items: List[dict], app: str, context_length: int = DEFAULT_CONTEXT_LENGTH) -> List[List[dict]]:
    """
    如果数据量超过上下文窗口，按 IP 分批。
    """
    total_chars = sum(_estimate_size(item) for item in items)
    if total_chars <= context_length:
        return [items]

    batch_groups = []
    current_batch = []
    current_chars = 0
    for item in items:
        item_chars = _estimate_size(item)
        if current_batch and current_chars + item_chars > context_length:
            batch_groups.append(current_batch)
            current_batch = [item]
            current_chars = item_chars
        else:
            current_batch.append(item)
            current_chars += item_chars
    if current_batch:
        batch_groups.append(current_batch)

    logger.info(f"[AI] {app} 数据量 {total_chars} 字符，拆分为 {len(batch_groups)} 批")
    return batch_groups


def _estimate_size(item: dict) -> int:
    """估算一个 IP 分析对象占用的字符数"""
    nginx = item.get("nginx_logs", [])
    attack = item.get("attack_logs", [])
    return len(nginx) * 200 + len(attack) * 200


def _analyze_batch(items: List[dict], app: str, cfg: dict):
    """分析一批 IP 的攻击数据"""
    # 每个 IP 最多取 20 条 Nginx 日志，10 条攻击日志（之前 50/30 太多了，导致 prompt 过大截断）
    for item in items:
        logs = item.get("attack_logs", [])
        item["attack_logs"] = logs[:10]
        logs = item.get("nginx_logs", [])
        item["nginx_logs"] = logs[:20]

    payload_text = _build_payload(items)
    prompt = _build_prompt(payload_text, app)

    ip_list = [item.get("ip", "unknown") for item in items]
    ip_tag = ", ".join(ip_list)

    messages = [
        {
            "role": "system",
            "content": (
                "你是高级网络安全分析师，专精 WAF 日志深度分析。"
                "输出格式：JSON 数组，严格匹配输入中每个 IP 一条记录。"
                "字段：ip(字符串), risk_level(英文: critical/high/medium/low), "
                "risk_assessment(200字以内风险评估), "
                "suggestions(3-5条具体建议)。"
                "只输出 JSON，不要其他文字。"
            ),
        },
        {"role": "user", "content": prompt},
    ]

    full_response = ""
    try:
        full_response = chat_completion(messages, cfg)

        if not full_response:
            logger.error(f"[AI] {app} [{ip_tag}] 返回空响应 | "
                        f"可能原因: 上下文超限/模型崩溃/网络中断")
            raise ValueError("AI 返回空响应")

        ai_json = _parse_ai_response(full_response)
        if ai_json and isinstance(ai_json, list):
            for i, item in enumerate(items):
                if i < len(ai_json):
                    entry = ai_json[i]
                    item["ai_analysis"] = {
                        "risk_level": entry.get("risk_level", "high"),
                        "risk_assessment": entry.get("risk_assessment", ""),
                        "suggestions": entry.get("suggestions", []),
                        "ai_applied": True,
                    }
                    logger.info(
                        f"[AI] {item['ip']} [{app}] risk={entry.get('risk_level')} "
                        f"| {entry.get('risk_assessment', '')[:60]}"
                    )
                else:
                    item["ai_analysis"] = {"ai_applied": False,
                                          "ai_reason": "ai返回条目不足"}
        else:
            # 详细记录无法解析的原因
            logger.error(f"[AI] {app} [{ip_tag}] 无法解析 AI 响应 "
                        f"| 响应长度={len(full_response)} | "
                        f"响应内容[:300]={full_response[:300]!r} | "
                        f"可能原因: LLM未返回JSON/格式不符/被安全拦截")
            for item in items:
                item["ai_analysis"] = {"ai_applied": False,
                                      "ai_reason": "无法解析响应"}

    except Exception as e:
        logger.error(f"[AI] {app} [{ip_tag}] 分析失败: {type(e).__name__}: {e}")
        for item in items:
            item["ai_analysis"] = {"ai_applied": False, "ai_reason": str(e)}


def _is_readable_text(s: str) -> bool:
    """判断字符串是否可读文本（ASCII可打印字符占比 > 80%）"""
    if len(s) <= 3:
        return False
    readable = sum(1 for c in s if 32 <= ord(c) < 127 or c in '\n\r\t')
    return readable / len(s) > 0.8


def _try_base64_decode(s: str) -> str:
    """尝试 Base64 解码，成功且结果可读则返回，否则返回原字符串"""
    # 快速判断：如果字符串包含非 Base64 字符（括号、引号、斜杠等），跳过
    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    non_b64 = sum(1 for c in s if c not in b64_chars)
    if non_b64 > len(s) * 0.1 and non_b64 >= 2:
        # 超过 10% 且至少 2 个非 base64 字符 → 不是 base64
        return s

    try:
        padded = s + "=" * (4 - len(s) % 4) if len(s) % 4 else s
        raw_bytes = base64.b64decode(padded, validate=False)
        decoded = raw_bytes.decode("utf-8", errors="ignore")
        if _is_readable_text(decoded):
            return decoded
    except Exception:
        pass
    return s


def _decode_payload(raw: str) -> str:
    """解码 Safeline req_payload：URL 编码 + Base64（支持任意嵌套组合）"""
    if not raw:
        return ""
    result = str(raw)

    # 交替尝试 URL 解码和 Base64 解码，最多 8 轮
    for _round in range(8):
        # 先 URL 解码（直到稳定）— 用 unquote_plus 处理 + 编码
        for _ in range(3):
            decoded = urllib.parse.unquote_plus(result)
            if decoded == result:
                break
            result = decoded

        # 再 Base64 解码
        new_result = _try_base64_decode(result)
        if new_result != result:
            result = new_result
        else:
            break  # 都无法再解码，提前退出

    return result


def _extract_decoded_payloads(attack_logs: list) -> list:
    """从攻击日志提取 req_payload 并解码，去重取前 20 条"""
    payloads = {}
    for log in attack_logs:
        raw = log.get("req_payload") or log.get("parsed", {}).get("req_payload")
        if not raw:
            continue
        decoded = _decode_payload(raw)
        key = decoded[:200] if len(decoded) > 200 else decoded
        if key not in payloads:
            payloads[key] = {
                "attack_type": log.get("attack_type") or log.get("parsed", {}).get("attack_type", ""),
                "url": (log.get("urlpath") or log.get("parsed", {}).get("urlpath") or ""),
                "raw_payload": str(raw)[:500],
                "decoded_payload": decoded[:1000],
            }
    return list(payloads.values())[:20]


def _build_payload(items: List[dict]) -> str:
    """构建包含原始日志和解码 payload 的 payload（自动截断超大数据）"""
    compressed = []
    for item in items:
        stats = item.get("stats", {})
        nginx_logs = item.get("nginx_logs", [])[:200]
        attack_logs = item.get("attack_logs", [])[:50]

        # 提取敏感表信息
        sensitive_tables = []
        for log in attack_logs[:20]:
            parsed = log.get("parsed", {})
            tables = parsed.get("sensitive_tables", []) or parsed.get("tables", [])
            if tables and isinstance(tables, list):
                for t in tables[:5]:
                    if t not in sensitive_tables:
                        sensitive_tables.append(t)

        # 提取 Nginx 响应统计
        status_counter = {}
        total_bytes = 0
        for log in nginx_logs:
            status = str(log.get("status", ""))
            status_counter[status] = status_counter.get(status, 0) + 1
            try:
                total_bytes += int(log.get("body_bytes_sent", 0) or 0)
            except (ValueError, TypeError):
                pass

        # 提取解码后的攻击载荷
        decoded_payloads = _extract_decoded_payloads(attack_logs)

        compressed.append({
            "ip": item.get("ip", ""),
            "target_app": stats.get("target_app", ""),
            "primary_path": stats.get("primary_path", ""),
            "domains_safeline": stats.get("domains_safeline", []),
            "safeline_stats": {
                "attack_count": stats.get("attack_count", 0),
                "unique_attack_types": stats.get("unique_attack_types", []),
                "risk_levels": stats.get("risk_levels", []),
                "waf_actions": stats.get("waf_actions", []),
            },
            "sensitive_tables": sensitive_tables,
            "nginx_summary": {
                "total_logs": len(nginx_logs),
                "status_codes": status_counter,
                "total_bytes": total_bytes,
            },
            "decoded_payloads": decoded_payloads,
            "nginx_logs_sample": nginx_logs[:50],
            "attack_logs_sample": attack_logs[:30],
        })
    return json.dumps(compressed, ensure_ascii=False, indent=2)


def _build_prompt(payload_text: str, app: str) -> str:
    lines = [
        f"分析以下针对 **{app}** 的攻击数据，输出 JSON 数组。",
        "",
        "输入包含每个 IP 的 Safeline 攻击日志、Nginx 访问日志、以及解码后的攻击载荷。",
        "输出格式：JSON 数组，与输入中每个 IP 一一对应。",
        "",
        "每个对象必须包含:",
        '- "ip": "IP地址"（必须与输入一致）',
        '- "risk_level": "critical|high|medium|low"（英文）',
        '- "risk_assessment": "风险评估(200字以内，说明攻击性质、成功情况、影响范围、是否误报)"',
        '- "is_false_positive": true/false（是否误报）',
        '- "is_app_development_issue": true/false（是否是应用开发问题而非恶意攻击）',
        '- "suggestions": ["建议1", "建议2", "建议3"]',
        "",
        "⚠️ Safeline 低置信度告警（Safeline 标记为 info_leak/encoding_bypass 的）通常是误报，直接标记为 is_false_positive=true：",
        "- info_leak：Safeline 对正常 URL 参数、静态文件路径的误报（如 /css/、/js/、/polling、/collector）",
        "- encoding_bypass：仅 URL 编码的普通请求，不是真正的编码绕过攻击",
        "- unknown：自定义规则拦截（如/限制python请求头、/自定义黑名单封禁等），需要结合规则名称判断",
        "- 静态资源请求（如 *.css、*.js、*.png）→ is_false_positive=true",
        "",
        "以下情况通常是**应用开发问题**（is_app_development_issue=true），而非恶意攻击：",
        "- 使用系统标准 API（如 JeecgBoot / Nacos 管理接口）进行正常业务调用",
        "- 请求路径包含 /api/ 且参数符合 API 规范（如 testConnection、addUserAndLogin、query 等）",
        "- 请求内容看起来像正常的业务数据提交（用户名+密码、查询参数、表单数据）",
        "- WAF 标记为 'application_logic' 或 'api_abuse' 而非 SQL 注入/命令注入",
        "- 攻击载荷解码后是清晰的结构化数据（JSON/XML/表单），而非混淆的攻击语句",
        "",
        "以下情况是**真实恶意攻击**（is_app_development_issue=false）：",
        "- 解码后的 payload 包含 SQL 关键字（SELECT/UNION/INSERT/DROP/EXEC 等）用于非业务目的",
        "- 包含命令注入特征（/bin/sh、&&、|、;、`）尝试执行系统命令",
        "- 尝试读取敏感配置（/etc/passwd、Windows 系统文件、数据库配置文件）",
        "- 包含恶意代码（eval、exec、Runtime、ProcessBuilder、Python/JSP Webshell）",
        "- 尝试遍历目录、扫描端口、探测漏洞（/admin、/manager、.env、wp-admin）",
        "- 解码后是恶意的 SQL 语句、XSS 脚本、模板注入表达式（{{7*7}}）",
        "",
        "判断规则:",
        "- 有敏感数据查询(Nacos/用户表/财务表/配置)且Nginx有2xx成功 → critical",
        "- 真实恶意攻击（命令注入/代码执行/SQL注入）且Nginx有2xx成功 → critical",
        "- WAF deny但Nginx大量2xx成功(>50) → high",
        "- WAF deny且少量2xx成功(1-50) → high 或 medium",
        "- 扫描探测但Nginx全部拦截(403/404/503) → medium",
        "- 应用开发问题（误报）→ low 或 medium（说明是开发不规范）",
        "- 少量试探未成功 → low",
        "- Safeline 低置信度告警（info_leak/encoding_bypass）→ low（标记为 is_false_positive=true）",
        "",
        "分析步骤：",
        "1. 先看 Safeline 标记的 attack_type，如果是 info_leak/encoding_bypass → 直接标记为 is_false_positive=true",
        "2. 如果是 unknown，先看规则名称（rule_id/policy_rule_hit_name），自定义规则（如限制python请求头/自定义黑名单）→ is_false_positive=true",
        "3. 再看 decoded_payloads 中解码后的攻击载荷内容",
        "4. 判断是正常 API 调用还是恶意攻击语句",
        "5. 结合 Nginx 响应状态码判断是否成功",
        "6. 给出风险评估和缓解建议",
        "",
        "数据:",
        payload_text,
    ]
    return "\n".join(lines)

def _parse_ai_response(text: str) -> Optional[List[dict]]:
    """从 LLM 响应中提取 JSON 数组，自动修复截断"""
    text = text.strip()
    if not text:
        return None

    # 1. 直接解析
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return [data]
    except json.JSONDecodeError:
        pass

    # 2. 提取代码块
    m = re.search(r'```(?:json)?\s*\n?(.*?)```', text, re.DOTALL)
    if m:
        try:
            data = json.loads(m.group(1))
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass

    # 3. 找最外层 [] 并尝试补全缺失的闭合括号
    start = text.find('[')
    if start == -1:
        return None

    json_str = text[start:]
    
    # 策略A：直接补全 } 和 ]
    for _ in range(5):
        open_b = json_str.count('{') - json_str.count('}')
        open_bk = json_str.count('[') - json_str.count(']')
        fixed = json_str + '}' * max(0, open_b) + ']' * max(0, open_bk)
        try:
            data = json.loads(fixed)
            if isinstance(data, list):
                return data
            if isinstance(data, dict):
                return [data]
        except json.JSONDecodeError:
            pass

    # 策略B：字符串中间截断修复 — 处理 "value 在字符串中间断了的情况
    fixed2 = _repair_truncated_json(json_str)
    if fixed2:
        for _ in range(5):
            open_b = fixed2.count('{') - fixed2.count('}')
            open_bk = fixed2.count('[') - fixed2.count(']')
            fixed = fixed2 + '}' * max(0, open_b) + ']' * max(0, open_bk)
            try:
                data = json.loads(fixed)
                if isinstance(data, list):
                    return data
                if isinstance(data, dict):
                    return [data]
            except json.JSONDecodeError:
                break

    return None


def _repair_truncated_json(json_str: str) -> Optional[str]:
    """修复字符串中间被截断的 JSON（如 "value... 缺闭合引号）
    核心：扫描每个 "key": "value 模式，遇到不闭合的值就截断补引号
    """
    result = []
    i = 0
    while i < len(json_str):
        if json_str[i] == '"':
            # 开始一个字符串
            # 找闭合引号（跳过 \\ 转义）
            j = i + 1
            found = False
            while j < len(json_str):
                if json_str[j] == '\\' and j + 1 < len(json_str):
                    j += 2
                    continue
                if json_str[j] == '"':
                    found = True
                    break
                j += 1
            if found:
                # 完整字符串，直接保留
                result.append(json_str[i:j + 1])
                i = j + 1
            else:
                # 不完整的字符串值 → 截取前 100 字符，用 "..." 替代尾部
                raw = json_str[i + 1:j].replace('\\', '')
                if len(raw) > 100:
                    raw = raw[:100] + '...'
                result.append(f'"{raw}"')
                i = j if j < len(json_str) else len(json_str)
        else:
            result.append(json_str[i])
            i += 1
    return ''.join(result)
