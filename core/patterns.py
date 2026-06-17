"""攻击特征模式库 — 16 类攻击正则 + 敏感表/UA检测"""
import re as _re

ATTACK_PATTERNS = {
    "sql_injection": [
        r"(?i)(union\s+select|select\s+.*\s+from|insert\s+into|delete\s+from|drop\s+table)",
        r"(?i)(or\s+1\s*=\s*1|and\s+1\s*=\s*1|'\s*or\s*'|'\s*and\s*')",
        r"(?i)(exec\s*\(|execute\s*\(|xp_cmdshell|sp_executesql)",
        r"(?i)(sleep\s*\(|benchmark\s*\(|waitfor\s+delay)",
        r"(?i)(information_schema|sys\.|mysql\.|pg_)",
        r"(?i)(concat\s*\(|group_concat\s*\(|load_file\s*\()",
        r"(?i)(;\s*(select|insert|update|delete|drop|alter|create))",
    ],
    "xss": [
        r"(?i)(<\s*script|javascript\s*:|on(load|error|click|mouseover)\s*=)",
        r"(?i)(document\.(cookie|write|location)|eval\s*\(|alert\s*\()",
        r"(?i)(<\s*img[^>]+onerror|<\s*svg[^>]+onload|<\s*iframe)",
        r"(?i)(string\.fromcharcode|atob\s*\(|unescape\s*\()",
    ],
    "path_traversal": [
        r"(\.\./|\.\.\\)",
        r"(?i)(%2e%2e|\.%2e|%2e\.|\.\.%2f|%2e%2e%2f)",
        r"(?i)(/etc/(passwd|shadow|hosts)|/proc/self|/windows/system32)",
        r"(?i)(\.\./\.\./\.\./\.\.|\.{4,})",
    ],
    "command_injection": [
        r"(?i)(;\s*(cat|ls|whoami|id|uname|wget|curl|nc|bash|sh)\b)",
        r"(?i)(\|\s*(cat|ls|whoami|id|uname|wget|curl|nc|bash|sh)\b)",
        r"(`[^`]*`|\$\([^)]*\))",
        r"(?i)(/bin/(bash|sh|zsh|dash)|cmd\.exe|powershell)",
    ],
    "rce": [
        r"(?i)(\{[^}]*7[^}]*7[^}]*\}|\{[^}]*\*[^}]*\})",
        r"(?i)(eval\s*\(|exec\s*\(|system\s*\(|passthru\s*\()",
        r"(?i)(subprocess|os\.system|os\.popen|popen\s*\()",
        r"(?i)(__import__\s*\(|import\s+os|import\s+subprocess)",
    ],
    "lfi_rfi": [
        r"(?i)(php://filter|php://input|data://|expect://)",
        r"(?i)(file\s*=\s*https?://|include\s*=\s*https?://)",
        r"(?i)(/var/log/|/tmp/|/dev/|/boot/)",
    ],
    "encoding_bypass": [
        r"(?i)(%25[0-9a-f]{2}|%25%)",
        r"(?i)(base64_decode|atob|urldecode\s*\()",
        r"(%00|&#x[0-9a-f]+;)",
        r"(?i)(%c0%ae|%c0%af|%ef%bc%87)",
    ],
    "http_method_abuse": [
        r"^(TRACE|CONNECT|PROPFIND|MKCOL|COPY|MOVE|LOCK|UNLOCK)\s",
    ],
    "sensitive_file_access": [
        r"(?i)(/\.env$|/\.git(?:/|$)|/\.svn(?:/|$))",
        r"(?i)(/web\.config|/wp-config\.php|/configuration\.ini)",
        r"(?i)(/\.DS_Store|/Thumbs\.db|/id_DSA\.pub)",
        r"(?i)(/\.git/config$|/\.env\.production$|/\.env\.local$)",
    ],
    "webshell_access": [
        r"(?i)(c99|r57|b374k|weevely|antSword|Behinder)",
        r"(?i)(cmd=\s*\w+|pass=\s*\w+|eval\s*\(base64_decode)",
        r"(?i)(\$_GET\[\$\w\]|\$_POST\[\$\w\]|assert\s*\(|create_function)",
    ],
    "jeecgboot_query_table": [
        r"(?i)(queryTableData\?.*table=)",
        r"(?i)(/api/iot/queryTableData)",
    ],
    "nacos_config_theft": [
        r"(?i)(table\s*=\s*nacos\.config_info)",
        r"(?i)(table\s*=\s*nacos_config_info)",
        r"(?i)(table\s*=\s*nacos\.config)",
        r"(?i)(table\s*=\s*xxl_job\.)",
        r"(?i)(table\s*=\s*application_config|table\s*=\s*app_config)",
        r"(?i)(table\s*=\s*database_config|table\s*=\s*db_config)",
    ],
    "sql_injection_variant": [
        r"(?i)(table\s*=.*\+\s*WHERE\s+)",
        r"(?i)(table\s*=.*\+\s*\+)",
        r"(?i)(condition\s*=\s*id%3D|condition\s*=\s*id=)",
    ],
    "backdoor_account": [
        r"(?i)(/api/sys/addUserAndLogin)",
        r"(?i)(/api/sys/createUser)",
        r"(?i)(/api/sys/resetPassword)",
    ],
}

# 正常业务 API（不应作为攻击检测，仅作为背景信息）
NORMAL_API_PATHS = [
    "/api/sys/addUser",
    "/api/sys/addSysUser",
    "/api/sys/updateUser",
    "/api/jeecg-system/",
    "/api/sys/dict/",
    "/api/jeecg-boot/",
    "/api/sys/login",
    "/api/sys/dict/getByDictCode",
    "/api/sys/getEncryptedString",
    "/api/sys/user/sendVerifyCode",
    "/api/sys/user/forgetPass",
    "/api/sys/user/resetPass",
]

# 仅匹配 URL 路径的误报模式（需要结合 req_payload 或 Nginx 响应体才能判定为攻击）
# 如果 Nginx 返回 2xx 且 payload 是正常业务数据，则是误报
MILD_PATHS = {
    # 仅路径匹配，不一定构成攻击
    "backdoor_account": [
        "/api/sys/addUser",
        "/api/sys/addSysUser",
        "/api/sys/createUser",
        "/api/sys/updateUser",
        "/api/sys/resetPassword",
    ],
    "jeecgboot_query_table": [
        "/api/sys/dict/queryTableData",
        "/api/iot/queryTableData",
    ],
    "sensitive_file_access": [
        "/.env",
        "/.git",
        "/.env.bak",
    ],
}

SENSITIVE_TABLES = [
    "nacos.config_info", "nacos_config_info", "nacos.config",
    "xxl_job.xxl_job_info", "xxl_job.xxl_job_group",
    "application_config", "app_config", "database_config", "db_config",
    "sys_config", "sys_user", "sys_role", "sys_menu",
    "config_info", "config", "secret", "credential", "password",
]

SUSPICIOUS_USER_AGENTS = [
    r"(?i)(sqlmap|nikto|nmap|masscan|burpsuite|dirbuster|gobuster|wfuzz)",
    r"(?i)(python-requests|python-urllib|go-http-client|java/|libwww-perl)",
    r"(^$|^\-\s*$)",
]


def detect_attack_patterns(request_line: str) -> list:
    """检测攻击特征，返回匹配的攻击类型列表"""
    if not request_line:
        return []
    matched = []
    for attack_type, patterns in ATTACK_PATTERNS.items():
        for pattern in patterns:
            if _re.search(pattern, request_line):
                matched.append(attack_type)
                break
    return matched


def is_normal_api_path(path: str) -> bool:
    """判断 URL 路径是否为正常业务 API（非攻击路径）"""
    if not path:
        return False
    for normal in NORMAL_API_PATHS:
        if path.startswith(normal):
            return True
    return False


def is_mild_pattern(attack_type: str, request_line: str) -> bool:
    """
    判断是否为轻度模式（仅路径匹配，需要进一步判断）
    轻度模式：可能误报，需要结合 payload 或响应内容判定
    """
    if attack_type not in MILD_PATHS:
        return False
    # 提取路径
    parts = request_line.split()
    if len(parts) < 2:
        return False
    path = parts[1].split("?")[0]
    for mild_path in MILD_PATHS[attack_type]:
        if path.startswith(mild_path) or path == mild_path:
            return True
    return False


def detect_suspicious_ua(user_agent: str) -> bool:
    """检测可疑 User-Agent"""
    if not user_agent:
        return True
    for pattern in SUSPICIOUS_USER_AGENTS:
        if _re.search(pattern, user_agent):
            return True
    return False


def detect_http_method_anomaly(request_line: str) -> bool:
    """检测异常 HTTP 方法"""
    if not request_line:
        return False
    method = request_line.split()[0].upper() if request_line.split() else ""
    return method in ("TRACE", "CONNECT", "PROPFIND", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK")


def classify_vulnerability(attack_types: list, url: str) -> str:
    """根据攻击类型生成漏洞名称"""
    s = " ".join(attack_types).lower() + " " + url.lower()
    if "jeecgboot_query_table" in attack_types or "querytabledata" in s:
        return "JeecgBoot任意表查询"
    if "nacos_config_theft" in attack_types or "config_info" in s:
        return "Nacos配置信息窃取"
    if "backdoor_account" in attack_types or "adduserandlogin" in s:
        return "后门账户创建(addUserAndLogin)"
    if "sql_injection" in attack_types or "sql_injection_variant" in attack_types:
        return "SQL注入攻击"
    if "rce" in attack_types or "command_injection" in attack_types:
        return "远程命令执行(RCE)"
    if "xss" in attack_types:
        return "XSS跨站脚本"
    if "path_traversal" in attack_types:
        return "路径遍历攻击"
    if "lfi_rfi" in attack_types:
        return "本地/远程文件包含"
    if "webshell_access" in attack_types:
        return "Webshell访问"
    if "sensitive_file_access" in attack_types:
        return "敏感文件访问"
    if attack_types:
        return f"{attack_types[0]}攻击"
    return "WAF deny穿透(攻击到达后端)"


def is_real_attack(attack_types: list, request_line: str) -> bool:
    """
    判断是否为真正的恶意攻击（而非正常业务调用）
    
    规则:
    - 纯路径匹配（mild）且无实际攻击载荷 → 可能误报
    - 包含 SQL 注入、命令注入、RCE、XSS 等 → 真实攻击
    - JeecgBoot 管理接口正常调用 → 可能误报
    - Nacos 配置接口查询 → 需要结合 payload 判断
    """
    if not attack_types:
        return False
    
    # 高危险类型 → 一定是攻击
    high_risk = {"sql_injection", "xss", "command_injection", "rce", "path_traversal",
                 "lfi_rfi", "webshell_access"}
    if any(t in high_risk for t in attack_types):
        return True
    
    # 路径匹配但可能是正常 API
    mild_types = {"backdoor_account", "jeecgboot_query_table", "sensitive_file_access"}
    if all(t in mild_types for t in attack_types):
        return False  # 可能是正常业务
    
    # 混合类型：有路径匹配也有其他 → 保留
    return True
