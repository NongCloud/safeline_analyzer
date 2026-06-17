# Safeline Analyzer — WAF 攻击绕过检测工具

## 功能

- 从 Elasticsearch 查询 Safeline 拦截日志，关联 Nginx 访问日志
- 自动检测 WAF deny 穿透、绕过、纯绕过等安全事件
- 规则引擎 + AI 深度分析（支持多厂商 LLM）
- 飞书 / 企业微信 Webhook 通知（支持规则引擎/AI 两种模板）
- WAF 联动封禁（基于 AI 应急响应建议自动封禁高危 IP）
- PDF 报告导出

## 快速开始

```bash
# 1. 配置环境变量
cp .env.example .env
# 编辑 .env，填入 ES 地址、AI 地址、飞书 Webhook 等

# 2. 激活虚拟环境
source myenv/bin/activate

# 3. 安装依赖
pip install -r requirements.txt

# 4. 运行分析（最近120分钟）
python main.py

# 5. 指定时间范围
python main.py -s "2026-06-17 00:00:00" -e "2026-06-17 23:59:59"

# 6. 导出 PDF
python main.py --pdf --pdf-output /tmp/report.pdf

# 7. 只看公网 IP
python main.py --public-only

# 8. 不启用 AI
python main.py --no-ai
```

## 环境要求

- Python 3.10+
- Elasticsearch 7.x / 8.x
- 网络可达 Safeline WAF API

## 配置说明

所有配置项均可在 `.env` 文件中设置（优先级：命令行 > 环境变量 > .env 文件）：

| 变量 | 说明 | 默认值 |
|------|------|--------|
| `START_TIME` | 开始时间（北京时间） | 默认120分钟前 |
| `END_TIME` | 结束时间（北京时间） | 默认当前时间 |
| `ES_HOST` | Elasticsearch 地址 | 内网地址 |
| `ES_USER` | ES 用户名 | elactis |
| `ES_PASSWORD` | ES 密码 | (空) |
| `ES_VERIFY_CERTS` | 验证 TLS 证书 | false |
| `AI_PROVIDER` | AI 提供商 (openai/deepseek/qwen/siliconflow/custom) | openai |
| `AI_BASE_URL` | AI API 基础 URL（不填则用 provider 默认） | (空) |
| `AI_API_KEY` | AI API Key | (空) |
| `AI_MODEL` | AI 模型名称 | qwen3.6-35b |
| `AI_CONCURRENCY` | AI 并发数 | 4 |
| `AI_MAX_TOKENS` | AI 最大 token | 8192 |
| `AI_CONTEXT_LENGTH` | AI 上下文长度（字符） | 262144 |
| `AI_TIMEOUT` | AI 请求超时（秒） | 180 |
| `AI_TEMPERATURE` | AI 温度值 | 0.1 |
| `FEISHU_WEBHOOK` | 飞书 Webhook URL | (空) |
| `FEISHU_SECRET` | 飞书签名密钥 | (空) |
| `FEISHU_SEND` | 是否发送飞书通知 | true |
| `WECHAT_SEND` | 是否发送企业微信通知 | false |
| `WECHAT_WEBHOOK` | 企业微信 Webhook URL | (空) |
| `REPORT_TITLE` | PDF/飞书报告标题 | WAF安全分析报告 |
| `REPORT_TITLE_AI` | AI 模板报告标题 | 雷池WAF+AI安全分析 |
| `REPORT_ORG` | 报告抬头组织名 | 某某集团 |
| `REPORT_DEPT` | 报告抬头部门名 | IT安全运营部 |
| `WAF_BLOCK_ENABLED` | 是否启用WAF联动封禁 | false |
| `WAF_HOST` | Safeline WAF 地址 | (空) |
| `WAF_API_TOKEN` | Safeline API Token | (空) |
| `SAFELINE_INDICES` | Safeline 日志索引（逗号分隔） | safeline-logs* |
| `NGINX_INDICES` | Nginx 日志索引（逗号分隔） | logstash-nginx-* |
| `WAF_IP_GROUP_ID` | Safeline IP组ID（查询见下方说明） | 10 |
| `WAF_BLOCK_THRESHOLD` | 封禁风险阈值 (low/medium/high/critical) | high |
| `EXPORT_PDF` | 是否导出 PDF | false |
| `PDF_OUTPUT` | PDF 输出路径 | /tmp/safeline_report.pdf |
| `MAX_IPS_TO_ANALYZE` | 最大分析 IP 数 | 200 |
| `MAX_NGINX_LOGS` | 最大 Nginx 日志数 | 50000 |
| `PUBLIC_ONLY` | 只分析公网 IP | false |

### AI 提供商

支持多种 AI 提供商（OpenAI 兼容接口），通过 `AI_PROVIDER` 选择：

| 值 | 提供商 | 默认 Base URL |
|----|--------|---------------|
| `openai` | OpenAI / vLLM / Ollama / 自定义 | 无（需配置 `AI_BASE_URL`） |
| `deepseek` | DeepSeek | `https://api.deepseek.com` |
| `qwen` | 阿里云通义千问 | `https://dashscope.aliyuncs.com/compatible-mode` |
| `dashscope` | 阿里云 DashScope | 同上 |
| `siliconflow` | 硅基流动 | `https://api.siliconflow.cn` |
| `custom` | 自定义 OpenAI 兼容 API | `AI_BASE_URL` |

设置 `AI_BASE_URL` 可覆盖任何提供商的默认地址。

### WAF 联动封禁

在 `.env` 中设置 `WAF_BLOCK_ENABLED=true` 并配置 `WAF_HOST` 和 `WAF_API_TOKEN` 后，
系统会自动封禁 AI 判定为真实攻击的高危 IP，调用 Safeline 开放 API 批量加入 IP 黑名单组。

**封禁条件：**
- 必须有 AI 分析结果（`ai_applied=true`）
- AI 判定不是误报（`is_false_positive=false`）
- AI 判定的风险等级 ≥ `WAF_BLOCK_THRESHOLD`（默认 `high`）
- 排除内网 IP（10.x, 172.16-31.x, 192.168.x 等）

**封禁结果会在消息通知中展示**，飞书/企微模板均会显示是否已联动封禁及封禁的 IP 列表。

**API 调用方式：**
```
POST {WAF_HOST}/api/open/ipgroup/append
Headers: X-SLCE-API-TOKEN, Content-Type: application/json
Body: { "ip_group_ids": [WAF_IP_GROUP_ID], "ips": [...] }
```

**获取 IP 组 ID：**
```bash
curl -sk "https://192.168.6.6:9443/api/open/ipgroup" \
  -H "X-SLCE-API-TOKEN: your_token" | python3 -m json.tool
```
返回结果中的 `id` 字段即为 IP 组 ID，将其填入 `WAF_IP_GROUP_ID`。

## Nginx 日志格式与解析规则

### Nginx 日志配置

项目关联 Nginx 访问日志进行攻击绕过分析，需确保 Nginx `log_format` 如下：

```nginx
log_format safeline_combined
  '$remote_addr - $remote_user [$time_local] "$request" '
  '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
  '$request_time $http_host $scheme $upstream_addr $ssl_protocol $request_length';
```

日志各字段说明：

| 位置 | Nginx 变量 | 字段名 | 说明 |
|------|-----------|--------|------|
| 1 | `$remote_addr` | client_ip | 客户端 IP |
| 2 | `-` | — | 固定字符 |
| 3 | `$remote_user` | client_user | 认证用户 |
| 4 | `[$time_local]` | timestamp | 请求时间 |
| 5 | `"$request"` | method / request / http_version | 请求行 |
| 6 | `$status` | status | HTTP 状态码 |
| 7 | `$body_bytes_sent` | body_bytes_sent | 响应体字节数 |
| 8 | `"$http_referer"` | http_url | Referer |
| 9 | `"$http_user_agent"` | client_agent | User-Agent |
| 10 | `$request_time` | request_time | 请求处理时间 |
| 11 | `$http_host` | domain | 请求域名 |
| 12 | `$scheme` | scheme | 协议 (http/https) |
| 13 | `$upstream_addr` | upstream_addr | 上游地址 |
| 14 | `$ssl_protocol` | ssl_protocol | SSL 协议版本 |
| 15 | `$request_length` | request_length | 请求总长度 |

### Logstash grok 解析规则

对应的 Logstash `patterns`（`httpd` 文件）：

```
HTTPD_COMMONLOG %{IPORHOST:client_ip} %{HTTPDUSER:ident} %{HTTPDUSER:client_user} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:mothod} %{NOTSPACE:request}(?: HTTP/%{NUMBER:http_version})?|%{DATA:rawrequest})" %{NUMBER:status} (?:%{NUMBER:body_bytes_sent}|-)
HTTPD_COMBINEDLOG %{HTTPD_COMMONLOG} %{QS:http_url} %{QS:client_agent} %{NUMBER:request_time} (%{IPORHOST:domain}|%{IPORHOST:domain}:%{NUMBER:port})
NGINX_COMBINEDLOG_SSL  %{HTTPD_COMBINEDLOG} %{NOTSPACE:scheme} (?:%{IPORHOST:upstream_addr}:%{NUMBER:upstream_port}|-) %{HOSTNAME:ssl_protocol}
NGINX_COMBINEDLOG  %{HTTPD_COMBINEDLOG} %{NOTSPACE:scheme} (?:%{IPORHOST:upstream_addr}|-)
```

ES 中的索引通过 `NGINX_INDICES` 配置，默认 `logstash-nginx-*`。

### 日志关联逻辑

工具通过以下流程关联 Safeline 拦截日志与 Nginx 访问日志：

1. 从 `SAFELINE_INDICES`（默认 `safeline-logs*`）拉取 deny 日志，获取攻击者 IP 和时间窗口
2. 从 `NGINX_INDICES`（默认 `logstash-nginx-*`）查询同一 IP 在同一时间段的 Nginx 访问日志
3. 对比 Safeline 的 deny 结果与 Nginx 的实际响应状态码，判断是否存在绕过：
   - **绕过（Bypass）**：Safeline deny，但 Nginx 返回 2xx（攻击成功到达后端）
   - **穿透（Passthrough）**：Safeline 放行（passthrough 模式），Nginx 返回 2xx
   - **纯绕过（Pure Bypass）**：Nginx 返回 2xx 但 Safeline 无对应 deny 记录

---

## Safeline 日志格式与解析规则

### Safeline 日志配置

Safeline 日志通过 Logstash Filebeat 采集，ES 索引为 `safeline-logs*`（通过 `SAFELINE_INDICES` 配置）。

### Logstash 解析配置

Safeline 日志通过 Logstash `grok` + `json` 插件解析，完整配置如下：

```ruby
filter {
    # 1. Grok 解析 — 提取 JSON 部分
    grok {
      match => {
        "message" => [
          "^%{SYSLOGTIMESTAMP:timestamp_prefix} %{HOSTNAME:hostname} %{DATA:process} %{GREEDYDATA:json_part}",
          "^{%{GREEDYDATA:json_part}}"
        ]
      }
    }

    # 2. JSON 解析
    if [json_part] {
      json {
        source => "json_part"
        target => "parsed"
        skip_on_invalid_json => true
      }
    }

    # 3. 时间戳解析
    if [timestamp_prefix] {
      date {
        match => [ "timestamp_prefix", "MMM dd HH:mm:ss", "MMM  d HH:mm:ss" ]
        target => "@timestamp"
        timezone => "Asia/Shanghai"
      }
    }

    # 4. 字段类型转换 + 清理
    mutate {
      convert => {
        "src_port"       => "integer"
        "dest_port"      => "integer"
        "req_start_time" => "integer"
        "req_detect_time"=> "integer"
        "lat"            => "float"
        "lng"            => "float"
      }
      remove_field => "req_detector_name"
      remove_field => "req_action"
      remove_field => "json_part"
      remove_field => "hostname"
    }

    # 5. User-Agent 解析
    if [user_agent] {
      useragent {
        source => "user_agent"
        target => "ua_parsed"
      }
    }

    # 6. 高风险标签
    if [risk_level] in ["high", "critical"] {
      mutate { add_tag => [ "high_risk" ] }
    }
}
```

### 解析流程说明

| 步骤 | 插件 | 作用 |
|------|------|------|
| 1 | `grok` | 从原始日志中提取 JSON 部分（支持 syslog 前缀和纯 JSON 两种格式） |
| 2 | `json` | 将提取的 JSON 解析为结构化字段，写入 `parsed` 字段 |
| 3 | `date` | 解析 syslog 时间戳为 `@timestamp`（时区：Asia/Shanghai） |
| 4 | `mutate` | 转换数值字段类型（端口→int，时间→int，经纬度→float），清理无用字段 |
| 5 | `useragent` | 解析 `user_agent` 字段，写入 `ua_parsed` |
| 6 | `mutate` | 对 `risk_level` 为 `high` 或 `critical` 的日志添加 `high_risk` 标签 |

### 关键 ES 字段

分析工具依赖的 Safeline 日志核心字段：

| 字段 | 类型 | 说明 |
|------|------|------|
| `@timestamp` | date | 日志时间 |
| `parsed.src_ip` | string | 源 IP |
| `parsed.src_port` | integer | 源端口 |
| `parsed.dest_ip` | string | 目的 IP |
| `parsed.dest_port` | integer | 目的端口 |
| `parsed.http_method` | string | HTTP 方法 |
| `parsed.uri` | string | 请求 URI |
| `parsed.http_host` | string | 请求主机 |
| `parsed.user_agent` | string | User-Agent |
| `parsed.risk_level` | string | 风险等级 (low/medium/high/critical) |
| `parsed.vuln_name` | string | 漏洞名称 |
| `parsed.action` | string | WAF 动作 (deny/drop/passthrough) |
| `parsed.status` | integer | HTTP 状态码 |
| `parsed.lat` / `parsed.lng` | float | 源 IP 经纬度 |

## 项目结构

```
safeline_analyzer/
├── main.py              # 主入口
├── config.py            # 配置管理（自动加载 .env）
├── core/
│   ├── analyzer.py      # 规则引擎分析
│   ├── detectors.py     # 核心检测模块
│   └── patterns.py      # 攻击特征模式库
├── data/
│   ├── es_client.py     # ES 客户端
│   └── utils.py         # 工具函数
├── ai/
│   ├── client.py        # 标准化 AI 客户端（多厂商兼容）
│   └── analyzer.py      # AI 深度分析
├── waf/
│   └── block.py         # WAF 联动封禁（从 AI 建议提取 IP）
├── templates/
│   ├── common.py        # 消息模板公共数据
│   ├── default.py       # 规则引擎报告模板（飞书）
│   ├── ai.py            # AI 分析报告模板（飞书）
│   └── wechat.py        # 企业微信通知模板
└── output/
    ├── output.py        # 控制台输出 + PDF
    └── notification.py  # 统一消息发送（飞书 + 企业微信）
```

## 许可证

本项目采用 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源协议。

You can copy, distribute, and modify the software under the terms of the GPL-3.0 License.
See the [LICENSE](LICENSE) file for more details.
