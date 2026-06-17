"""配置管理"""
import os
import argparse
from dotenv import load_dotenv


def load_config():
    # 从项目根目录加载 .env（已有环境变量优先）
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    load_dotenv(env_path, override=False)

    parser = argparse.ArgumentParser(description="Safeline Analyzer v1.0")
    parser.add_argument("-s", "--start-time", type=str, default=None)
    parser.add_argument("-e", "--end-time", type=str, default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-ai", action="store_true")
    parser.add_argument("--pdf", action="store_true")
    parser.add_argument("--pdf-output", type=str, default=None)
    parser.add_argument("--max-deny-ips", type=int, default=None)
    parser.add_argument("--deny-page-size", type=int, default=None)
    parser.add_argument("--public-only", action="store_true",
                       help="只分析公网IP，排除内网10.x/172.16-31.x/192.168.x")
    parser.add_argument("--ai-sequential", action="store_true",
                       help="AI分析单循环（逐批顺序执行，避免显存溢出）")
    parser.add_argument("--ai-concurrency", type=int, default=None,
                       help="AI分析并发数（默认4，环境变量AI_CONCURRENCY覆盖）")
    args = parser.parse_args()

    return {
        "START_TIME": args.start_time or os.getenv("START_TIME"),
        "END_TIME": args.end_time or os.getenv("END_TIME"),
        "DRY_RUN": args.dry_run,
        "NO_AI": args.no_ai,
        "AI_SEQUENTIAL": args.ai_sequential,
        "EXPORT_PDF": args.pdf or os.getenv("EXPORT_PDF", "false").lower() == "true",
        "PDF_OUTPUT": args.pdf_output or os.getenv("PDF_OUTPUT", "/tmp/safeline_report.pdf"),
        "MAX_DENY_IPS": args.max_deny_ips if args.max_deny_ips is not None else int(os.getenv("MAX_DENY_IPS", "0")),
        "DENY_PAGE_SIZE": args.deny_page_size if args.deny_page_size is not None else int(os.getenv("DENY_PAGE_SIZE", "1000")),
        "PUBLIC_ONLY": args.public_only or os.getenv("PUBLIC_ONLY", "false").lower() == "true",
        "ES_HOST": os.getenv("ES_HOST", "http://192.168.6.6:9200"),
        "ES_USER": os.getenv("ES_USER", "elastic"),
        "ES_PASSWORD": os.getenv("ES_PASSWORD", ""),
        "ES_VERIFY_CERTS": os.getenv("ES_VERIFY_CERTS", "false").lower() == "true",
        "AI_PROVIDER": os.getenv("AI_PROVIDER", "openai"),
        "AI_BASE_URL": os.getenv("AI_BASE_URL", ""),
        "AI_API_KEY": os.getenv("AI_API_KEY", ""),
        "AI_TIMEOUT": int(os.getenv("AI_TIMEOUT", "180")),
        "AI_TEMPERATURE": float(os.getenv("AI_TEMPERATURE", "0.1")),
        "AI_MODEL": os.getenv("AI_MODEL", "qwen3.6-35b"),
        "AI_CONCURRENCY": args.ai_concurrency if args.ai_concurrency is not None else int(os.getenv("AI_CONCURRENCY", "4")),
        "AI_BATCH_SIZE": int(os.getenv("AI_BATCH_SIZE", "3")),
        "AI_MAX_TOKENS": int(os.getenv("AI_MAX_TOKENS", "8192")),
        "AI_CONTEXT_LENGTH": int(os.getenv("AI_CONTEXT_LENGTH", "262144")),
        "FEISHU_WEBHOOK": os.getenv("FEISHU_WEBHOOK", ""),
        "FEISHU_SECRET": os.getenv("FEISHU_SECRET", ""),
        "FEISHU_SEND": os.getenv("FEISHU_SEND", "true").lower() == "true",
        # 企业微信通知
        "WECHAT_SEND": os.getenv("WECHAT_SEND", "false").lower() == "true",
        "WECHAT_WEBHOOK": os.getenv("WECHAT_WEBHOOK", ""),
        "MAX_IPS_TO_ANALYZE": int(os.getenv("MAX_IPS_TO_ANALYZE", "200")),
        "MAX_NGINX_LOGS_PER_IP": int(os.getenv("MAX_NGINX_LOGS_PER_IP", "5000")),
        "MAX_NGINX_LOGS": int(os.getenv("MAX_NGINX_LOGS", "50000")),
        "SAFELINE_INDICES": [idx.strip() for idx in os.getenv("SAFELINE_INDICES", "safeline-logs*").split(",")],
        "NGINX_INDICES": [idx.strip() for idx in os.getenv("NGINX_INDICES", "logstash-nginx-*").split(",")],
        # 报告标题配置（可从 .env 自定义）
        "REPORT_TITLE": os.getenv("REPORT_TITLE", "WAF安全分析报告"),
        "REPORT_TITLE_AI": os.getenv("REPORT_TITLE_AI", "雷池WAF+AI安全分析"),
        "REPORT_ORG": os.getenv("REPORT_ORG", "某某集团"),
        "REPORT_DEPT": os.getenv("REPORT_DEPT", "IT安全运营部"),
        # WAF 联动封禁
        "WAF_BLOCK_ENABLED": os.getenv("WAF_BLOCK_ENABLED", "false").lower() == "true",
        "WAF_HOST": os.getenv("WAF_HOST", ""),
        "WAF_API_TOKEN": os.getenv("WAF_API_TOKEN", ""),
        "WAF_IP_GROUP_ID": int(os.getenv("WAF_IP_GROUP_ID", "10")),
        "WAF_BLOCK_THRESHOLD": os.getenv("WAF_BLOCK_THRESHOLD", "high"),
         # 业务域名列表（判断业务域名攻击优先级）
        "BIZ_DOMAINS": [d.strip() for d in os.getenv("BIZ_DOMAINS", "test.com,test.cn").split(",")],
    }
