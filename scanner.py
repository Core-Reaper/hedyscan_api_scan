#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
HedyScan API Scanner  作者：by_皓月
静态AST解析JS提取API路径 -> 静态为0时降级Puppeteer动态抓包 -> 输出 report.csv / summary.csv
用法: python scanner.py [--config config.yaml] [--targets targets.txt] [--output output]
"""
import argparse
import csv
import difflib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

import requests
import yaml
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
JS_DIR = os.path.join(BASE_DIR, "js")
AST_SCRIPT = os.path.join(JS_DIR, "ast_extractor.js")
DYN_SCRIPT = os.path.join(JS_DIR, "dynamic_capture.js")

MAX_JS_PER_TARGET = 500  # 单目标最多处理的JS数量，防止chunk无限膨胀

DEFAULT_CONFIG = {
    "concurrency": 5,
    "request_timeout": 15,
    "enable_dynamic": True,
    "puppeteer_wait_ms": 3000,
    "login_button_selector": "",
    "dynamic_auto_login": True,           # 动态阶段自动识别登录表单并用 mock 值提交，反推业务baseURL
    "dynamic_mock_user": "test",          # 自动登录使用的 mock 账号（不读取真实凭据）
    "dynamic_mock_pass": "test123",       # 自动登录使用的 mock 密码
    "dynamic_max_routes": 6,              # 登录后遍历的同源路由/链接数量上限，用于激发更多XHR
    "max_chunk_depth": 2,
    "max_js_size_kb": 20480,              # 单个JS体积上限(KB)，超出则跳过，避免超大bundle拖垮内存
    "max_inline_js": 60,                  # 单页最多处理的内联<script>块数
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",

    # ---- 未授权访问检测（可选，仅在已获授权的测试环境中开启） ----
    "enable_unauth_scan": False,          # 是否对提取出的接口做未授权访问检测
    "unauth_test_methods": ["GET"],       # 只对这些HTTP方法发起测试请求，避免误触发POST/DELETE等有副作用的操作
    "unauth_max_apis": 300,               # 单次运行最多测试的接口数量上限
    "unauth_min_body_len": 10,            # 响应体短于该长度时不参与"数据特征/相似度"判断，减少空响应误报
    "unauth_auth_headers": {},            # 已登录态的请求头，例如 {"Cookie": "xxx=yyy", "Authorization": "Bearer xxx"}；留空则不做"带认证/不带认证"对比
    # 命中以下关键词时，认为接口返回了真实业务数据（疑似未授权）。
    # 匹配对空白/大小写不敏感（"code": 0 也能命中 "code":0），可继续按目标实际情况增删。
    "unauth_data_keywords": [
        # 数据容器字段（列表/记录类）
        '"data"', '"list"', '"rows"', '"records"', '"items"',
        '"result"', '"results"', '"content"', '"details"',
        # 分页字段
        '"total"', '"totalcount"', '"totalelements"', '"totalpages"',
        '"pagenum"', '"pagesize"', '"pages"',
        # 成功信封（code/errno 为 0 或 200）
        '"code":0', '"code":"0"', '"code":200', '"code":"200"',
        '"errcode":0', '"errno":0', '"success":true', '"status":"ok"',
    ],

    # ---- 敏感信息泄露检测（从JS源码中提取密钥/口令/内网资产等） ----
    "enable_secret_scan": True,           # 是否开启敏感信息检测
    "secret_max_per_js": 200,             # 单个JS最多保留的敏感信息条数，防止噪声爆炸
    "secret_min_confidence": 40,          # 多特征置信度阈值(0-100)，低于此值直接降噪丢弃
}

# ---------------------------------------------------------------- 敏感信息检测
# 每条规则: (类型, 风险级别, 正则, 取值捕获组索引, 说明)
# 捕获组索引: 0=整个匹配; >0=取该分组(用于"key=value"这类只想保留 value 的场景)
SECRET_RULES = [
    # --- 高危：云厂商/平台密钥、凭证文件、连接串 ---
    ("AWS AccessKey ID", "高危", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0, "AWS 访问密钥ID"),
    ("AWS SecretKey", "高危", re.compile(r"""(?i)aws[_\-]?(?:secret|sk)[_\-]?(?:access)?[_\-]?key["'\s]{0,4}[:=]\s*["']([0-9A-Za-z/+]{40})["']"""), 1, "AWS 密钥"),
    ("阿里云 AccessKey", "高危", re.compile(r"\bLTAI[0-9A-Za-z]{12,20}\b"), 0, "阿里云 AccessKeyID"),
    ("腾讯云 SecretId", "高危", re.compile(r"\bAKID[0-9A-Za-z]{13,32}\b"), 0, "腾讯云 SecretId"),
    ("Google API Key", "高危", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 0, "Google API密钥"),
    ("Google OAuth ID", "高危", re.compile(r"\b[0-9]{10,}-[0-9A-Za-z_]{20,}\.apps\.googleusercontent\.com\b"), 0, ""),
    ("GitHub Token", "高危", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b"), 0, ""),
    ("Slack Token", "高危", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b"), 0, ""),
    ("Stripe Key", "高危", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"), 0, ""),
    ("私钥文件", "高危", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), 0, "硬编码私钥"),
    ("JWT Token", "高危", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}\b"), 0, "硬编码JWT"),
    ("数据库连接串", "高危", re.compile(r"\b(?:mongodb(?:\+srv)?|mysql|mariadb|postgres(?:ql)?|redis|amqp|mssql)://[^\s'\"<>\\]{6,}", re.I), 0, "含凭据的连接串"),
    ("JDBC连接串", "高危", re.compile(r"\bjdbc:[a-z0-9]+://[^\s'\"<>\\]{6,}", re.I), 0, ""),
    ("URL内嵌凭证", "高危", re.compile(r"\bhttps?://[^\s:'\"\/@]{1,64}:[^\s:'\"\/@]{1,64}@[^\s'\"<>\/]{3,}", re.I), 0, "URL中明文账号密码"),
    ("Basic认证头", "高危", re.compile(r"(?i)authorization['\"]?\s*[:=]\s*['\"]basic\s+[A-Za-z0-9+/=]{8,}"), 0, ""),
    # URL查询串里的密钥，如 .../tile.png?apikey=438a872e71f4499ba8ac860a08cd441c（第三方服务密钥常直接写死在URL里）
    ("URL参数密钥", "高危", re.compile(r"[?&](?:api[_\-]?key|apikey|access[_\-]?key|accesskey|secret[_\-]?key|app[_\-]?key|appkey|authkey|sign[_\-]?key|token|access[_\-]?token|signature|secret)=(?!%|\$|\{)([A-Za-z0-9_\-\.]{16,64})", re.I), 1, "URL查询串中泄露的密钥"),

    # --- 中危：赋值型密钥/令牌（含中文键名） ---
    # 说明：压缩后的JS里 "key":"value" 遍地都是，故这些"启发式"规则必须在 _add 里
    # 通过 _looks_secret_like() 做值校验，否则几乎全是误报。
    ("疑似密钥/令牌", "中危", re.compile(r"""(?i)["']?(?:api[_\-]?key|apikey|access[_\-]?key|accesskey|secret[_\-]?key|secretkey|client[_\-]?secret|app[_\-]?secret|private[_\-]?key|auth[_\-]?token|access[_\-]?token|refresh[_\-]?token|session[_\-]?key|sign[_\-]?key|encrypt[_\-]?key)["']?\s*[:=]\s*["']([^"'\s]{6,80})["']"""), 1, "疑似硬编码密钥"),
    ("疑似口令", "中危", re.compile(r"""(?i)["']?(?:password|passwd|pwd|pass[_\-]?word|user[_\-]?pass|db[_\-]?pass|redis[_\-]?pass)["']?\s*[:=]\s*["']([^"'\s]{6,80})["']"""), 1, "疑似硬编码口令"),
    # 中文键名：分隔符必须是真正的赋值符(= / : / ：)，不能是空格，否则 "accesskey class" 之类会误命中
    ("中文口令", "中危", re.compile(r"""(?:密码|口令|密钥|秘钥)\s*["']?\s*[:=：]\s*["']?([A-Za-z0-9_\-!@#$%^&*.]{6,80})["']?"""), 1, "中文键名口令"),
    ("Bearer Token", "中危", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{16,}"), 0, ""),
    ("疑似账号", "低危", re.compile(r"""(?i)["']?(?:username|user[_\-]?name|admin[_\-]?user)["']?\s*[:=]\s*["']([^"'\s]{5,64})["']"""), 1, "疑似硬编码账号"),
]

# 内网/私有资产
INTERNAL_IP_PAT = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|127\.0\.0\.1|169\.254\.\d{1,3}\.\d{1,3})\b")
# 内网主机名：压缩JS里 x.local / this.local 是属性访问，必须严格排除
#  - 前置不能是 . $ 或单词字符（排除成员访问 a.b.local）
#  - 首段至少2字符
#  - .local/.localhost 必须后跟端口或路径（mDNS之外的 this.local() 之类丢掉）
#  - 首段不能是常见JS标识符（this/self/模块对象名等）
INTERNAL_HOST_PAT = re.compile(
    r"(?<![\w.$])([a-z0-9][a-z0-9\-]{1,62})\.(?:internal|intranet|corp|lan|localdomain|local|localhost)"
    r"(?::\d{1,5}|/[^\s\"'<>]*)?(?![a-z0-9])", re.I)
INTERNAL_HOST_BAD_LABEL = {
    "this", "self", "that", "window", "document", "module", "exports", "process",
    "value", "item", "node", "elem", "el", "target", "source", "data", "result",
    "options", "opt", "config", "cfg", "props", "state", "context", "event", "evt",
    "error", "err", "obj", "res", "req", "resp", "response", "request", "args", "arg",
}

# 明显是占位符/示例/无效值的，过滤掉，降低误报。
# 必须"整串匹配"：否则 "my" 会误伤 "mysql://..."、"-{3,}" 会误伤 "-----BEGIN..."。
SECRET_FALSE_POS = re.compile(
    r"(?i)^(?:your|my|the|some|test|demo|sample|example|placeholder|change_?me|none|null|undefined|nan|true|false|"
    r"secret|password|passwd|token|apikey|api_?key|accesskey|"
    r"x{4,}|\*{3,}|\.{3,}|-{3,}|_{3,}|0{6,}|"
    r"\{\{.*\}\}|\$\{.*\}|<[^>]*>|%[sd]|\\n|请输入|示例|测试|待填)$")

# 通用占位/模板值，或从长base64中冒出来的（跳过）
# 通用占位/模板值，或从长base64中冒出来的（跳过）。
# 注意：不跳过"URL内嵌凭证"（https://user:pass@host），那种URL恰恰是敏感信息。
SKIP_VALUE_PAT = re.compile(r"(?i)^(?:https?|wss?|data|blob):(?!.*@)|^[A-Za-z0-9+/]{120,}={0,2}$")

# 值里含这些字符的，几乎不可能是密钥/口令（多为表达式片段或HTML/JS语法）
VALUE_BAD_CHARS = re.compile(r"[\s(){}<>\[\],;\"'`|\\]")

# 值本身就是URL/接口路径（如 /api/manage?mtd=ChangePassword），不是密钥/口令。
# 说明：真实密钥可能含 "/" (base64)，但不会"以 / 开头"或带 "?x=" 查询串。
URL_PATH_VALUE = re.compile(r"^/|://|\?[a-z_]+=|&[a-z_]+=", re.I)

# 压缩JS里 key:value 的 value 常见为枚举/类型名，这些一律不算密钥
JS_COMMON_VALUES = {
    "text", "password", "hidden", "submit", "button", "checkbox", "radio", "file",
    "number", "date", "tel", "email", "search", "url", "color", "range", "string",
    "boolean", "object", "array", "function", "undefined", "null", "true", "false",
    "none", "auto", "default", "primary", "success", "warning", "error", "info",
    "get", "post", "put", "delete", "patch", "json", "html", "xml", "utf-8",
    "application/json", "class", "label", "title", "type", "value", "name", "id",
}


def _looks_secret_like(value):
    """启发式密钥/口令的值校验：过滤掉压缩JS里大量枚举值、表达式片段等噪声。"""
    v = value.strip()
    if len(v) < 6 or len(v) > 200:
        return False
    if VALUE_BAD_CHARS.search(v):
        return False
    if URL_PATH_VALUE.search(v):  # URL/接口路径，如 /api/x?mtd=ChangePassword
        return False
    if v.lower() in JS_COMMON_VALUES:
        return False
    # 至少包含数字+字母，或长度>=12（足够长才可能是真密钥），避免 "text"、"class" 之类
    has_digit = any(c.isdigit() for c in v)
    has_alpha = any(c.isalpha() for c in v)
    if len(v) < 12 and not (has_digit and has_alpha):
        return False
    # 纯单词（无数字、无符号）基本是代码标识符
    if has_alpha and not has_digit and not any(not c.isalnum() for c in v) and len(v) < 16:
        return False
    return True


# ================================================================
# 多特征置信度打分模型
#   置信分数 = 正则匹配权重 + 熵特征权重 + 字典/模式特征 + 上下文特征
#   熵维度同时看"理论最大熵(log2(长度))"与"香农熵"：
#     - 字符分布不均匀(香农熵远低于理论上限) -> 偏人为构造 -> 提升置信
#     - 字符分布均匀(香农熵接近理论上限)     -> 偏程序自动生成 -> 降低置信
#   阈值分层：高置信(>=60)直接告警 / 中置信(>=min_confidence)人工复核 / 低置信降噪丢弃
#   核心约束：熵只用来调节置信度，不能单独作为放行依据；真实密钥也是高熵均匀串，
#            故"上下文关键词权重"必须高于"熵降噪权重"。
# ================================================================

# 各规则的正则匹配基础权重（命中即得）
SECRET_BASE_WEIGHT = {
    "私钥文件": 75, "数据库连接串": 68, "JDBC连接串": 68, "URL内嵌凭证": 64,
    "AWS AccessKey ID": 62, "AWS SecretKey": 62, "阿里云 AccessKey": 62,
    "腾讯云 SecretId": 62, "Google API Key": 62, "GitHub Token": 62,
    "Slack Token": 62, "Stripe Key": 62, "Google OAuth ID": 58,
    "JWT Token": 60, "Basic认证头": 52, "URL参数密钥": 60,
    "Bearer Token": 44,
    "疑似密钥/令牌": 32, "疑似口令": 34, "中文口令": 34, "疑似账号": 20,
    "内网IP": 42, "内网主机名": 40,
}

# 结构化强特征类型：前缀/格式固定，几乎不可能误报，不做熵/模式降噪
SECRET_STRONG_TYPES = {
    "私钥文件", "数据库连接串", "JDBC连接串", "URL内嵌凭证", "Basic认证头",
    "AWS AccessKey ID", "AWS SecretKey", "阿里云 AccessKey", "腾讯云 SecretId",
    "Google API Key", "GitHub Token", "Slack Token", "Stripe Key", "Google OAuth ID",
    "JWT Token", "URL参数密钥",
}
# 非随机/结构化取值：不做熵/模式调整（IP、主机名、账号本身不是随机串）
NO_ENTROPY_TYPES = {"内网IP", "内网主机名", "疑似账号"}
# 启发式类型且取值过短时，噪声概率高，额外降权
HEURISTIC_SHORT_PENALTY = {"疑似密钥/令牌", "疑似口令", "中文口令"}

# 强上下文：敏感关键词紧跟赋值符（password="xxx" / secret: "xxx"），几乎可确认为密钥配置
SECRET_CTX_STRONG = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|"
    r"private[_\-]?key|client[_\-]?secret|credential|auth[_\-]?key|"
    r"username|user[_\-]?name|admin[_\-]?user|account|login|"
    r"密码|口令|密钥|秘钥|账号|账户)\s*[\"']?\s*[:=：]\s*[\"']?\s*$")
# 弱上下文：附近窗口内出现敏感关键词
SECRET_CTX_WEAK = re.compile(
    r"(?i)password|passwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|credential|auth|"
    r"username|account|login|密码|口令|密钥|秘钥")

# 常见"看似随机实则无害"的模式（哈希/版本/颜色/日期等），命中降噪
SECRET_SAFE_PATTERNS = [
    (re.compile(r"^[0-9a-fA-F]{32,64}$"), "纯十六进制哈希/ID", -18),
    (re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"), "UUID", -14),
    (re.compile(r"^\d+(?:\.\d+){1,3}$"), "版本号", -25),
    (re.compile(r"^#[0-9a-fA-F]{3,8}$"), "颜色值", -30),
    (re.compile(r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}"), "日期", -25),
    (re.compile(r"^[A-Za-z][A-Za-z_\-]*\.(?:js|css|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$", re.I), "静态资源名", -30),
]
# 常见词：纯单词且命中这些时降噪
SECRET_STOPWORDS = {
    "localhost", "example", "default", "enabled", "disabled", "success", "failure",
    "running", "pending", "unknown", "version", "release", "preview", "staging",
    "production", "development", "testing", "internal", "external", "public", "private",
    "mobile", "desktop", "server", "client", "worker", "master", "branch", "admin",
}


def _shannon_entropy(s):
    """香农熵：每个字符的平均信息量(bit/字符)，反映字符分布的均匀程度。"""
    if not s:
        return 0.0
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())


def _max_entropy(s):
    """理论最大熵：各字符互不相同(均匀分布)时的熵 = log2(长度)。"""
    n = len(s)
    return math.log2(n) if n > 1 else 0.0


def _char_class_count(s):
    """字符类别数：小写/大写/数字/符号。"""
    c = 0
    if re.search(r"[a-z]", s): c += 1
    if re.search(r"[A-Z]", s): c += 1
    if re.search(r"[0-9]", s): c += 1
    if re.search(r"[^A-Za-z0-9]", s): c += 1
    return c


def _entropy_adjust(value):
    """熵特征权重：分布不均匀(人为构造)提升置信；均匀高熵(程序生成)轻度降噪。"""
    mx = _max_entropy(value)
    if mx <= 0:
        return 0, ""
    ratio = _shannon_entropy(value) / mx
    if ratio >= 0.92 and len(value) >= 12:
        return -10, "均匀高熵串(疑似自动生成)"
    if ratio >= 0.80 and len(value) >= 16:
        return -5, "较高熵"
    if ratio <= 0.65:
        return 6, "分布不均(疑似人为构造)"
    return 0, ""


def _pattern_adjust(value):
    """字典/模式特征权重：命中已知无害模式或停用词则降噪。"""
    adj = 0
    notes = []
    for pat, tag, pen in SECRET_SAFE_PATTERNS:
        if pat.match(value):
            adj += pen
            notes.append(tag)
            break
    if value.lower() in SECRET_STOPWORDS:
        adj -= 12
        notes.append("常见词")
    if value.isalpha() and value.islower() and len(value) < 20:
        adj -= 6
        notes.append("纯小写单词")
    return adj, notes


def score_secret(stype, sev, value, ctx_before="", ctx_win=""):
    """多特征置信度打分(0-100)。返回 (分数, 说明)。
    熵只调节置信度，不单独放行；上下文关键词权重高于熵降噪权重。
    """
    base = SECRET_BASE_WEIGHT.get(stype, 30)
    total = base
    notes = ["规则+%d" % base]

    strong = stype in SECRET_STRONG_TYPES
    adjust = (not strong) and (stype not in NO_ENTROPY_TYPES)

    if adjust:
        e_adj, e_note = _entropy_adjust(value)
        total += e_adj
        if e_adj:
            notes.append("熵%+d(%s)" % (e_adj, e_note))
        if stype in HEURISTIC_SHORT_PENALTY and len(value) < 10:
            total -= 10
            notes.append("过短-10")
        p_adj, p_notes = _pattern_adjust(value)
        total += p_adj
        if p_adj:
            notes.append("模式%+d(%s)" % (p_adj, "/".join(p_notes)))

    # 上下文权重（高于熵降噪权重，保证真实密钥不被熵误杀）
    if ctx_before and SECRET_CTX_STRONG.search(ctx_before):
        total += 30
        notes.append("强上下文+30")
    elif ctx_win and SECRET_CTX_WEAK.search(ctx_win):
        total += 10
        notes.append("弱上下文+10")

    return max(0, min(100, total)), "; ".join(notes)


def detect_secrets(code, js_name, max_items=200, min_confidence=40):
    """从一份JS源码中提取敏感信息。返回 [{type,severity,value,context,js,confidence,score,score_note}]。
    采用多特征置信度打分：正则权重+熵特征+模式特征+上下文特征；低于 min_confidence 直接降噪。
    """
    findings = []
    seen = set()          # (type,value) 去重
    seen_vals = {}        # value -> 已收录findings下标，用于"同值不同规则"只保留最高危
    SEV_RANK = {"高危": 0, "中危": 1, "低危": 2}
    # 这些是"启发式"类型，压缩JS里 key:value 遍地都是，必须做值校验(_looks_secret_like)
    HEURISTIC = {"疑似密钥/令牌", "疑似口令", "中文口令", "疑似账号"}

    def _add(stype, sev, value, pos, context_len=36):
        value = value.strip()
        if not value:
            return
        if SECRET_FALSE_POS.match(value) or SKIP_VALUE_PAT.match(value):
            return
        if len(value) > 200:
            return
        if stype in HEURISTIC and not _looks_secret_like(value):
            return
        k = (stype, value)
        if k in seen:
            return
        seen.add(k)
        s = max(0, pos - context_len)
        win_s = max(0, pos - 24)          # 上下文窗口(用于弱关键词)：命中位置前24字符
        ctx = code[s:pos + len(value) + context_len].replace("\n", " ").strip()
        ctx_before = code[win_s:pos].replace("\n", " ")
        score, note = score_secret(stype, sev, value, ctx_before, ctx)
        # 阈值分层：高置信直接告警；中置信人工复核；低置信直接降噪（抑制误报）
        if score < min_confidence:
            return
        confidence = "高" if score >= 60 else "中"
        rec = {"type": stype, "severity": sev, "value": value, "context": ctx,
               "js": js_name, "confidence": confidence, "score": score, "score_note": note}
        # 同一个值命中多条规则时（如AWS SecretKey同时命中"疑似密钥"），只保留级别更高的一条
        idx = seen_vals.get(value)
        if idx is not None:
            if SEV_RANK.get(sev, 9) < SEV_RANK.get(findings[idx]["severity"], 9):
                findings[idx] = rec
            return
        seen_vals[value] = len(findings)
        findings.append(rec)

    for stype, sev, pat, grp, _desc in SECRET_RULES:
        for m in pat.finditer(code):
            try:
                val = m.group(grp) if grp else m.group(0)
            except IndexError:
                val = m.group(0)
            _add(stype, sev, val, m.start(grp) if grp else m.start(0))
            if len(findings) >= max_items:
                break
        if len(findings) >= max_items:
            break

    # 内网IP / 内网主机名
    if len(findings) < max_items:
        for m in INTERNAL_IP_PAT.finditer(code):
            _add("内网IP", "低危", m.group(0), m.start(0))
            if len(findings) >= max_items:
                break
    if len(findings) < max_items:
        for m in INTERNAL_HOST_PAT.finditer(code):
            label = (m.group(1) or "").lower()
            if label in INTERNAL_HOST_BAD_LABEL:  # 排除 this.local / i.local 这类JS属性访问
                continue
            _add("内网主机名", "低危", m.group(0), m.start(0))
            if len(findings) >= max_items:
                break

    # 排序：先按级别(高>中>低)，同级按置信分数降序
    order = {"高危": 0, "中危": 1, "低危": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), -f.get("score", 0)))
    return findings[:max_items]

# 响应中出现这些关键词，说明接口已正确拒绝访问，不应被判定为未授权
UNAUTH_FAIL_MARKERS = re.compile(
    r"(未登录|未授权|无权限|请先登录|请重新登录|登录已过期|token\s*(过期|失效)|"
    r"login\s*required|unauthorized|forbidden|access\s*denied|"
    r"invalid\s*token|token\s*(expired|invalid)|no\s*permission|"
    r"not\s*logged\s*in|session\s*(expired|invalid)|"
    r"\"errcode\"\s*:\s*[1-9]|\"errno\"\s*:\s*[1-9]|"          # JSON错误码非0/非200
    r"\"code\"\s*:\s*[4-9][0-9]{2}(?=[,}\s\"])|"               # code:4xx~9xx（后跟分隔符，避免误匹配4000等）
    r"\"status\"\s*:\s*\"?(error|fail|failed)\s*\"?"            # status: error/fail
    r")", re.I)

_print_lock = threading.Lock()
_sem = threading.BoundedSemaphore(5)  # 全局并发闸门（HTTP请求/node进程），main中按配置重建


def log(msg):
    with _print_lock:
        print(msg, flush=True)


# ---------------------------------------------------------------- 配置/目标读取
def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8-sig") as f:
            data = yaml.safe_load(f) or {}
        cfg.update({k: v for k, v in data.items() if v is not None})
    return cfg


def load_targets(path):
    targets = []
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip().strip("`'\"")  # 去除两端空白和引号
            if not line or line.startswith("#"):
                continue
            if not re.match(r"^https?://", line, re.I):
                line = "http://" + line
            if line not in targets:
                targets.append(line)
    return targets


# ---------------------------------------------------------------- 网络请求
def http_get(url, cfg):
    """GET并返回文本，失败返回 (None, error_msg)。成功返回 (text, ctype)。"""
    last_err = None
    for attempt in range(2):
        try:
            log("      [debug] 请求URL: %s" % url[:200])
            with _sem:
                r = requests.get(
                    url, timeout=cfg["request_timeout"], verify=False,
                    headers={"User-Agent": cfg["user_agent"]}, allow_redirects=True,
                )
            if r.status_code != 200:
                return None, "HTTP %d" % r.status_code
            ctype = r.headers.get("Content-Type", "").lower()
            raw = r.content
            text = raw.decode(r.encoding if (r.encoding and "charset" in ctype) else "utf-8", errors="replace")
            return text, ctype
        except requests.exceptions.Timeout:
            last_err = "请求超时(%ds)" % cfg["request_timeout"]
        except requests.exceptions.ConnectionError as e:
            last_err = "连接失败: %s" % str(e)[:100]
            return None, last_err
        except Exception as e:
            return None, "异常: %s" % str(e)[:100]
        if attempt == 0:
            log("      [~] %s，重试一次" % last_err)
    return None, last_err


# ---------------------------------------------------------------- 页面解析
JS_TYPES = {"", "text/javascript", "application/javascript", "module", "text/ecmascript",
            "application/ecmascript", "text/babel"}


def parse_html(html, page_url):
    """返回 (base_url, 外链JS列表[url], 内联JS列表[code])。"""
    soup = BeautifulSoup(html, "html.parser")
    base_url = page_url
    base_tag = soup.find("base", href=True)
    if base_tag:
        base_url = urljoin(page_url, base_tag["href"])

    ext, inline = [], []
    for s in soup.find_all("script"):
        stype = (s.get("type") or "").strip().lower()
        src = s.get("src")
        if src:
            ext.append(urljoin(base_url, src.strip()))
        elif stype in JS_TYPES:
            code = s.string if s.string is not None else s.get_text()
            if code and code.strip():
                inline.append(code)
        # requirejs入口: <script data-main="main" src="require.js">
        dm = s.get("data-main")
        if dm:
            dm = dm.strip()
            ext.append(urljoin(base_url, dm if dm.endswith(".js") else dm + ".js"))

    # prefetch / preload / modulepreload 的JS
    for l in soup.find_all("link", href=True):
        rel = " ".join(l.get("rel") or []).lower()
        if not any(k in rel for k in ("modulepreload", "preload", "prefetch")):
            continue
        href = l["href"].strip()
        if l.get("as", "").lower() == "script" or "modulepreload" in rel or re.search(r"\.m?js(\?|$)", href):
            ext.append(urljoin(base_url, href))

    seen, uniq = set(), []
    for u in ext:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return base_url, uniq, inline


# ---------------------------------------------------------------- 打包类型识别
def detect_bundle(code):
    """返回 webpack5 / webpack4 / vite / umd / amd / esm / native。"""
    if re.search(r"webpackChunk|__webpack_require__\.u\b|__webpack_modules__", code):
        return "webpack5"
    if re.search(r"webpackJsonp|__webpack_require__", code):
        return "webpack4"
    if re.search(r"__vite__mapDeps|__vitePreload|vite/modulepreload-polyfill|/@vite/|modulepreload", code):
        return "vite"
    if re.search(r"define\.amd", code) and re.search(r"typeof\s+(exports|module)", code):
        return "umd"
    if re.search(r"\bdefine\s*\(\s*[\[\"']|\brequirejs\b|\brequire\s*\.config\s*\(|\brequire\s*\(\s*\[", code):
        return "amd"
    if re.search(r"^\s*(import\s|export\s)|import\.meta|\bimport\s*\(", code, re.M):
        return "esm"
    return "native"


# ---------------------------------------------------------------- AST调用(node)
def run_node(script, stdin_bytes, timeout):
    node = shutil.which("node")
    if not node:
        raise RuntimeError("未找到node，请先安装Node.js并加入PATH")
    with _sem:
        p = subprocess.run(
            [node, "--max-old-space-size=4096", script],
            input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=JS_DIR, timeout=timeout,
        )
    out = p.stdout.decode("utf-8", errors="replace").strip()
    if not out:
        raise RuntimeError("node无输出: " + p.stderr.decode("utf-8", errors="replace")[:300])
    return json.loads(out)


# ---------------------------------------------------------------- 接口路径过滤
STATIC_EXT = re.compile(
    r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp4|mp3|webm|ogg|wav|avi|"
    r"html?|vue|wasm|pdf|less|scss|ts|tsx|jsx)([?#].*)?$", re.I)
MIME_PREFIX = re.compile(
    r"^/?(application|text|image|audio|video|multipart|font|message)/[A-Za-z0-9.+\-]+(;.*)?$", re.I)
# 内网/本地开发地址（IPv4私有段 + localhost）
PRIVATE_HOST = re.compile(r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
# webpack / qiankun 在运行时注入的 publicPath 占位变量：静态求值后会残留成字面量前缀，
# 归一化时剥掉，避免拼出 "__INJECTED_PUBLIC_PATH_BY_QIANKUN__/api/user" 这类假地址。
RUNTIME_PREFIX = re.compile(
    r"^(?:__INJECTED_PUBLIC_PATH_BY_QIANKUN__|__webpack_public_path__|__webpack_require__\.p)(?=/|$)")
ABS_URL = re.compile(r"^https?://[A-Za-z0-9._\-\[\]:@]+(:\d+)?(/[^\s]*)?$", re.I)
PROTO_REL = re.compile(r"^//[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+(:\d+)?/[^\s]*$")
ABS_PATH = re.compile(r"^/[A-Za-z0-9_\-.~%!$&'()*+,;=:@/{}\[\]?#]*$")
REL_API = re.compile(r"^(\./)?(api|rest|ajax|service|services|gateway|v\d+|openapi|graphql|rpc)/[A-Za-z0-9_\-./{}:?=&%]*$", re.I)
NOISE_HOST = re.compile(r"^https?://(www\.w3\.org|schemas\.|xmlns|localhost:\d+/?$)", re.I)
# XML 命名空间 / 文档 schema 的 URI（如 http://purl.org/dc/elements/1.1/），是文档格式规范地址而非接口
NAMESPACE_URI = re.compile(
    r"^https?://[^/]*\b("
    r"purl\.org|purl\.oclc\.org|openoffice\.org|openxmlformats\.org|"
    r"schemas\.openxmlformats|schemas\.microsoft|xmlns\.|relaxng\.org|docbook\.org|"
    r"iso\.org|ietf\.org|unicode\.org"
    r")\b", re.I)
# schema 路径特征：含 ooxml/officeDocument/relationships 或 /<年份>/office 等
NAMESPACE_PATH = re.compile(
    r"^https?://[^/]+/(?:[a-z0-9.\-]+/)*(?:dc/(?:elements|terms|dcmitype)|ooxml|"
    r"officeDocument|drawingml|spreadsheetml|wordprocessingml|presentationml|mathml|"
    r"xml-events|\d{4}/(?:office|writer|calc|report|table|draw))\b", re.I)
# 第三方媒体/社交/统计/文档等域名，通常不是目标系统的业务接口，避免误报
THIRD_PARTY_HOST = re.compile(
    r"^https?://[^/]*\b("
    r"youtube\.com|youtu\.be|vimeo\.com|dailymotion\.com|bilibili\.com|youku\.com|iqiyi\.com|"
    r"wallstreetcn\.com|jin10\.com|"
    r"facebook\.com|twitter\.com|x\.com|instagram\.com|linkedin\.com|tiktok\.com|"
    r"google\.com|googleapis\.com|gstatic\.com|doubleclick\.net|google-analytics\.com|"
    r"googletagmanager\.com|facebook\.net|g\.co|"
    r"apple\.com|microsoft\.com|mozilla\.org|github\.com|githubusercontent\.com|"
    r"sentry\.io|sentry-cdn\.com|segment\.com|segment\.io|mixpanel\.com|amplitude\.com|"
    r"paypal\.com|stripe\.com|alipay\.com|weixin\.qq\.com|"
    r"w3\.org|json-schema\.org|schema\.org|sheetjs\.com|unpkg\.com|jsdelivr\.net|"
    r"npmjs\.com|angular\.io|vuejs\.org|reactjs\.org|jquery\.com|bootcss\.com"
    r")\b", re.I)
# 上传/静态资源目录（如 /rest/upload/uploads/、/uploads/2024/），是文件目录而非业务接口。
# 仅匹配"上传"族目录段且其后必须接 "/"（真目录形态）：
#   /uploads/、/uploadfiles/、/uploaded/  -> 过滤
#   /api/upload、/api/uploads（无尾斜杠）-> 保留（动作/列表型业务端点）
UPLOAD_DIR = re.compile(r"/(?:uploads|uploadfiles|uploaded)/", re.I)
# 富文本编辑器（TinyMCE/UEditor 等）的运行时资源根目录。
# 源码里写作 baseURL+"/skins/content"、"/langs/"+code+".js" 等，是皮肤/语言/图标/主题静态资源，
# 不是业务接口；这些目录名几乎不会出现在真实 API 路径中。
ASSET_DIR = re.compile(
    r"/(?:skins|langs|themes|icons|emojis|template)(?:/|$)|/content\.(?:min\.)?(?:css|js|inline)$|"
    r"/plugins?/[A-Za-z0-9_\-]+/(?:plugin|langs|skins)", re.I)
# 编辑器资源根 / i18n 文案里出现的"裸单段路径"（TinyMCE 拼 baseURL+"/theme"、"/plugin"、"/content"，
# 以及 ElementPlus 的 pagesize:"/page"）。整条路径只有这一层、没有后续业务段，才判定为资源而非接口；
# 带子路径（/api/theme/list）不受影响。
BARE_ASSET_PATH = re.compile(
    r"^/(?:theme|themes|plugin|plugins|content|content\.inline|langs|skins|icons|emojis|"
    r"template|templates|page|pages)$", re.I)


def is_api_candidate(s):
    """判断字符串是否像接口URL/路径（静态规则，宽松召回）。"""
    s = s.strip()
    s = RUNTIME_PREFIX.sub("", s)
    # JS 里用 location.* 拼出的地址带占位符，先填成假域名再做形态判断
    if "{{" in s:
        filled = _fill_loc_tokens(s, "http://h.example")
        # PATHNAME/BASEPATH 这类"路径基"占位符在根路径下会拼出 "//api"，退化为纯路径再判断
        if filled.startswith("//"):
            filled = _LOC_TOKENS.sub("", s)
            if not filled.startswith("/"):
                filled = "/" + filled
        # 纯 location.origin（无路径）不是接口，只是页面源本身
        if re.match(r"^(?:https?://[^/]+)?/*$", filled.strip()):
            return False
        s = filled
    if len(s) < 2 or len(s) > 300:
        return False
    if re.search(r"[\s<>\\^|`\"]|\$\{|\{\{|\$\d", s) or "*" in s:
        return False
    if s.startswith("//") and not PROTO_REL.match(s):
        return False
    if MIME_PREFIX.match(s) or "node_modules" in s:
        return False
    path_part = s.split("?")[0].split("#")[0]
    # 路径里若出现成对的 JS 代码碎片（如 /]}}}})、/,Ge=/），是正则兜底从压缩代码里截出的噪声。
    # 允许 REST 占位符 {id}，其余括号/逗号一律视为非法路径字符。
    if re.search(r"[)\]},]", re.sub(r"\{[^{}]{0,40}\}", "", path_part)):
        return False
    if STATIC_EXT.search(path_part):
        return False
    if UPLOAD_DIR.search(path_part):  # 上传/资源目录，非业务接口
        return False
    if ASSET_DIR.search(path_part):   # 编辑器皮肤/语言/图标等静态资源目录，非业务接口
        return False
    if BARE_ASSET_PATH.match(path_part):  # 编辑器资源/i18n 文案里的裸单段路径，非业务接口
        return False
    if ABS_URL.match(s):
        if NOISE_HOST.match(s) or THIRD_PARTY_HOST.match(s):
            return False
        if NAMESPACE_URI.match(s) or NAMESPACE_PATH.match(s):  # XML命名空间/schema URI，非接口
            return False
        parsed = urlparse(s)
        # 只有域名、没有路径也没有查询串：多为文档地址/站点根（如 https://axios-http.com、http://gm.ng.com/），
        # 不构成可测试的接口，直接丢弃
        if parsed.path in ("", "/") and not parsed.query:
            return False
        host = parsed.netloc.split(":")[0]
        # 丢弃不合法/不完整的host（如 "www."、"www"、无点单段主机名）
        if not host or "." not in host or host.endswith(".") or re.search(r"\.\.|^\.", host):
            return False
        # IPv4 地址视为合法主机
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            return True
        # 顶级域至少2个字母
        if not re.search(r"\.[A-Za-z]{2,}$", host):
            return False
        return True
    if PROTO_REL.match(s):
        return True
    if ABS_PATH.match(s):
        return len(path_part.strip("/")) > 0 and not path_part.startswith("/#")
    return bool(REL_API.match(s))


def _page_origin(page_url):
    """页面源：scheme://host[:port]。"""
    p = urlparse(page_url)
    return "%s://%s" % (p.scheme or "http", p.netloc)


# JS 侧无法静态得知运行时取值时留下的占位符（window.location.* / import.meta.env.BASE_URL 等）
_LOC_TOKENS = re.compile(r"\{\{(ORIGIN|PROTOCOL|HOST|HOSTNAME|PATHNAME|BASEPATH)\}\}")


def _page_dir(p, trailing=False):
    """页面所在目录（默认无尾斜杠）：/app/ -> /app，/app/index.html -> /app，/ -> ''。"""
    path = p.path or "/"
    if path.endswith("/"):
        d = path.rstrip("/")
    else:
        last = path.rsplit("/", 1)[-1]
        d = path.rsplit("/", 1)[0] if "." in last else path
    if trailing:
        return (d or "") + "/"
    return d


def _fill_loc_tokens(s, page_url):
    """把 location.* / BASE_URL 占位符替换为当前页面真实取值。"""
    if "{{" not in s:
        return s
    p = urlparse(page_url)
    vals = {
        "ORIGIN": _page_origin(page_url),
        "PROTOCOL": (p.scheme or "http") + ":",
        "HOST": p.netloc,
        "HOSTNAME": p.hostname or "",
        "PATHNAME": p.path or "/",
        # Vite 的 BASE_URL 语义带尾斜杠，保持一致，便于 "BASE_URL + 'api'" 直接拼接
        "BASEPATH": _page_dir(p, trailing=True),
    }
    return _LOC_TOKENS.sub(lambda m: vals[m.group(1)], s)


# 归一化 base 时：这些首段已经是"业务前缀"形态（api / admin-api / gateway ...），
# 说明接口路径自带前缀，不应再叠加 base 的前缀。裸版本号（v2）不算，它常需与 base 的 /api 合并。
_PREFIX_LIKE_SEG = re.compile(
    r"^(?:[a-z0-9]+[-_])?api(?:[-_]?v?\d+)?(?:[-_].*)?$|^(?:rest|graphql|rpc|openapi|gateway|backend|ajax)$", re.I)


def _norm_base_entry(b, page_url, is_trusted, is_origin_base, page_scheme):
    """把一个 base 候选拆成 (origin|None, prefix, trusted, from_origin)。
    支持：绝对URL、协议相对 //host、/path、相对路径 api / ./api / ../api；剥离 query/fragment。
    """
    b = RUNTIME_PREFIX.sub("", b.strip())
    b = _fill_loc_tokens(b, page_url).strip()
    if not b:
        return None
    base_path = page_url.split("#")[0]
    if b.startswith("//"):                              # 协议相对 -> 补 scheme
        b = page_scheme + ":" + b
    elif not re.match(r"^https?://", b, re.I) and not b.startswith("/"):
        # 相对 base（api、./api、../api）：按"页面所在目录"解析，而非把页面路径当目录
        p = urlparse(base_path)
        pdir = p.path.rsplit("/", 1)[0] if p.path and not p.path.endswith("/") else (p.path or "").rstrip("/")
        b = urljoin("%s://%s%s/" % (p.scheme or "http", p.netloc, pdir or "/"), b)
    b = b.split("#")[0].split("?")[0].rstrip("/")       # 剥离 query/fragment 与尾斜杠
    m = re.match(r"^(https?://[^/]+)(/.*)?$", b, re.I)
    if m:
        return (m.group(1), (m.group(2) or ""), is_trusted, is_origin_base)
    if b.startswith("/"):
        return (None, b, is_trusted, is_origin_base)
    return None


def normalize_api(s, page_url, base_urls=None, trusted_urls=None):
    """将相对路径/完整URL统一为绝对URL。
    base_urls:    从JS中检测到的接口基地址（含启发式猜测）。
    trusted_urls: 来自显式配置键名/环境变量的高可信 baseURL，评分时加成。
    选择策略：
      1) 接口路径与某个 base 的前缀匹配（/api/user 命中 base /api）时，用该 base 的 origin 且不再叠前缀；
      2) 多个 origin 时按"命中前缀 > 全局打分最优"分流，支持前后端/管理端多域名并存；
      3) 无匹配时回退打分最优的 base，且当接口路径自带业务前缀（/admin-api/...）时不重复叠加。
    特殊占位符 {{ORIGIN}} / {{BASEPATH}}：JS 里用 window.location.origin、import.meta.env.BASE_URL
    拼出的 baseURL（如 origin+"/index.php"），代表"跟随当前访问域名"。
    """
    s = RUNTIME_PREFIX.sub("", s.strip())
    s = _fill_loc_tokens(s, page_url)
    if s.startswith("//"):
        return urlparse(page_url).scheme + ":" + s
    if re.match(r"^https?://", s, re.I):
        return s
    # 占位符以尾斜杠结尾（BASE_URL="/app/"）时与路径拼接会出现 "//"：折叠为单个斜杠
    if s.startswith("/"):
        s = re.sub(r"/{2,}", "/", s)

    # 页面协议，用于把协议相对 base（//host）补全为绝对URL
    page_scheme = urlparse(page_url).scheme or "https"

    # 解析候选 base：(origin|None, path_prefix, is_trusted, from_origin)
    entries = []
    trusted_set = set(map(str.strip, trusted_urls or []))
    for base in list(base_urls or []) + [u for u in (trusted_urls or []) if u not in (base_urls or [])]:
        raw = base.strip()
        ent = _norm_base_entry(raw, page_url, raw in trusted_set, "{{" in raw, page_scheme)
        if ent and ent not in entries:
            entries.append(ent)

    origins = []
    for o, _, _, _ in entries:
        if o and o not in origins:
            origins.append(o)

    path = s if s.startswith("/") else "/" + s

    if origins:
        # 端口必须参与比较：host:9090 与 host:8080 是两个不同的后端
        page_netloc = urlparse(page_url).netloc.lower()
        page_host = urlparse(page_url).hostname or ""
        page_root = _registrable(page_host)
        trusted_origins = {o for o, _, t, _ in entries if t and o}
        origin_base_origins = {o for o, _, _, f in entries if f and o}

        def _score(origin):
            netloc = urlparse(origin).netloc.lower()
            host = urlparse(origin).hostname or ""
            score = 0
            is_trusted = origin in trusted_origins
            if origin in origin_base_origins:
                score += 120
            # 页面自身源（含端口）：严重降权，只要有别的候选就不该选它；
            # 但"显式可信"（配置项 / 动态抓包实证）的 base 即便落在页面域名上也要放行，
            # 例如 index.php 伪静态前缀就与页面同域。
            elif netloc == page_netloc and not is_trusted:
                return -1000
            if is_trusted:
                score += 200
            # 静态资源/CDN域名：几乎不可能是API基地址
            if re.search(r"(^|\.)(cdn|static|assets?|img|image|images|oss|cos|s3|unpkg|jsdelivr|bootcdn|alicdn|qiniu|cloudfront)\b", host, re.I):
                score -= 100
            # 内网/本地开发地址：线上扫描几乎不会是真实后端，降权
            if PRIVATE_HOST.match(host) and not PRIVATE_HOST.match(page_host):
                score -= 60
            # 同主域名（如 a.comsaw.com -> msadminwsapi.comsaw.com）：最可能是真实后端
            if page_root and _registrable(host) == page_root:
                score += 60
            else:
                score += 20
            # host 中含 api/admin/service 等关键字 -> 更像API域名
            if re.search(r"(api|admin|service|backend|gateway|server)", host, re.I):
                score += 30
            return score

        def _pfx_match(prefix):
            return bool(prefix) and (path == prefix or path.startswith(prefix + "/"))

        # 1) 前缀匹配：接口路径已含某个 base 前缀 -> 直接用该 base，不再叠加前缀。
        #    取"最短的匹配前缀"，避免 /api/user 被更长前缀解析到错误后端。
        matched = [e for e in entries if e[0] and _pfx_match(e[1])]
        if matched:
            prefix = min((e[1] for e in matched), key=len)
            cands = [e for e in matched if e[1] == prefix]
            origin = sorted({e[0] for e in cands}, key=lambda o: (_score(o), -len(urlparse(o).netloc)), reverse=True)[0]
            return origin + path

        # 2) 无前缀匹配：先按"base 前缀首段 == 接口首段"分流（/admin/... 归 admin 后端），
        #    再按"接口首段 == 候选 origin 的 host 标签"分流（/admin/... -> admin.a.com），
        #    都不命中才回退全局打分最优的 origin。支持前后端/管理端多域名并存。
        seg = path.strip("/").split("/")[0].lower()
        seg_wo_api = re.sub(r"[-_]?api$", "", seg)
        origin = None
        if seg:
            first_seg_entries = [
                o for o, p, _, _ in entries
                if o and p and [x for x in p.split("/") if x][:1] == [seg]]
            if first_seg_entries:
                origin = max(first_seg_entries, key=_score)
        if origin is None and seg:
            label_hit = None
            for o in origins:
                labels = set(re.split(r"[.\-]", urlparse(o).hostname or ""))
                if seg in labels or (seg_wo_api and seg_wo_api in labels):
                    if label_hit is None or _score(o) > _score(label_hit):
                        label_hit = o
            origin = label_hit
        if origin is None:
            origin = sorted(origins, key=lambda o: (_score(o), -len(urlparse(o).netloc)), reverse=True)[0]

        # 3) 同 origin 下取最短前缀（多个版本化 base 时选最保守的，避免 /api/v2/user 误拼）
        prefixes = [p for o, p, _, _ in entries if o == origin and p]
        if not prefixes:
            prefixes = [p for o, p, _, _ in entries if o is None and p]
        prefix = min(prefixes, key=len) if prefixes else ""
        if not prefix:
            return origin + path

        # base 前缀与接口路径做"尾部/头部"重叠合并：
        #   /api + /user/list      -> /api/user/list
        #   /api/v2 + /v2/user     -> /api/v2/user
        psegs = [x for x in prefix.split("/") if x]
        ssegs = [x for x in path.split("/") if x]
        overlap = 0
        for k in range(min(len(psegs), len(ssegs)), 0, -1):
            if psegs[-k:] == ssegs[:k]:
                overlap = k
                break
        # 路径自带另一套业务前缀（/admin-api/x）且与 base 前缀无重叠时，不再叠加 base 前缀。
        # 仅当 base 本身已是前缀型（/api、/api/v2）才跳过；子目录部署（/app、/index.php）仍需叠加。
        if overlap == 0 and _PREFIX_LIKE_SEG.match(seg) and any(_PREFIX_LIKE_SEG.match(x) for x in psegs):
            return origin + path
        merged = psegs[:len(psegs) - overlap] + ssegs
        return origin + "/" + "/".join(merged)

    # 无任何 origin 候选（JS 里没有 baseURL 或只有 path-only base）时的兜底：
    #   - 有 path-only base（baseURL:"/api"）：视为当前站点根路径下的前缀，直接叠加；
    #   - 否则页面明确部署在子目录时，用页面目录作为弱前缀（/app/#/login + /api/user -> /app/api/user）。
    # 页面目录仅在"hash 路由 / 目录式 / 静态文件"时推断，避免把 history 路由（/user/list）误当目录。
    p = urlparse(page_url)
    if s.startswith("/"):
        path_only = [x for o, x, _, _ in entries if o is None and x]
        if path_only:
            path = s
            psegs = [x for x in min(path_only, key=len).split("/") if x]
            ssegs = [x for x in path.split("/") if x]
            overlap = 0
            for k in range(min(len(psegs), len(ssegs)), 0, -1):
                if psegs[-k:] == ssegs[:k]:
                    overlap = k
                    break
            if overlap:
                s = "/" + "/".join(psegs[:len(psegs) - overlap] + ssegs)
            elif _PREFIX_LIKE_SEG.match(ssegs[0] if ssegs else "") and any(_PREFIX_LIKE_SEG.match(x) for x in psegs):
                pass                                   # 自带业务前缀，不重复叠加
            else:
                s = "/" + "/".join(psegs) + s
        pdir = ""
        if "#" in page_url or (p.path or "/").endswith("/") or "." in (p.path or "").rsplit("/", 1)[-1]:
            pdir = _page_dir(p)
        # 路径本身已带页面目录（{{BASEPATH}}/api 已展开为 /app/api）：不重复叠加
        if pdir and (s == pdir or s.startswith(pdir + "/")):
            pdir = ""
        return "%s://%s%s%s" % (p.scheme or "http", p.netloc, pdir, s)
    return urljoin(page_url, s)


def _registrable(host):
    """粗略提取可注册域名（末两段），并对常见多段后缀（.com.cn/.co.uk 等）做处理。"""
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two = ".".join(parts[-2:])
    if two in ("com.cn", "net.cn", "org.cn", "gov.cn", "co.uk", "org.uk", "ac.uk",
               "com.hk", "com.tw", "com.au", "co.jp", "co.kr"):
        return ".".join(parts[-3:])
    return two


# ---------------------------------------------------------------- chunk/异步模块URL推导
def chunk_urls_from_result(res, js_url, page_url, bundle):
    """根据AST结果推导新的懒加载chunk / 动态import / AMD依赖JS地址。"""
    out = []
    js_dir = js_url if js_url.endswith("/") else js_url.rsplit("/", 1)[0] + "/"
    is_inline = js_url == page_url

    # 动态 import("./x.js")
    for d in res.get("dynamic_imports", []):
        if re.match(r"^(https?:)?//", d):
            out.append(urljoin(page_url, d))
        elif d.startswith(("./", "../")):
            out.append(urljoin(page_url if is_inline else js_url, d))
        elif d.startswith("/"):
            out.append(urljoin(page_url, d))

    # webpack4/5 chunk地址函数的求值结果，需要拼接publicPath
    # 显式声明了publicPath(含空串)则相对页面解析；未声明(auto)则相对当前JS所在目录
    pubs = res.get("public_paths") or []
    for c in res.get("chunk_paths", []):
        if pubs:
            pub = next((p for p in pubs if p), pubs[0])
            root = urljoin(page_url, pub)
        else:
            root = page_url if is_inline else js_dir
        out.append(urljoin(root, c))

    # Vite __vite__mapDeps / 其他明显的JS路径字面量
    for s in res.get("ast_strings", []):
        if not re.search(r"\.m?js$", s) or re.search(r"[\s*{}$]", s) or len(s) > 200:
            continue
        if re.match(r"^(https?:)?//", s) or s.startswith("/"):
            out.append(urljoin(page_url, s))
        elif s.startswith(("./", "../")):
            out.append(urljoin(page_url if is_inline else js_url, s))
        elif re.match(r"^[\w\-]+(/[\w\-.]+)+\.m?js$", s):   # 例如 assets/index-abc.js
            out.append(urljoin(page_url, s))

    # AMD / RequireJS 依赖（仅AMD类JS处理；UMD的依赖是外部库，跟进只会产生大量404）
    if bundle != "amd":
        return out
    base = res.get("amd_base_url")
    amd_root = urljoin(page_url, base if base.endswith("/") else base + "/") if base else (page_url if is_inline else js_dir)
    paths = res.get("amd_paths") or {}
    for dep in res.get("amd_deps", []):
        if "!" in dep or dep in ("require", "exports", "module"):
            continue
        mapped = paths.get(dep, dep)
        if re.match(r"^(https?:)?//", mapped):
            u = urljoin(page_url, mapped)
        else:
            u = urljoin(amd_root, mapped)
        if not re.search(r"\.m?js(\?|$)", u):
            u += ".js"
        out.append(u)
    return out


# ---------------------------------------------------------------- 单个JS处理
def process_js(name, code, js_url, page_url, cfg):
    """对一份JS做AST+兜底提取。返回 dict(bundle, apis[(raw_path,source,method)], new_js[url], base_urls[list])
    注意：apis 中的路径是原始路径(raw_path)，需要后续用全局 baseURL 解析
    """
    bundle = detect_bundle(code)
    try:
        res = run_node(AST_SCRIPT, code.encode("utf-8", errors="replace"), timeout=180)
    except Exception as e:
        log("  [!] AST失败 %s: %s" % (name, str(e)[:150]))
        res = {"ok": False}
    apis = []
    new_js = []
    base_urls = []
    trusted_base_urls = []
    route_paths = []
    methods = {}
    secrets = []
    if res.get("ok"):
        methods = res.get("api_methods") or {}
        bodies = res.get("api_bodies") or {}  # 新增: 请求体信息
        # 收集检测到的 baseURL
        base_urls = res.get("base_urls") or []
        trusted_base_urls = res.get("trusted_base_urls") or []
        if base_urls:
            log("  [~] 检测到 baseURL: %s" % ", ".join(base_urls[:3]))
        if trusted_base_urls:
            log("  [~] 可信 baseURL: %s" % ", ".join(trusted_base_urls[:3]))
        # 已被结构化识别为模块路径的字符串(baseUrl/paths/AMD依赖/动态import)不再当作API；
        # 但若同时出现在fetch/axios等调用里则保留
        module_strs = set(res.get("dynamic_imports") or []) | set(res.get("amd_deps") or [])
        module_strs |= set((res.get("amd_paths") or {}).values())
        if res.get("amd_base_url"):
            module_strs.add(res["amd_base_url"])
        added = set()
        for src_name, key in (("ast", "ast_strings"), ("regex_backup", "regex_strings")):
            for s in res.get(key, []):
                if s in module_strs and s not in methods:
                    continue
                if is_api_candidate(s):
                    # 返回原始路径，后续用全局 baseURL 解析
                    added.add(s)
                    body_info = bodies.get(s)  # 获取该URL的body信息
                    apis.append((s, src_name, methods.get(s, "UNKNOWN"), body_info))
        # 补充"仅由静态求值（字符串拼接/.concat）得到"的URL：它们不是字面量，不在 ast_strings 中，
        # 只存在于 api_methods（如 n="/api/".concat("admin","/"); get("".concat(n,"balance"))）
        for s, method in methods.items():
            if s in added:
                continue
            if is_api_candidate(s):
                apis.append((s, "ast", method, bodies.get(s)))
        route_paths = list(res.get("route_paths") or [])
        new_js = chunk_urls_from_result(res, js_url, page_url, bundle)
    else:
        # node整体失败时，Python侧直接用正则兜底
        for m in re.finditer(r"[\"']([^\"'\r\n]{2,300})[\"']", code):
            if is_api_candidate(m.group(1)):
                apis.append((m.group(1), "regex_backup", "UNKNOWN", None))
        for m in re.finditer(r"[\"']([^\"'\s]{2,200}\.m?js)[\"']", code):
            new_js.append(urljoin(js_url, m.group(1)))
    # 敏感信息检测：无论AST是否成功都在源码上跑（正则匹配，不依赖AST）
    if cfg.get("enable_secret_scan", True):
        secrets = detect_secrets(code, name, int(cfg.get("secret_max_per_js", 200)),
                                 int(cfg.get("secret_min_confidence", 40)))
    return {"bundle": bundle, "apis": apis, "new_js": new_js, "base_urls": base_urls,
            "trusted_base_urls": trusted_base_urls, "route_paths": route_paths,
            "method_urls": list(methods.keys()), "secrets": secrets}


# ---------------------------------------------------------------- 静态扫描
def resolve_raw_apis(raw_apis, page_url, base_urls, trusted_urls,
                     route_paths=None, method_urls=None):
    """把原始接口路径统一解析为绝对URL，并做前端路由过滤 / baseURL 自剔除 / 内网残留地址剔除。"""
    raw_apis = list(raw_apis)
    route_paths = route_paths or set()
    method_urls = method_urls or set()

    # 全局过滤前端路由路径：仅当该路径从未出现在任何HTTP调用中(method_urls)时才剔除，
    # 避免误删与路由同名的真实接口。route_paths 来自各JS的 Vue Router path/redirect 定义。
    if route_paths:
        before = len(raw_apis)
        raw_apis = [a for a in raw_apis
                    if a[0] not in route_paths or a[0] in method_urls]
        removed = before - len(raw_apis)
        if removed:
            log("  [~] 过滤前端路由路径: %d 条" % removed)

    # baseURL 本身不是接口：JS 里 baseURL 常量常以普通字符串出现，会被当成路径收集，
    # 归一化后与某个候选 base 完全相同时剔除（如 http://host/index.php、
    # http://192.168.0.4/GameServer/Gm/index.php 这类开发残留地址）。
    resolved_bases = set()
    for bu in list(base_urls) + list(trusted_urls):
        try:
            resolved_bases.add(normalize_api(bu, page_url, base_urls, trusted_urls).rstrip("/"))
        except Exception:
            continue
    resolved_bases.discard("")

    page_host_now = (urlparse(page_url).hostname or "").lower()
    results = []
    for raw_path, src, method, body_info, from_js, bundle in raw_apis:
        resolved_url = normalize_api(raw_path, page_url, base_urls, trusted_urls)
        if resolved_url.rstrip("/") in resolved_bases:
            continue
        # 源码里残留的内网/本地开发地址（如 http://192.168.0.4/GameServer/Gm/index.php）：
        # 当目标本身不是内网时，这类地址扫不到也无意义，直接剔除
        r_host = (urlparse(resolved_url).hostname or "").lower()
        if r_host and r_host != page_host_now and PRIVATE_HOST.match(r_host) \
                and not PRIVATE_HOST.match(page_host_now):
            continue
        results.append((method, resolved_url, src, from_js, bundle, body_info))
    return results


def _dedupe_api_rows(rows):
    """同一 method+url 去重；AST 来源优先于正则兜底；已知方法覆盖同 URL 的 UNKNOWN。"""
    merged = {}
    for r in rows:
        k = (r[0], r[1])
        if k not in merged or (merged[k][2] == "regex_backup" and r[2] == "ast"):
            merged[k] = r
    known = {u for (m, u) in merged if m != "UNKNOWN"}
    merged = {k: v for k, v in merged.items() if not (k[0] == "UNKNOWN" and k[1] in known)}
    return list(merged.values())


def static_scan(page_url, cfg, stats):
    """返回 [(method, url, source, from_js, bundle)]"""
    results = []
    log("  [*] 爬取页面: %s" % page_url)
    result = http_get(page_url, cfg)
    if result[0] is None:
        stats["error"] = "页面请求失败: %s" % result[1]
        log("  [!] 页面爬取失败: %s - %s" % (page_url, result[1]))
        return results
    html = result[0]
    log("  [+] 页面爬取成功 (%d bytes)" % len(html))
    base_url, ext_js, inline_js = parse_html(html, page_url)
    log("  [*] 发现外链JS: %d, 内联JS: %d" % (len(ext_js), len(inline_js)))
    max_inline = max(0, int(cfg.get("max_inline_js", 60)))
    if len(inline_js) > max_inline:
        log("  [!] 内联JS过多(%d)，仅处理前%d个" % (len(inline_js), max_inline))
        inline_js = inline_js[:max_inline]
    stats["external_js"] = len(ext_js)
    stats["inline_js"] = len(inline_js)

    max_js_chars = max(0, int(cfg.get("max_js_size_kb", 20480))) * 1024
    bundles = set()
    visited = set()
    lock = threading.Lock()
    js_count = [0]  # 用列表以便在嵌套函数中修改

    # 第一遍：收集所有 baseURL 和原始 API 路径
    all_base_urls = set()
    all_trusted_base_urls = set()
    all_route_paths = set()   # 前端路由路径(全局收集，跨文件判定)
    all_method_urls = set()   # 出现在HTTP调用中的URL(全局收集，路由过滤时豁免)
    raw_apis = []  # [(raw_path, source, method, body_info, from_js, bundle)]
    all_secrets = []  # [(type, severity, value, context, from_js, confidence, score, score_note)]

    def handle(item):
        name, url, code = item
        try:
            if code is None:
                log("    [*] 爬取JS: %s" % name)
                result = http_get(url, cfg)
                if result[0] is None:
                    log("    [!] JS爬取失败: %s - %s" % (name, result[1]))
                    return None
                code = result[0]
                log("    [+] JS爬取成功 (%d bytes)" % len(code))
                # 无论Content-Type是否声明，回显成HTML的JS地址都忽略
                if code.lstrip().lower().startswith(("<!doctype", "<html")):
                    log("    [!] 跳过HTML响应: %s" % name)
                    return None
                if max_js_chars and len(code) > max_js_chars:
                    log("  [!] 跳过超大JS(%dKB) %s" % (len(code) // 1024, name))
                    return None
            js_count[0] += 1
            return name, process_js(name, code, url, base_url, cfg)
        except Exception as e:
            # 单个JS异常不应中断整个目标的扫描
            log("  [!] 处理JS异常 %s: %s" % (name, str(e)[:150]))
            return None

    level = [(u, u, None) for u in ext_js]
    level += [("inline#%d" % (i + 1), base_url, c) for i, c in enumerate(inline_js)]
    for _, u, c in level:
        if c is None:
            visited.add(u)

    depth = 0
    chunk_count = 0
    while level:
        log("  [*] 处理深度 %d, 待处理JS: %d" % (depth, len(level)))
        with ThreadPoolExecutor(max_workers=max(1, int(cfg["concurrency"]))) as ex:
            outs = list(ex.map(handle, level))
        nxt = []
        for o in outs:
            if not o:
                continue
            name, r = o
            bundles.add(r["bundle"])
            # 收集 baseURL
            for bu in r.get("base_urls", []):
                all_base_urls.add(bu)
            for bu in r.get("trusted_base_urls", []):
                all_trusted_base_urls.add(bu)
            all_route_paths.update(r.get("route_paths", []))
            all_method_urls.update(r.get("method_urls", []))
            # 收集原始 API 路径
            for raw_path, src, method, body_info in r["apis"]:
                raw_apis.append((raw_path, src, method, body_info, name, r["bundle"]))
            # 收集敏感信息（含置信度字段）
            for sec in r.get("secrets", []):
                all_secrets.append((sec["type"], sec["severity"], sec["value"],
                                    sec.get("context", ""), name,
                                    sec.get("confidence", "中"), sec.get("score", 0),
                                    sec.get("score_note", "")))
            if depth < int(cfg["max_chunk_depth"]):
                for u in r["new_js"]:
                    u = u.split("#")[0]
                    with lock:
                        if u in visited or len(visited) >= MAX_JS_PER_TARGET:
                            continue
                        visited.add(u)
                    nxt.append((u, u, None))
        chunk_count += len(nxt)
        level = nxt
        depth += 1
    stats["chunk_js"] = chunk_count
    stats["bundles"] = ",".join(sorted(bundles))

    # 第二遍：用全局 baseURL 解析所有 API 路径
    global_base_urls = sorted(all_base_urls, key=len, reverse=True)
    global_trusted = sorted(all_trusted_base_urls, key=len, reverse=True)
    if global_trusted:
        log("  [*] 可信 baseURL(显式配置): %s" % ", ".join(global_trusted[:5]))
    if global_base_urls:
        log("  [*] 全部候选 baseURL: %s" % ", ".join(global_base_urls[:8]))
    else:
        log("  [!] 未检测到任何 baseURL，使用页面 URL 作为基础")

    # 缓存解析所需的中间态：上层拿到动态实证 baseURL 后可复用，无需重新爬取JS
    stats["_raw_apis"] = raw_apis
    stats["_base_urls"] = global_base_urls
    stats["_trusted_urls"] = global_trusted
    stats["_route_paths"] = all_route_paths
    stats["_method_urls"] = all_method_urls
    stats["_cfg"] = cfg

    # 全局过滤前端路由路径 + baseURL 自剔除 + 内网残留地址剔除
    results = resolve_raw_apis(raw_apis, page_url, global_base_urls, global_trusted,
                               all_route_paths, all_method_urls)

    # 输出域名归属统计，便于确认是否用了真实API域名
    if results:
        by_host = {}
        for r in results:
            h = urlparse(r[1]).netloc.lower()
            by_host[h] = by_host.get(h, 0) + 1
        log("  [+] 接口域名分布: %s" % ", ".join("%s(%d)" % (h, c) for h, c in
                                              sorted(by_host.items(), key=lambda x: -x[1])[:5]))

    log("  [+] 静态扫描完成: 处理JS %d, 提取接口 %d" % (js_count[0], len(results)))
    # 敏感信息：跨JS去重(同 类型+值 只留一条)，写入 stats 供上层输出
    dedup = {}
    for rec in all_secrets:
        key = (rec[0], rec[2])  # (type, value)
        prev = dedup.get(key)
        if prev is None or rec[6] > prev[6]:  # 跨JS去重时保留置信分数更高的一条
            dedup[key] = rec
    stats["_secrets"] = list(dedup.values())
    if stats["_secrets"]:
        by_sev = {}
        for rec in stats["_secrets"]:
            by_sev[rec[1]] = by_sev.get(rec[1], 0) + 1
        log("  [+] 敏感信息: %d 条 (%s)" % (
            len(stats["_secrets"]),
            ", ".join("%s=%d" % (k, v) for k, v in sorted(by_sev.items()))))
    return results


# ---------------------------------------------------------------- 动态抓包
def dynamic_scan(page_url, cfg):
    """动态抓包 + 主动触发登录，返回 (api_rows, cookies, base_urls)。
    主动登录请求本身即可反推后端业务前缀（如 POST /index.php/User/Login -> http://host/index.php）。
    """
    log("  [*] 启动动态抓包: %s" % page_url)
    payload = {
        "url": page_url,
        "wait_ms": int(cfg["puppeteer_wait_ms"]),
        "timeout_ms": int(cfg["request_timeout"]) * 1000,
        "click_selector": cfg.get("login_button_selector") or "",
        "user_agent": cfg["user_agent"],
        "auto_login": bool(cfg.get("dynamic_auto_login", True)),
        "mock_user": cfg.get("dynamic_mock_user") or "test",
        "mock_pass": cfg.get("dynamic_mock_pass") or "test123",
        "max_routes": int(cfg.get("dynamic_max_routes", 6)),
    }
    # 自动登录 + 路由遍历会显著拉长动态阶段耗时，超时预算相应放宽
    timeout = int(cfg["request_timeout"]) * 2 + 3 * int(payload["wait_ms"] / 1000 + 1) + 90
    res = run_node(DYN_SCRIPT, json.dumps(payload).encode("utf-8"), timeout=timeout)
    if not res.get("ok"):
        log("  [!] 动态抓包异常 %s: %s" % (page_url, res.get("error")))
        return [], [], []

    reqs = res.get("requests", [])
    cookies = res.get("cookies") or []
    base_urls = derive_dynamic_bases(reqs, page_url, cfg)
    if base_urls:
        log("  [*] 动态推导 baseURL: %s" % ", ".join(base_urls[:5]))
    if cookies:
        log("  [*] 动态获取 Cookie: %d 个" % len(cookies))

    rows = [(r["method"].upper(), r["url"], "dynamic_puppeteer", "", "dynamic", None)
            for r in reqs
            if not _is_static_url(r["url"])
            and not THIRD_PARTY_HOST.match(r["url"]) and not NOISE_HOST.match(r["url"])]
    log("  [+] 动态抓包完成: 捕获请求 %d" % len(reqs))
    return rows, cookies, base_urls


def _is_static_url(url):
    p = urlparse(url)
    return bool(STATIC_EXT.search(p.path or ""))


# 登录类接口的末段特征，用于把它从"接口URL"降级为"baseURL 来源"
_LOGIN_ENDPOINT = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|sign_in|auth|token|session|sso|passport|"
    r"dologin|do_login|logincheck|checklogin|userlogin)(?:[./?]|$)", re.I)

# 动态脚本/页面入口后缀（index.php、Default.aspx 等）
_SCRIPT_EXT = re.compile(r"\.(?:php|aspx?|jsp|do|action|ashx|cgi)$", re.I)


# REST 风格里常见的"认证分组"目录名，登录接口前缀推导时应一并剔除
_AUTH_GROUP = re.compile(
    r"^(?:auth|authenticate|authentication|user|users|account|accounts|member|members|"
    r"session|sessions|passport|sso|login|signin|admin|sys|system|portal)$", re.I)


def _login_base_prefix(segs):
    """从登录接口的路径段推导业务前缀（不含登录endpoint本身）。
    /index.php/User/Login  -> /index.php          （入口脚本 index.php 属于业务前缀，User 是框架路由）
    /admin-api/auth/login  -> /admin-api          （auth 是认证分组，一并剔除）
    /api/v1/login          -> /api/v1
    /User/Login            -> ""                   （无入口脚本、无API风格前缀，base 即 origin）
    """
    if len(segs) <= 1:
        return ""
    body = segs[:-1]
    # 入口脚本（index.php / Default.aspx 等）之后的是路由，它本身及之前属于业务前缀
    for i, seg in enumerate(body):
        if _SCRIPT_EXT.search(seg):
            return "/" + "/".join(body[:i + 1])
    # 无入口脚本：剔除末段认证分组名（如 /admin-api/auth/login 中的 auth）
    if len(body) >= 2 and _AUTH_GROUP.match(body[-1]):
        body = body[:-1]
    # 只剩控制器层级（如 /User/Login 的 User）且不像 API 前缀时，不臆造前缀
    if len(body) == 1 and not re.search(r"api|rest|gateway|service|v\d", body[0], re.I):
        return ""
    return "/" + "/".join(body)


def derive_dynamic_bases(reqs, page_url, cfg=None):
    """从动态捕获的绝对请求URL反推 baseURL（第三层：候选打分 + 探活校验）。

    核心思想：登录接口的完整URL = baseURL + 登录endpoint。
      POST http://host/index.php/User/Login  -> baseURL = http://host/index.php
      POST http://host/admin-api/auth/login  -> baseURL = http://host/admin-api
    加权规则：登录接口反推(100) > 同origin最长公共路径段前缀(60) > 纯origin(20)。
    探活校验：候选所在 origin 完全不可达（连接失败/超时）时直接丢弃。
    """
    origin_paths = {}  # origin -> [[seg, seg, ...], ...]
    login_origins = set()
    cands = {}         # base -> weight

    def add(base, weight):
        base = base.rstrip("/")
        if not base or not re.match(r"^https?://[^/]+", base, re.I):
            return
        # 第三方统计/CDN/文档站点的请求不是业务接口，不能拿来当 baseURL
        if THIRD_PARTY_HOST.match(base) or NOISE_HOST.match(base):
            return
        cands[base] = max(cands.get(base, 0), weight)

    for r in reqs:
        url = str(r.get("url") or "").split("#")[0]
        m = re.match(r"^(https?://[^/]+)(/[^?]*)?", url, re.I)
        if not m:
            continue
        origin = m.group(1)
        path = m.group(2) or "/"
        segs = [s for s in path.split("/") if s]
        origin_paths.setdefault(origin, []).append(segs)

        if not _LOGIN_ENDPOINT.search(path) or not segs:
            continue
        login_origins.add(origin)
        add(origin + _login_base_prefix(segs), 100)

    # 同 origin 下多个接口的最长公共"完整路径段"前缀（按段比较，避免字符级切出半截段）
    for origin, seg_lists in origin_paths.items():
        # 登录接口所在的 origin 是业务后端，其下接口前缀权重更高
        weight = 80 if origin in login_origins else 60
        if len(seg_lists) >= 2:
            common = []
            for group in zip(*seg_lists):
                if len(set(group)) == 1:
                    common.append(group[0])
                else:
                    break
            if common:
                add(origin + "/" + "/".join(common), weight)
        add(origin, 20)

    # 探活校验：完全不可达的 origin 直接剔除（只要有其他候选）
    if cfg is not None and len(cands) > 1:
        checked = {}
        for base in cands:
            origin = re.match(r"^(https?://[^/]+)", base, re.I).group(1)
            if origin not in checked:
                checked[origin] = _origin_reachable(origin, cfg)
        alive = {b: w for b, w in cands.items() if checked.get(re.match(r"^(https?://[^/]+)", b, re.I).group(1), True)}
        if alive:
            cands = alive

    page_host = (urlparse(page_url).hostname or "").lower()
    page_root = _registrable(page_host)
    ranked = sorted(
        cands.items(),
        key=lambda kv: (kv[1] + (15 if page_root and _registrable(urlparse(kv[0]).hostname or "") == page_root else 0),
                        len(kv[0])),
        reverse=True)
    return [b for b, _ in ranked[:4]]


def _origin_reachable(origin, cfg):
    """探活：对 origin 发一次轻量 GET，有任何HTTP响应即视为可达；连接失败/超时视为不可达。"""
    try:
        with _sem:
            requests.get(origin + "/", timeout=min(6, int(cfg["request_timeout"])),
                         verify=False, allow_redirects=False,
                         headers={"User-Agent": cfg["user_agent"]})
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- 单目标流程
def scan_target(url, cfg):
    stats = {"target": url, "bundles": "", "external_js": 0, "inline_js": 0, "chunk_js": 0,
             "static_count": 0, "dynamic_count": 0, "dynamic_used": "no", "error": "",
             "_secrets": [], "_cookies": [], "dynamic_base": ""}
    rows = []
    log("[*] 扫描 %s" % url)
    try:
        static_rows = static_scan(url, cfg, stats)
    except Exception as e:
        static_rows = []
        stats["error"] = "静态阶段异常: %s" % str(e)[:150]

    merged = {k: v for k, v in (((r[0], r[1]), r) for r in _dedupe_api_rows(static_rows))}
    rows.extend(merged.values())
    stats["static_count"] = len(merged)

    # 是否需要动态兜底：静态为0、或静态结果里 baseURL 明显不可信（缺失/内网/与页面域名不一致）
    need_dynamic, reason = _need_dynamic(static_rows, url, stats)
    if need_dynamic and cfg.get("enable_dynamic", True):
        stats["dynamic_used"] = "yes"
        log("  [~] %s，启动动态抓包: %s" % (reason, url))
        try:
            dyn, cookies, dyn_bases = dynamic_scan(url, cfg)
        except Exception as e:
            dyn, cookies, dyn_bases = [], [], []
            stats["error"] = (stats["error"] + "; " if stats["error"] else "") + "动态阶段异常: %s" % str(e)[:150]

        stats["_cookies"] = cookies
        if dyn_bases:
            stats["dynamic_base"] = dyn_bases[0]
        # 动态推导的 baseURL 作为最高可信候选，重新解析已缓存的静态接口（无需再爬JS），
        # 修正源码里错误/缺失/内网的 baseURL（如 index.php 伪静态前缀）
        if dyn_bases and stats.get("_raw_apis"):
            try:
                merged_trusted = list(dict.fromkeys(list(dyn_bases) + list(stats.get("_trusted_urls") or [])))
                static_rows2 = resolve_raw_apis(
                    stats["_raw_apis"], url, stats.get("_base_urls") or [], merged_trusted,
                    stats.get("_route_paths") or set(), stats.get("_method_urls") or set())
            except Exception as e:
                static_rows2 = []
                log("  [!] 动态baseURL重解析失败: %s" % str(e)[:120])
            if static_rows2:
                rows = _dedupe_api_rows(static_rows2)
                stats["static_count"] = len(rows)
                log("  [+] 动态 baseURL 重解析静态接口: %d 条" % len(rows))

        seen = {(r[0], r[1]) for r in rows}
        for r in dyn:
            k = (r[0], r[1])
            if k in seen:
                continue
            # 动态抓到的是真实业务请求，直接采用；但纯静态资源/纯域名已在上层过滤
            seen.add(k)
            rows.append(r)
            stats["dynamic_count"] += 1

    log("[+] 完成 %s 静态=%d 动态=%d" % (url, stats["static_count"], stats["dynamic_count"]))
    return stats, [(url,) + r for r in rows]


def _need_dynamic(static_rows, page_url, stats=None):
    """判断是否需要启动动态抓包取真值。返回 (是否需要, 原因)。"""
    if not static_rows:
        return True, "静态结果为0"
    page_host = (urlparse(page_url).hostname or "").lower()
    hosts = set()
    for r in static_rows:
        h = (urlparse(r[1]).hostname or "").lower()
        if h:
            hosts.add(h)
    if not hosts:
        return True, "静态结果无绝对域名"
    # 解析出的接口大量落在内网/本地地址
    if any(PRIVATE_HOST.match(h) and not PRIVATE_HOST.match(page_host) for h in hosts):
        return True, "静态结果含内网/本地开发地址"
    # 静态接口与页面不同域，且没有可信baseURL佐证 -> baseURL 可能没识别对
    if all(h != page_host for h in hosts) and not any(
            _registrable(h) == _registrable(page_host) for h in hosts):
        return True, "静态接口域名与页面不一致"
    # JS 里完全没有解析出任何 baseURL 候选：接口可能缺业务前缀（如 index.php），
    # 只能靠动态抓包的真实请求反推
    if stats is not None and not (stats.get("_base_urls") or stats.get("_trusted_urls")):
        return True, "JS 未解析出 baseURL"
    # baseURL 只有裸 origin、接口全部落在页面根路径：可能漏了伪静态业务前缀（如 index.php），
    # 抽样探活接口，全部 404 说明前缀确实缺失
    if stats is not None:
        base_is_bare = all(
            not urlparse(_fill_loc_tokens(b, page_url)).path.strip("/")
            for b in (stats.get("_base_urls") or stats.get("_trusted_urls") or [""]))
        if base_is_bare and _all_sample_404(static_rows, page_url, stats):
            return True, "静态接口探活全部404(疑似缺业务前缀)"
    return False, ""


def _all_sample_404(static_rows, page_url, stats, limit=3):
    """抽样探活静态接口：仅对无副作用的 GET/UNKNOWN 接口发请求，全部 404 才返回 True。"""
    cfg = stats.get("_cfg") or {}
    samples = [r for r in static_rows if r[0] in ("GET", "UNKNOWN")][:limit]
    if not samples:
        return False
    got_404 = 0
    for r in samples:
        try:
            with _sem:
                resp = requests.get(r[1], timeout=min(8, int(cfg.get("request_timeout", 10))),
                                    verify=False, allow_redirects=False,
                                    headers={"User-Agent": cfg.get("user_agent", "Mozilla/5.0")})
            if resp.status_code == 404:
                got_404 += 1
            else:
                return False
        except Exception:
            return False
    return got_404 == len(samples)


# ---------------------------------------------------------------- 未授权访问检测
def _http_probe(url, method, headers, cfg, allow_redirects=True, data=None):
    """
    发起一次探测请求，返回 (status_code, body_text, final_url) 或 None。
    allow_redirects=False 时可检测是否被重定向至登录页。
    data: POST/PUT/PATCH 请求的 JSON 数据（dict 或 None）
    """
    try:
        with _sem:
            fn = getattr(requests, method.lower(), requests.get)
            kwargs = {
                "timeout": cfg["request_timeout"],
                "verify": False,
                "headers": headers,
                "allow_redirects": allow_redirects,
            }
            # POST/PUT/PATCH 带 JSON body
            if data is not None and method.upper() in ("POST", "PUT", "PATCH"):
                kwargs["json"] = data
            r = fn(url, **kwargs)
        ctype = r.headers.get("Content-Type", "").lower()
        enc = r.encoding if (r.encoding and "charset" in ctype) else "utf-8"
        body = r.content.decode(enc, errors="replace")
        final_url = r.url if allow_redirects else (r.headers.get("Location") or "")
        return r.status_code, body, final_url
    except Exception:
        return None


def _is_login_redirect(final_url, target_url):
    """判断重定向目标是否像登录页（含 login/signin/auth 路径关键词）。"""
    if not final_url:
        return False
    path = urlparse(final_url).path.lower()
    return any(k in path for k in ("/login", "/signin", "/auth", "/sso", "/oauth"))


def _similarity(a, b):
    """两段文本的相似度 0~1（difflib SequenceMatcher）。"""
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:4000], b[:4000]).ratio()


# ---------------------------------------------------------------- 路径占位符模拟
MOCK_UUID = "123e4567-e89b-12d3-a456-426614174000"
PLACEHOLDER_BRACE = re.compile(r"\{([^{}]{1,80})\}")
PLACEHOLDER_PERCENT = re.compile(r"%[sd]")
PLACEHOLDER_COLON = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_]{0,30})(?=[/?#]|$)")


def _infer_type(name):
    """根据字段名推断数据类型，返回 'number'/'boolean'/'array'/'object'/'string'"""
    n = re.sub(r"[_\-\s]", "", name).lower()
    
    # 布尔类型
    bool_prefixes = ("is", "has", "can", "should", "will", "need")
    bool_words = ("enable", "disable", "flag", "active", "valid", "deleted", "removed",
                  "visible", "hidden", "locked", "checked", "selected", "required", "optional")
    if any(n.startswith(p) for p in bool_prefixes):
        return "boolean"
    if any(w in n for w in bool_words):
        return "boolean"
    
    # 数组类型（复数形式或特定关键词）
    if n.endswith("ids") or n.endswith("items") or n.endswith("tags"):
        return "array"
    if any(k in n for k in ("list", "array", "files", "images", "urls", "links", "attachments")):
        return "array"
    
    # 对象类型
    if any(k in n for k in ("filter", "query", "params", "config", "setting", "option", "meta")):
        return "object"
    
    # 数字类型
    number_words = ("page", "size", "count", "num", "amount", "price", "quantity", "qty",
                    "sort", "order", "level", "rank", "score", "rate", "ratio", "percent",
                    "age", "year", "month", "day", "hour", "minute", "second", "duration",
                    "width", "height", "length", "weight", "limit", "offset", "index",
                    "total", "max", "min", "start", "end", "begin", "finish", "from", "to")
    if any(w in n for w in number_words):
        return "number"
    if n.endswith("id") and not n.endswith("valid"):
        return "number"
    
    return "string"


def _mock_value(name):
    """根据字段名推断模拟值，支持类型推断和更丰富的字段覆盖"""
    n = re.sub(r"[_\-\s]", "", name).lower()
    type_hint = _infer_type(name)
    
    # UUID/GUID
    if "uuid" in n or "guid" in n:
        return MOCK_UUID
    
    # 布尔类型
    if type_hint == "boolean":
        if any(w in n for w in ("enable", "active", "valid", "visible")):
            return True
        if any(w in n for w in ("disable", "delete", "remove", "hidden", "lock")):
            return False
        return True
    
    # 数组类型
    if type_hint == "array":
        if n.endswith("ids"):
            return [1, 2, 3]
        if "tag" in n:
            return ["tag1", "tag2"]
        if "file" in n or "image" in n or "photo" in n:
            return ["file1.jpg", "file2.jpg"]
        return [1, 2, 3]
    
    # 对象类型
    if type_hint == "object":
        return {}
    
    # 数字类型
    if type_hint == "number":
        if n.endswith("id"):
            return 1
        if n in ("page", "pagenum", "pageno", "pageindex", "pagecode", "current", "curpage", "p"):
            return 1
        if any(k in n for k in ("pagesize", "size", "limit", "rows", "count", "num", "perpage")):
            return 10
        if any(k in n for k in ("amount", "price", "money", "fee", "cost", "total")):
            return 100.00
        if any(k in n for k in ("sort", "order", "rank", "index")):
            return 0
        if any(k in n for k in ("age",)):
            return 25
        if any(k in n for k in ("year",)):
            return 2024
        if any(k in n for k in ("month",)):
            return 1
        if any(k in n for k in ("day",)):
            return 1
        if any(k in n for k in ("hour",)):
            return 0
        if any(k in n for k in ("minute", "second",)):
            return 0
        if any(k in n for k in ("width",)):
            return 1920
        if any(k in n for k in ("height",)):
            return 1080
        if any(k in n for k in ("rate", "ratio", "percent")):
            return 0.5
        return 1
    
    # 字符串类型 - 扩展覆盖
    # 联系方式
    if any(k in n for k in ("phone", "mobile", "tel")):
        return "13800138000"
    if "mail" in n:
        return "test@example.com"
    if any(k in n for k in ("qq", "wechat", "weixin")):
        return "12345678"
    
    # 用户相关
    if n in ("username", "user", "account", "login", "loginname"):
        return "test"
    if n in ("password", "passwd", "pwd"):
        return "test123"
    if n in ("name", "nickname", "realname", "truename"):
        return "测试用户"
    if any(k in n for k in ("avatar", "headimg", "headicon", "photo")):
        return "https://example.com/avatar.jpg"
    if any(k in n for k in ("gender", "sex")):
        return "male"
    if "birthday" in n:
        return "1990-01-01"
    if any(k in n for k in ("address", "location")):
        return "北京市朝阳区"
    
    # 时间日期
    if any(k in n for k in ("date", "day", "month", "year")):
        return "2024-01-01"
    if any(k in n for k in ("time", "datetime", "timestamp")):
        return "2024-01-01 00:00:00"
    if n in ("starttime", "begintime", "fromdate"):
        return "2024-01-01"
    if n in ("endtime", "todate"):
        return "2024-12-31"
    
    # 认证相关
    if any(k in n for k in ("token", "secret", "key", "apikey", "appkey")):
        return "test_token_xxx"
    if any(k in n for k in ("signature", "sign")):
        return "abc123def456"
    if any(k in n for k in ("code", "captcha", "verify", "smscode")):
        return "123456"
    
    # 内容相关
    if n in ("title", "subject", "topic"):
        return "测试标题"
    if n in ("content", "body", "text", "description", "desc", "detail", "intro"):
        return "测试内容"
    if n in ("remark", "memo", "note", "comment"):
        return "测试备注"
    if n in ("url", "link", "href"):
        return "https://example.com"
    if n in ("image", "img", "pic", "picture", "cover"):
        return "https://example.com/image.jpg"
    
    # 状态相关
    if n in ("status", "state"):
        return 1
    if n in ("type", "kind", "category", "cate"):
        return 1
    if n in ("role", "level", "grade"):
        return 1
    if n in ("tag", "label"):
        return "标签1"
    
    # 排序相关
    if n in ("sort", "orderby", "sortby"):
        return "id"
    if n in ("order", "direction", "dir"):
        return "asc"
    
    # 关键词/搜索
    if n in ("keyword", "keywords", "search", "query", "q"):
        return "测试"
    
    # 文件相关
    if n in ("filename", "name"):
        return "test.txt"
    if n in ("filepath", "path"):
        return "/uploads/test.txt"
    if n in ("filesize",):
        return 1024
    
    return "1"


def materialize_api_url(url):
    """
    把接口URL中的常见路径占位符替换为模拟值，便于实际发起探测。
    支持 {id} / {userId}、:id、%s / %d 三类写法。
    返回 (可请求的URL, 替换说明)，无占位符时说明为空串。
    """
    notes = []

    def brace_sub(m):
        val = _mock_value(m.group(1))
        notes.append("%s→%s" % (m.group(0), val))
        return str(val)

    def percent_sub(m):
        notes.append("%s→1" % m.group(0))
        return "1"

    def colon_sub(m):
        val = _mock_value(m.group(1))
        notes.append("%s→%s" % (m.group(0), val))
        return str(val)

    new = PLACEHOLDER_BRACE.sub(brace_sub, url)
    new = PLACEHOLDER_PERCENT.sub(percent_sub, new)
    new = PLACEHOLDER_COLON.sub(colon_sub, new)
    return new, "；".join(notes)


def generate_curl_command(url, method, body_info=None):
    """
    生成可直接执行的curl命令字符串
    """
    method = method.upper() if method else "GET"
    # 未知方法按 GET 处理（curl 默认即 GET，无需 -X）
    if method in ("UNKNOWN", "", "NONE"):
        method = "GET"
    probe_url, _ = materialize_api_url(url)

    parts = ["curl"]

    # 方法：GET 时省略 -X（curl 默认 GET）
    if method != "GET":
        parts.append("-X %s" % method)

    # URL
    parts.append('"%s"' % probe_url)

    # Body
    if method in ("POST", "PUT", "PATCH"):
        mock_body = generate_mock_body(url, method, body_info)
        if mock_body:
            body_json = json.dumps(mock_body, ensure_ascii=False)
            # Windows下用双引号包裹JSON，内部转义
            parts.append("-d '%s'" % body_json)
            parts.append('-H "Content-Type: application/json"')
        else:
            parts.append("-d '{}'")
            parts.append('-H "Content-Type: application/json"')

    return " ".join(parts)


def build_burp_request(url, method, body=None, extra_headers=None, user_agent=None, host_override=None):
    """构建可直接粘贴到 Burp Repeater 的原始 HTTP 请求报文（Host/Content-Length 自动补全）。"""
    p = urlparse(url)
    method = (method or "GET").upper()
    if method in ("UNKNOWN", "", "NONE"):
        method = "GET"
    host = host_override or p.netloc
    path = p.path or "/"
    if p.query:
        path += "?" + p.query

    headers = {"Host": host}
    headers["User-Agent"] = user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    headers["Accept"] = "*/*"
    headers["Connection"] = "close"

    body_text = ""
    if method in ("POST", "PUT", "PATCH"):
        if body:
            body_text = json.dumps(body, ensure_ascii=False)
        else:
            body_text = "{}"
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body_text.encode("utf-8")))
    if extra_headers:
        headers.update(extra_headers)

    head = "%s %s HTTP/1.1" % (method, path)
    lines = [head] + ["%s: %s" % (k, v) for k, v in headers.items()]
    return "\n".join(lines) + "\n\n" + body_text


def infer_body_from_path(path):
    """根据URL路径推断可能的请求体结构，覆盖更多业务场景"""
    path_lower = path.lower()

    # ---- 认证相关 ----
    if any(k in path_lower for k in ("/login", "/signin", "/auth", "/sso")):
        return {"username": "test", "password": "test123"}
    if any(k in path_lower for k in ("/register", "/signup")):
        return {"username": "testuser", "password": "test123", "phone": "13800138000"}
    if any(k in path_lower for k in ("/forgot", "/reset", "/retrieve")) and "password" in path_lower:
        return {"phone": "13800138000", "code": "123456", "newPassword": "test123"}
    if any(k in path_lower for k in ("/sms", "/captcha", "/verify")):
        return {"phone": "13800138000", "type": "login"}
    if "/logout" in path_lower or "/signout" in path_lower:
        return {}

    # ---- 用户信息 ----
    if any(k in path_lower for k in ("/userinfo", "/profile", "/myinfo")):
        return None  # 通常GET不需要body
    if "/user" in path_lower and any(k in path_lower for k in ("/update", "/edit", "/modify", "/save")):
        return {"nickname": "测试用户", "avatar": "https://example.com/avatar.jpg"}
    if "/user" in path_lower and any(k in path_lower for k in ("/password", "/changepwd")):
        return {"oldPassword": "old123", "newPassword": "new123"}

    # ---- 搜索/查询 ----
    if "/search" in path_lower:
        return {"keyword": "测试", "page": 1, "pageSize": 10}
    if "/export" in path_lower:
        return {"page": 1, "pageSize": 100, "keyword": ""}

    # ---- 列表/分页查询 ----
    if any(k in path_lower for k in ("/list", "/query", "/getlist", "/find", "/search")):
        return {"page": 1, "pageSize": 10}

    # ---- 订单相关 ----
    if "/order" in path_lower and "/create" in path_lower:
        return {"productId": 1, "quantity": 1, "addressId": 1}
    if "/order" in path_lower and any(k in path_lower for k in ("/cancel", "/close")):
        return {"orderId": 1, "reason": "测试取消"}
    if "/order" in path_lower and "/pay" in path_lower:
        return {"orderId": 1, "payMethod": "alipay"}

    # ---- 支付/交易 ----
    if "/pay" in path_lower or "/payment" in path_lower:
        return {"orderId": 1, "amount": 100.00, "payMethod": "alipay"}
    if "/withdraw" in path_lower or "/cash" in path_lower:
        return {"amount": 100.00, "bankCard": "6222000000000000"}

    # ---- 文件上传 ----
    if "/upload" in path_lower:
        return None  # 文件上传通常是multipart，不适合JSON

    # ---- 消息/通知 ----
    if any(k in path_lower for k in ("/message", "/notice", "/notification")):
        if any(k in path_lower for k in ("/send", "/create", "/add")):
            return {"title": "测试消息", "content": "测试内容", "type": 1}
        return {"page": 1, "pageSize": 10}

    # ---- 收藏/点赞 ----
    if "/collect" in path_lower or "/favorite" in path_lower:
        return {"targetId": 1, "type": 1}
    if "/like" in path_lower or "/thumb" in path_lower:
        return {"targetId": 1, "type": 1}

    # ---- 评论 ----
    if "/comment" in path_lower and any(k in path_lower for k in ("/add", "/create", "/post")):
        return {"targetId": 1, "content": "测试评论", "parentId": 0}

    # ---- 批量操作 ----
    if any(k in path_lower for k in ("/batch", "/bulk", "/multi")):
        return {"ids": [1, 2, 3], "action": "update"}

    # ---- 删除操作 ----
    if any(k in path_lower for k in ("/delete", "/remove", "/del")):
        return {"id": 1}

    # ---- 配置/设置 ----
    if any(k in path_lower for k in ("/config", "/setting", "/preference")):
        return {"key": "test", "value": "test"}

    return None


def _fill_dynamic_value(node, key_name=""):
    """递归填充AST提取结构中的 <dynamic> 占位符，支持嵌套对象和数组"""
    if isinstance(node, dict):
        result = {}
        for k, v in node.items():
            if v == "<dynamic>":
                result[k] = _mock_value(k)
            elif isinstance(v, (dict, list)):
                result[k] = _fill_dynamic_value(v, k)
            elif v == "" or v is None:
                # AST中提取到的空字符串/空值：用mock值填充，避免生成无意义的空body
                result[k] = _mock_value(k)
            else:
                result[k] = v
        return result
    elif isinstance(node, list):
        filled = [_fill_dynamic_value(item, key_name) for item in node]
        # 空数组填充为占位元素，便于后端进入业务分支
        return filled if filled else [1]
    elif node == "<dynamic>":
        return _mock_value(key_name)
    return node


def _build_body_from_keys(keys, url_path=""):
    """从AST提取的键名列表生成mock body，根据键名推断类型和值"""
    body = {}
    for k in keys:
        body[k] = _mock_value(k)
    return body


def generate_mock_body(url, method, body_info=None):
    """
    根据URL路径和提取到的body信息生成智能mock数据
    优先级: AST提取的样本结构 > AST提取的键名 > URL路径推断 > 默认空对象
    """
    if method.upper() not in ("POST", "PUT", "PATCH"):
        return None

    # 1. 优先使用AST提取到的结构（支持嵌套）
    if body_info:
        if body_info.get("sample"):
            return _fill_dynamic_value(body_info["sample"])
        elif body_info.get("keys"):
            parsed = urlparse(url)
            return _build_body_from_keys(body_info["keys"], parsed.path)

    # 2. 从URL路径推断可能的参数
    parsed = urlparse(url)
    inferred = infer_body_from_path(parsed.path)
    if inferred is not None:
        return inferred

    # 3. 默认空对象
    return {}


def _is_json_data(body):
    """检查响应体是否像有效的JSON业务数据"""
    body = body.strip()
    if not body:
        return False, ""
    
    # 检查是否是JSON格式
    if body.startswith("{") or body.startswith("["):
        try:
            import json
            data = json.loads(body)
            
            # 检查JSON复杂度（嵌套深度和大小）
            def get_depth(obj, current=0):
                if isinstance(obj, dict):
                    if not obj:
                        return current
                    return max(get_depth(v, current + 1) for v in obj.values())
                elif isinstance(obj, list):
                    if not obj:
                        return current
                    return max(get_depth(v, current + 1) for v in obj)
                return current
            
            depth = get_depth(data)
            size = len(body)
            
            # 复杂度高或体积大的JSON更可能是真实业务数据
            if depth >= 3 or size > 500:
                return True, "JSON结构复杂(深度%d, 大小%d字节)" % (depth, size)
            
            # 检查常见的数据字段名
            if isinstance(data, dict):
                data_fields = ["data", "result", "items", "records", "content", "value", "info", 
                              "list", "rows", "users", "orders", "products", "details"]
                found_fields = [f for f in data_fields if f in data]
                if found_fields:
                    return True, "JSON对象含数据字段: %s" % ", ".join(found_fields[:3])
                # 字段数量多也说明是真实数据
                if len(data) >= 3:
                    return True, "JSON对象含%d个字段" % len(data)
            elif isinstance(data, list):
                if len(data) > 0:
                    return True, "JSON数组含%d个元素" % len(data)
        except:
            pass
    
    # 检查是否像XML数据
    if body.startswith("<?xml") or body.startswith("<"):
        if "<data>" in body or "<result>" in body or "<item>" in body:
            return True, "XML数据"
    
    return False, ""


def _match_data_keywords(body, kws):
    """匹配业务数据关键词，对空白/大小写不敏感。

    兼容 "code":0 / "code": 0 / "Code":0 等不同写法（pretty-print 的 JSON 很常见），
    避免因格式差异漏判。返回命中的关键词列表。
    """
    if not body or not kws:
        return []
    hits = []
    pending = []
    for kw in kws:
        k = str(kw)
        if k in body:
            hits.append(k)
        else:
            pending.append(k)
    if pending:
        # 仅在有未命中项时才做归一化（去空白+小写），避免大响应体的无谓开销
        compact = re.sub(r"\s+", "", body).lower()
        for k in pending:
            kc = re.sub(r"\s+", "", k).lower()
            if kc and kc in compact:
                hits.append(k)
    return hits


def _judge_unauth(status, body, final_url, target_url, cfg):
    """
    根据状态码、响应体内容、实际落地URL判断未授权访问风险等级。
    返回 (risk_level: str, reason: str)
      risk_level: "高风险" / "待复核" / "正常"
    """
    if status is None:
        return "正常", "请求失败"
    
    # 明确重定向到登录页
    if status in (301, 302, 303, 307, 308):
        if _is_login_redirect(final_url, target_url):
            return "正常", "重定向至登录页（已拦截）"
        return "待复核", "重定向至 %s（需人工确认是否为登录拦截）" % (final_url or "未知")
    
    # 标准拒绝状态码
    if status == 401:
        return "正常", "HTTP 401 Unauthorized"
    if status == 403:
        return "正常", "HTTP 403 Forbidden"
    if status == 404:
        return "正常", "HTTP 404 Not Found"
    if status in (204, 205):
        return "正常", "HTTP %d（无响应内容）" % status
    if status in (405, 500, 502, 503):
        return "正常", "HTTP %d" % status
    
    # 响应体含明确鉴权失败标记
    if UNAUTH_FAIL_MARKERS.search(body):
        return "正常", "响应含鉴权失败标记"
    
    min_len = int(cfg.get("unauth_min_body_len", 10))
    
    if status == 200:
        if len(body.strip()) < min_len:
            return "正常", "响应体过短（疑似空接口）"
        
        # 返回HTML页面，多半是SPA前端路由回退，不能当作接口数据
        head = body.lstrip()[:200].lower()
        if head.startswith("<!doctype html") or head.startswith("<html"):
            return "待复核", "HTTP 200 但返回HTML页面（疑似前端回退页，需人工确认）"
        
        # 先检查是否是有效的JSON/XML数据结构
        is_data, data_reason = _is_json_data(body)
        if is_data:
            # 再检查是否命中业务关键词
            kws = cfg.get("unauth_data_keywords") or []
            hit = _match_data_keywords(body, kws)
            if hit:
                return "高风险", "HTTP 200 + %s + 数据特征: %s" % (data_reason, ", ".join(hit[:3]))
            else:
                return "高风险", "HTTP 200 + %s（疑似业务数据）" % data_reason
        
        # 命中业务数据关键词 → 高风险
        kws = cfg.get("unauth_data_keywords") or []
        hit = _match_data_keywords(body, kws)
        if hit:
            return "高风险", "HTTP 200 + 数据特征命中: %s" % ", ".join(hit[:3])
        
        # 响应体较长（>200字节）且非HTML，可能是业务数据但无法确认结构
        if len(body.strip()) > 200:
            return "待复核", "HTTP 200 + 响应体较长(%d字节，非HTML/JSON，需人工核实)" % len(body.strip())
        
        # 200 但无法判断内容 → 待复核（避免误报）
        return "待复核", "HTTP 200（无数据特征/鉴权标记，需人工核实）"
    
    # 其他2xx（204/206等）
    if 200 < status < 300:
        return "待复核", "HTTP %d（需人工确认）" % status
    
    return "正常", "HTTP %d（未判定为风险）" % status


def unauth_scan(target_url, api_rows, cfg):
    """
    对 api_rows 中的接口逐个做未授权探测。
    api_rows 每行格式: (target, method, api_url, source, from_js, bundle)
    返回 unauth_rows 用于写入 unauth_report.csv。
    """
    if not cfg.get("enable_unauth_scan"):
        return []

    test_methods = {m.upper() for m in (cfg.get("unauth_test_methods") or ["GET"])}
    max_apis = int(cfg.get("unauth_max_apis", 300))
    auth_headers = dict(cfg.get("unauth_auth_headers") or {})
    base_headers = {"User-Agent": cfg["user_agent"]}

    # 只测试目标站或其子域下的URL，且方法在测试范围内；优先去重 url 保留第一次出现的方法
    # 对于 UNKNOWN 方法的接口，会同时用 GET 和 POST 测试
    seen_urls = {}
    target_parsed = urlparse(target_url)
    target_domain = target_parsed.netloc.lower()
    # 提取主域名（如 kkty1.com）
    target_base_domain = ".".join(target_domain.split(".")[-2:]) if target_domain else ""
    
    for row in api_rows:
        # row 格式: (target, method, api_url, source, from_js, bundle, body_info)
        _, method, api_url, *_ = row
        body_info = row[6] if len(row) > 6 else None
        orig_method = method
        
        parsed = urlparse(api_url)
        api_domain = parsed.netloc.lower()
        
        # 检查是否属于同一主域名（允许子域名差异）
        if api_domain:
            api_base_domain = ".".join(api_domain.split(".")[-2:])
            if api_base_domain != target_base_domain:
                continue  # 跳过完全不同的域名
        
        # 跳过明显无效/噪声 URL（如 github.com 等公共站点）
        public_domains = ["github.com", "googleapis.com", "unpkg.com", "cdn.jsdelivr.net", "bootcdn.cn"]
        if any(api_domain.endswith(d) for d in public_domains):
            continue
        
        # 处理 UNKNOWN 方法：同时用 GET 和 POST 测试
        if method == "UNKNOWN":
            # 添加 GET 测试
            get_key = (api_url, "GET")
            if get_key not in seen_urls:
                seen_urls[get_key] = ("GET", orig_method, body_info)
            # 添加 POST 测试
            post_key = (api_url, "POST")
            if post_key not in seen_urls:
                seen_urls[post_key] = ("POST", orig_method, body_info)
        else:
            method = method.upper()
            if method not in test_methods:
                continue
            key = (api_url, method)
            if key not in seen_urls:
                seen_urls[key] = (method, orig_method, body_info)
        
        if len(seen_urls) >= max_apis * 2:  # UNKNOWN 会占2个位置，所以放宽限制
            break

    log("  [~] 开始未授权扫描: %d 个接口 (%s)" % (len(seen_urls), target_url))
    result_rows = []
    lock = threading.Lock()

    def probe_one(item):
        (api_url, _method_key), (method, orig_method, body_info) = item
        # 原方法未知时的说明，放到"判断依据"而非方法字段，保持方法列/标题简洁
        method_note = ("（原始方法未知，按%s探测）" % method if orig_method == "UNKNOWN" else "")
        probe_url, mock_note = materialize_api_url(api_url)
        note = (("（占位符模拟: %s）" % mock_note) if mock_note else "") + method_note
        # POST/PUT/PATCH 请求使用智能 body，避免 400 误判
        default_body = generate_mock_body(api_url, method, body_info) if method.upper() in ("POST", "PUT", "PATCH") else None
        try:
            # --- 步骤1: 先不跟随重定向，检测是否直接重定向到登录页 ---
            no_auth_hdrs = dict(base_headers)
            ret_redir = _http_probe(probe_url, method, no_auth_hdrs, cfg, allow_redirects=False, data=default_body)
            if ret_redir and ret_redir[0] in (301, 302, 303, 307, 308):
                redir_url = ret_redir[2]
                if _is_login_redirect(redir_url, target_url):
                    with lock:
                        result_rows.append([target_url, method, api_url,
                                            ret_redir[0], "正常", "重定向至登录页（已拦截）" + note, ""])
                    return
            # --- 步骤2: 跟随重定向后，取最终响应做判断 ---
            ret_no = _http_probe(probe_url, method, no_auth_hdrs, cfg, allow_redirects=True, data=default_body)
            if ret_no is None:
                with lock:
                    result_rows.append([target_url, method, api_url,
                                        "N/A", "正常", "请求失败/超时" + note, ""])
                return
            status_no, body_no, final_url_no = ret_no
            # 跟随重定向后最终落到登录页，说明请求已被拦截
            if (final_url_no and final_url_no.rstrip("/") != probe_url.rstrip("/")
                    and _is_login_redirect(final_url_no, target_url)):
                with lock:
                    result_rows.append([target_url, method, api_url,
                                        status_no, "正常", "跟随重定向至登录页（已拦截）" + note, ""])
                return
            risk, reason = _judge_unauth(status_no, body_no, final_url_no, target_url, cfg)

            # --- 步骤3: 若提供了认证头，做带/不带对比 + 相似度 ---
            contrast = ""
            if auth_headers:
                with_auth_hdrs = {**base_headers, **auth_headers}
                ret_auth = _http_probe(probe_url, method, with_auth_hdrs, cfg, allow_redirects=True, data=default_body)
                if ret_auth:
                    status_auth, body_auth, _ = ret_auth
                    sim = _similarity(body_no, body_auth)
                    min_len = int(cfg.get("unauth_min_body_len", 10))
                    # 条件加严：两次都200 + 认证后有实质内容 + 相似度>0.90 + 无认证后仍有数据特征
                    kws = cfg.get("unauth_data_keywords") or []
                    auth_has_data = bool(_match_data_keywords(body_auth, kws))
                    if (sim > 0.90 and status_auth == 200 and status_no == 200
                            and len(body_auth.strip()) >= min_len and auth_has_data):
                        risk = "高风险"
                        reason = "带认证/不带认证响应高度相似(%.0f%%)，且均含业务数据特征" % (sim * 100)
                    elif sim > 0.70 and status_auth == 200 and status_no == 200:
                        # 相似但未达高风险门槛，升级为待复核
                        if risk == "正常":
                            risk = "待复核"
                            reason = "带/不带认证响应相似度%.0f%%，建议人工核实" % (sim * 100)
                    contrast = "带认证=%s/不带=%s/相似度=%.0f%%" % (status_auth, status_no, sim * 100)

            reason += note
            if risk == "高风险":
                log("  [!!] 高风险-未授权: [%s] %s | %s" % (method, probe_url, reason))
            elif risk == "待复核":
                log("  [?]  待复核: [%s] %s | %s" % (method, probe_url, reason))

            with lock:
                result_rows.append([target_url, method, api_url, status_no,
                                     risk, reason, contrast])
        except Exception as e:
            with lock:
                result_rows.append([target_url, method, api_url,
                                     "ERR", "正常", "探测异常: %s" % str(e)[:100] + note, ""])

    with ThreadPoolExecutor(max_workers=max(1, int(cfg["concurrency"]))) as ex:
        list(ex.map(probe_one, seen_urls.items()))

    # 复核用的复现curl + Burp原始报文：按 (url, 实际测试方法) 找回 body_info
    body_map = {}
    for (api_url, _mkey), (m, _orig, bi) in seen_urls.items():
        body_map[(api_url, m)] = bi
    for r in result_rows:
        real_method = r[1].split("(")[0].strip()
        bi = body_map.get((r[2], real_method))
        cmd = generate_curl_command(r[2], real_method, bi)
        if cmd.startswith("curl ") and " -k " not in cmd[:12]:
            cmd = "curl -k " + cmd[len("curl "):]
        r.append(cmd)
        # 追加 Burp 可直接粘贴的原始请求报文（第9列，仅用于MD报告，写CSV时截断）
        probe_url, _ = materialize_api_url(r[2])
        body = generate_mock_body(r[2], real_method, bi) if real_method in ("POST", "PUT", "PATCH") else None
        r.append(build_burp_request(probe_url, real_method, body=body,
                                    user_agent=cfg["user_agent"]))

    high = sum(1 for r in result_rows if r[4] == "高风险")
    review = sum(1 for r in result_rows if r[4] == "待复核")
    log("[+] 未授权扫描完成 %s 测试=%d 高风险=%d 待复核=%d" % (target_url, len(result_rows), high, review))
    return result_rows


# ---------------------------------------------------------------- 输出CSV
def write_csv(path, header, rows):
    # utf-8-sig 便于Excel直接打开中文；newline='' 避免Windows空行
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def _md_fence(text, lang=""):
    """用足够长的反引号包裹，避免内容里含 ``` 时截断代码块。"""
    fence = "```"
    while fence in text:
        fence += "`"
    return "%s%s\n%s\n%s" % (fence, lang, text, fence)


def write_markdown_report(path, target, unauth_rows, secret_rows, user_agent=None, generated_at=None):
    """生成 Markdown 报告：未授权访问 + 敏感信息泄露，每条含 Burp 可粘贴的完整原始报文。"""
    unauth_rows = unauth_rows or []
    secret_rows = secret_rows or []   # [(sev, typ, val, from_js, ctx, confidence, score, note)]
    high = [r for r in unauth_rows if r[4] == "高风险"]
    review = [r for r in unauth_rows if r[4] == "待复核"]
    sev_order = {"高危": 0, "中危": 1, "低危": 2}
    secret_sorted = sorted(secret_rows, key=lambda r: (sev_order.get(r[0], 9), -(r[6] if len(r) > 6 else 0)))

    out = []
    out.append("# HedyScan 安全扫描报告")
    out.append("")
    out.append("- **目标**: %s" % target)
    out.append("- **生成时间**: %s" % (generated_at or ""))
    out.append("- **未授权访问**: 共 %d 条（高风险 %d，待复核 %d）"
               % (len(unauth_rows), len(high), len(review)))
    out.append("- **敏感信息泄露**: 共 %d 条（高危 %d，中危 %d，低危 %d）"
               % (len(secret_sorted),
                  sum(1 for r in secret_sorted if r[0] == "高危"),
                  sum(1 for r in secret_sorted if r[0] == "中危"),
                  sum(1 for r in secret_sorted if r[0] == "低危")))
    out.append("")
    out.append("> 报告内所有原始 HTTP 报文可直接复制粘贴到 Burp Suite Repeater 使用。"
               "敏感信息由「正则权重 + 熵特征 + 模式特征 + 上下文特征」多特征置信度打分，"
               "经阈值分层降噪后保留。")
    out.append("")

    # ---------------- 一、未授权访问 ----------------
    out.append("## 一、未授权访问")
    out.append("")
    if not unauth_rows:
        out.append("本次未检出未授权访问接口。")
        out.append("")
    else:
        # 只列高风险与待复核；"正常/已拦截"不写入MD报告，避免冗长
        risk_rows = [r for r in unauth_rows if r[4] in ("高风险", "待复核")]
        if not risk_rows:
            out.append("本次未检出高风险或待复核的未授权接口（其余接口均已正确拦截）。")
            out.append("")
        for i, r in enumerate(risk_rows, 1):
            _t, method, api_url, status, risk, reason, contrast = r[0], r[1], r[2], r[3], r[4], r[5], r[6]
            burp = r[8] if len(r) > 8 else ""
            curl = r[7] if len(r) > 7 else ""
            out.append("### %d. [%s] `%s %s`" % (i, risk, method, api_url))
            out.append("")
            out.append("- **状态码**: %s" % status)
            out.append("- **判断依据**: %s" % reason)
            if contrast:
                out.append("- **带认证/不带认证对比**: %s" % contrast)
            out.append("")
            if burp:
                out.append("**Burp 原始请求（Repeater 直接粘贴）:**")
                out.append("")
                out.append(_md_fence(burp, "http"))
                out.append("")
            if curl:
                out.append("**curl 复现:**")
                out.append("")
                out.append(_md_fence(curl, "bash"))
                out.append("")
    out.append("")

    # ---------------- 二、敏感信息泄露 ----------------
    out.append("## 二、敏感信息泄露")
    out.append("")
    if not secret_sorted:
        out.append("本次未检出敏感信息泄露。")
        out.append("")
    else:
        out.append("| # | 风险 | 置信度 | 分数 | 类型 | 敏感值 | 所在JS |")
        out.append("|---|---|---|---|---|---|---|")
        for i, r in enumerate(secret_sorted, 1):
            sev, typ, val, from_js = r[0], r[1], r[2], r[3]
            conf = r[5] if len(r) > 5 else ""
            score = r[6] if len(r) > 6 else ""
            out.append("| %d | %s | %s | %s | %s | `%s` | %s |"
                       % (i, sev, conf, score, typ, val, from_js))
        out.append("")
        for i, r in enumerate(secret_sorted, 1):
            sev, typ, val, from_js, ctx = r[0], r[1], r[2], r[3], r[4]
            conf = r[5] if len(r) > 5 else ""
            score = r[6] if len(r) > 6 else ""
            note = r[7] if len(r) > 7 else ""
            out.append("### %d. [%s] %s" % (i, sev, typ))
            out.append("")
            out.append("- **敏感值**: `%s`" % val)
            out.append("- **置信度**: %s（分数 %s）" % (conf, score))
            if note:
                out.append("- **打分依据**: %s" % note)
            out.append("- **所在JS**: %s" % from_js)
            if ctx:
                out.append("- **上下文**: `%s`" % ctx.replace("`", "'"))
            out.append("")
            # 泄露文件为外链JS时，给出可复现的Burp原始请求
            if isinstance(from_js, str) and from_js.startswith("http"):
                pkt = build_burp_request(materialize_api_url(from_js)[0], "GET", user_agent=user_agent)
                out.append("**Burp 原始请求（获取泄露文件）:**")
                out.append("")
                out.append(_md_fence(pkt, "http"))
                out.append("")
    out.append("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))


def _target_dirname(url):
    """将目标URL转为安全的目录名，如 https://example.com/path -> example.com"""
    parsed = urlparse(url)
    name = parsed.netloc or parsed.path.strip("/").replace("/", "_")
    # 去除不安全字符
    name = re.sub(r'[^\w.\-]', '_', name)
    return name or "unknown"


def main():
    ap = argparse.ArgumentParser(description="HedyScan JS API 接口提取器")
    ap.add_argument("--config", default=os.path.join(BASE_DIR, "config.yaml"))
    ap.add_argument("--targets", default=os.path.join(BASE_DIR, "targets.txt"))
    ap.add_argument("--output", default=os.path.join(BASE_DIR, "output"))
    args = ap.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if not os.path.isdir(os.path.join(JS_DIR, "node_modules")):
        log("[!] 未找到 js/node_modules，请先执行: cd js && npm install")
        sys.exit(1)

    global _sem
    cfg = load_config(args.config)
    _sem = threading.BoundedSemaphore(max(1, int(cfg["concurrency"])))
    targets = load_targets(args.targets)
    if not targets:
        log("[!] targets.txt 为空")
        sys.exit(1)

    # 按时间戳生成输出根目录，每个目标一个子目录
    from datetime import datetime
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_output = os.path.join(args.output, timestamp)
    os.makedirs(base_output, exist_ok=True)
    log("[*] 输出目录: %s" % os.path.abspath(base_output))

    all_stats, all_rows = [], []
    with ThreadPoolExecutor(max_workers=max(1, int(cfg["concurrency"]))) as ex:
        for stats, rows in ex.map(lambda t: scan_target(t, cfg), targets):
            all_stats.append(stats)
            all_rows.extend(rows)

    # 按目标分组输出
    for target in targets:
        target_name = _target_dirname(target)
        target_output = os.path.join(base_output, target_name)
        os.makedirs(target_output, exist_ok=True)

        # 该目标的静态/动态结果
        target_rows = [r for r in all_rows if r[0] == target]
        report_rows = []
        for row in target_rows:
            _, method, url, source, from_js, bundle, body_info = row
            curl_cmd = generate_curl_command(url, method, body_info)
            report_rows.append([target, method, url, source, from_js, bundle, curl_cmd])

        write_csv(os.path.join(target_output, "report.csv"),
                  ["目标", "请求方法", "接口URL", "来源", "所在JS", "打包类型", "curl命令"], report_rows)

        # 该目标的 summary
        target_stats = [s for s in all_stats if s["target"] == target]
        write_csv(os.path.join(target_output, "summary.csv"),
                  ["目标", "打包类型", "外链JS数", "内联JS数", "chunk数",
                   "静态接口数", "是否动态抓包", "动态接口数", "接口总数", "动态baseURL",
                   "敏感信息数", "错误信息"],
                  [[s["target"], s["bundles"], s["external_js"], s["inline_js"], s["chunk_js"],
                    s["static_count"], s["dynamic_used"], s["dynamic_count"],
                    s["static_count"] + s["dynamic_count"],
                    s.get("dynamic_base") or "",
                    len(s.get("_secrets") or []), s["error"]] for s in target_stats])

        # 该目标的敏感信息泄露结果
        secret_rows = []
        if cfg.get("enable_secret_scan", True) and target_stats:
            for s in target_stats:
                for rec in (s.get("_secrets") or []):
                    typ, sev, val, ctx, from_js, conf, score, note = rec
                    secret_rows.append([target, sev, typ, val, from_js, ctx, conf, score, note])
            if secret_rows:
                order = {"高危": 0, "中危": 1, "低危": 2}
                secret_rows.sort(key=lambda r: (order.get(r[1], 9), -r[7]))
                write_csv(os.path.join(target_output, "sensitive_report.csv"),
                          ["目标", "风险级别", "信息类型", "敏感值", "所在JS", "上下文",
                           "置信度", "置信分数", "打分依据"], secret_rows)
                s_high = sum(1 for r in secret_rows if r[1] == "高危")
                s_mid = sum(1 for r in secret_rows if r[1] == "中危")
                s_low = sum(1 for r in secret_rows if r[1] == "低危")
                log("[=] %s 敏感信息: 高危=%d 中危=%d 低危=%d -> %s"
                    % (target, s_high, s_mid, s_low, os.path.join(target_output, "sensitive_report.csv")))

        # 该目标的未授权检测结果
        unauth_rows = []
        if cfg.get("enable_unauth_scan") and target_rows:
            # 动态抓包拿到的登录态 Cookie 可作为"带认证"基准，无需手工填写
            target_cfg = cfg
            if not cfg.get("unauth_auth_headers") and target_stats:
                cookies = target_stats[0].get("_cookies") or []
                ck = "; ".join("%s=%s" % (c.get("name"), c.get("value")) for c in cookies if c.get("name"))
                if ck:
                    target_cfg = dict(cfg)
                    target_cfg["unauth_auth_headers"] = {"Cookie": ck}
                    log("  [~] 使用动态获取的登录态 Cookie 做带认证对比: %d 个" % len(cookies))
            unauth_rows = unauth_scan(target, target_rows, target_cfg)
            if unauth_rows:
                # 第9列(index 8)是Burp原始报文，仅用于MD报告，CSV只写前8列
                write_csv(os.path.join(target_output, "unauth_report.csv"),
                          ["目标", "请求方法", "接口URL", "状态码", "检测结果", "判断依据", "带认证/不带认证对比", "复现curl命令"],
                          [r[:8] for r in unauth_rows])
                risk_high = sum(1 for r in unauth_rows if r[4] == "高风险")
                risk_review = sum(1 for r in unauth_rows if r[4] == "待复核")
                log("[=] %s 未授权扫描完成: 检测=%d 高风险=%d 待复核=%d -> %s"
                    % (target, len(unauth_rows), risk_high, risk_review, target_output))

        # 生成 Markdown 报告（未授权 + 敏感信息，含 Burp 可直接粘贴的原始报文）
        md_unauth = [r[:9] for r in unauth_rows if len(r) > 4 and r[4] in ("高风险", "待复核")]
        md_secrets = [(r[1], r[2], r[3], r[4], r[5], r[6], r[7]) for r in secret_rows]
        try:
            md_path = os.path.join(target_output, "report.md")
            write_markdown_report(md_path, target, md_unauth, md_secrets,
                                  user_agent=cfg["user_agent"], generated_at=timestamp)
            log("[=] %s Markdown报告 -> %s" % (target, md_path))
        except Exception as e:
            log("  [!] 生成Markdown报告失败: %s" % str(e)[:150])

        log("[+] %s -> %s" % (target, target_output))

    log("[=] 全部输出完成: %s" % os.path.abspath(base_output))


if __name__ == "__main__":
    main()
