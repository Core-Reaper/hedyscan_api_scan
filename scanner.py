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
    "unauth_data_keywords": ['"data"', '"total"', '"list"', '"rows"', '"code":0', '"code":200', '"success":true'],
}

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
        return None, "请求超时(%ds)" % cfg["request_timeout"]
    except requests.exceptions.ConnectionError as e:
        return None, "连接失败: %s" % str(e)[:100]
    except Exception as e:
        return None, "异常: %s" % str(e)[:100]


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
ABS_URL = re.compile(r"^https?://[A-Za-z0-9._\-\[\]:@]+(:\d+)?(/[^\s]*)?$", re.I)
PROTO_REL = re.compile(r"^//[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+(:\d+)?/[^\s]*$")
ABS_PATH = re.compile(r"^/[A-Za-z0-9_\-.~%!$&'()*+,;=:@/{}\[\]?#]*$")
REL_API = re.compile(r"^(\./)?(api|rest|ajax|service|services|gateway|v\d+|openapi|graphql|rpc)/[A-Za-z0-9_\-./{}:?=&%]*$", re.I)
NOISE_HOST = re.compile(r"^https?://(www\.w3\.org|schemas\.|xmlns|localhost:\d+/?$)", re.I)


def is_api_candidate(s):
    """判断字符串是否像接口URL/路径（静态规则，宽松召回）。"""
    s = s.strip()
    if len(s) < 2 or len(s) > 300:
        return False
    if re.search(r"[\s<>\\^|`\"]|\$\{|\{\{", s) or "*" in s:
        return False
    if s.startswith("//") and not PROTO_REL.match(s):
        return False
    if MIME_PREFIX.match(s) or "node_modules" in s:
        return False
    path_part = s.split("?")[0].split("#")[0]
    if STATIC_EXT.search(path_part):
        return False
    if ABS_URL.match(s):
        return not NOISE_HOST.match(s) and bool(urlparse(s).netloc)
    if PROTO_REL.match(s):
        return True
    if ABS_PATH.match(s):
        return len(path_part.strip("/")) > 0 and not path_part.startswith("/#")
    return bool(REL_API.match(s))


def normalize_api(s, page_url, base_urls=None):
    """将相对路径/完整URL统一为绝对URL。
    base_urls: 从JS中检测到的接口基地址列表，用于替换相对路径的域名。
    """
    s = s.strip()
    if s.startswith("//"):
        return urlparse(page_url).scheme + ":" + s
    if re.match(r"^https?://", s, re.I):
        return s

    # 优先使用检测到的 baseURL 拼接相对路径
    if base_urls and not s.startswith("//"):
        # 选择最具体的匹配（最长前缀优先）
        for base in sorted(base_urls, key=len, reverse=True):
            if base.startswith("http"):
                # 完整URL形式的baseURL
                if s.startswith("/"):
                    return base.rstrip("/") + s
                else:
                    return base.rstrip("/") + "/" + s
            elif base.startswith("/"):
                # 路径形式的baseURL，如 /api
                if s.startswith("/"):
                    return base.rstrip("/") + s
                else:
                    return base.rstrip("/") + "/" + s

    p = urlparse(page_url)
    if s.startswith("/"):
        return "%s://%s%s" % (p.scheme, p.netloc, s)
    return urljoin(page_url, s)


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
    if res.get("ok"):
        methods = res.get("api_methods") or {}
        bodies = res.get("api_bodies") or {}  # 新增: 请求体信息
        # 收集检测到的 baseURL
        base_urls = res.get("base_urls") or []
        if base_urls:
            log("  [~] 检测到 baseURL: %s" % ", ".join(base_urls[:3]))
        # 已被结构化识别为模块路径的字符串(baseUrl/paths/AMD依赖/动态import)不再当作API；
        # 但若同时出现在fetch/axios等调用里则保留
        module_strs = set(res.get("dynamic_imports") or []) | set(res.get("amd_deps") or [])
        module_strs |= set((res.get("amd_paths") or {}).values())
        if res.get("amd_base_url"):
            module_strs.add(res["amd_base_url"])
        for src_name, key in (("ast", "ast_strings"), ("regex_backup", "regex_strings")):
            for s in res.get(key, []):
                if s in module_strs and s not in methods:
                    continue
                if is_api_candidate(s):
                    # 返回原始路径，后续用全局 baseURL 解析
                    body_info = bodies.get(s)  # 获取该URL的body信息
                    apis.append((s, src_name, methods.get(s, "UNKNOWN"), body_info))
        new_js = chunk_urls_from_result(res, js_url, page_url, bundle)
    else:
        # node整体失败时，Python侧直接用正则兜底
        for m in re.finditer(r"[\"']([^\"'\r\n]{2,300})[\"']", code):
            if is_api_candidate(m.group(1)):
                apis.append((m.group(1), "regex_backup", "UNKNOWN", None))
        for m in re.finditer(r"[\"']([^\"'\s]{2,200}\.m?js)[\"']", code):
            new_js.append(urljoin(js_url, m.group(1)))
    return {"bundle": bundle, "apis": apis, "new_js": new_js, "base_urls": base_urls}


# ---------------------------------------------------------------- 静态扫描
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
    raw_apis = []  # [(raw_path, source, method, from_js, bundle)]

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
            # 收集原始 API 路径
            for raw_path, src, method, body_info in r["apis"]:
                raw_apis.append((raw_path, src, method, body_info, name, r["bundle"]))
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
    log("  [*] 收集到的 all_base_urls: %s" % list(all_base_urls))
    global_base_urls = sorted(all_base_urls, key=len, reverse=True)
    if global_base_urls:
        log("  [*] 全局 baseURL: %s" % ", ".join(global_base_urls[:5]))
    else:
        log("  [!] 未检测到任何 baseURL，使用页面 URL 作为基础")

    for raw_path, src, method, body_info, from_js, bundle in raw_apis:
        resolved_url = normalize_api(raw_path, page_url, global_base_urls)
        results.append((method, resolved_url, src, from_js, bundle, body_info))

    log("  [+] 静态扫描完成: 处理JS %d, 提取接口 %d" % (js_count[0], len(results)))
    return results


# ---------------------------------------------------------------- 动态抓包
def dynamic_scan(page_url, cfg):
    log("  [*] 启动动态抓包: %s" % page_url)
    payload = {
        "url": page_url,
        "wait_ms": int(cfg["puppeteer_wait_ms"]),
        "timeout_ms": int(cfg["request_timeout"]) * 1000,
        "click_selector": cfg.get("login_button_selector") or "",
        "user_agent": cfg["user_agent"],
    }
    timeout = int(cfg["request_timeout"]) + 2 * int(payload["wait_ms"] / 1000 + 1) + 60
    res = run_node(DYN_SCRIPT, json.dumps(payload).encode("utf-8"), timeout=timeout)
    if not res.get("ok"):
        log("  [!] 动态抓包异常 %s: %s" % (page_url, res.get("error")))
        return []
    reqs = res.get("requests", [])
    log("  [+] 动态抓包完成: 捕获请求 %d" % len(reqs))
    return [(r["method"].upper(), r["url"], "dynamic_puppeteer", "", "dynamic", None) for r in reqs]


# ---------------------------------------------------------------- 单目标流程
def scan_target(url, cfg):
    stats = {"target": url, "bundles": "", "external_js": 0, "inline_js": 0, "chunk_js": 0,
             "static_count": 0, "dynamic_count": 0, "dynamic_used": "no", "error": ""}
    rows = []
    log("[*] 扫描 %s" % url)
    try:
        static_rows = static_scan(url, cfg, stats)
    except Exception as e:
        static_rows = []
        stats["error"] = "静态阶段异常: %s" % str(e)[:150]

    # 去重：method+url；同一url若已有已知方法，丢弃其UNKNOWN重复项；ast来源优先于regex_backup
    merged = {}
    for r in static_rows:
        k = (r[0], r[1])  # (method, url)
        if k not in merged or (merged[k][2] == "regex_backup" and r[2] == "ast"):
            merged[k] = r
    known = {u for (m, u) in merged if m != "UNKNOWN"}
    merged = {k: v for k, v in merged.items() if not (k[0] == "UNKNOWN" and k[1] in known)}
    rows.extend(merged.values())
    stats["static_count"] = len(merged)

    # 静态0条 -> 自动降级动态
    if stats["static_count"] == 0 and cfg.get("enable_dynamic", True):
        stats["dynamic_used"] = "yes"
        log("  [~] 静态结果为0，启动动态抓包: %s" % url)
        try:
            dyn = dynamic_scan(url, cfg)
        except Exception as e:
            dyn = []
            stats["error"] = (stats["error"] + "; " if stats["error"] else "") + "动态阶段异常: %s" % str(e)[:150]
        seen = set(merged.keys())
        for r in dyn:
            k = (r[0], r[1])
            if k not in seen:
                seen.add(k)
                rows.append(r)
                stats["dynamic_count"] += 1

    log("[+] 完成 %s 静态=%d 动态=%d" % (url, stats["static_count"], stats["dynamic_count"]))
    return stats, [(url,) + r for r in rows]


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
        return val

    def percent_sub(m):
        notes.append("%s→1" % m.group(0))
        return "1"

    def colon_sub(m):
        val = _mock_value(m.group(1))
        notes.append("%s→%s" % (m.group(0), val))
        return val

    new = PLACEHOLDER_BRACE.sub(brace_sub, url)
    new = PLACEHOLDER_PERCENT.sub(percent_sub, new)
    new = PLACEHOLDER_COLON.sub(colon_sub, new)
    return new, "；".join(notes)


def generate_curl_command(url, method, body_info=None):
    """
    生成可直接执行的curl命令字符串
    """
    method = method.upper() if method else "GET"
    probe_url, _ = materialize_api_url(url)

    parts = ["curl"]

    # 方法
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
            else:
                result[k] = v
        return result
    elif isinstance(node, list):
        return [_fill_dynamic_value(item, key_name) for item in node]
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
            hit = [kw for kw in kws if kw in body]
            if hit:
                return "高风险", "HTTP 200 + %s + 数据特征: %s" % (data_reason, ", ".join(hit[:3]))
            else:
                return "高风险", "HTTP 200 + %s（疑似业务数据）" % data_reason
        
        # 命中业务数据关键词 → 高风险
        kws = cfg.get("unauth_data_keywords") or []
        hit = [kw for kw in kws if kw in body]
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
        method_note = ("(原UNKNOWN,用%s测试)" % method if orig_method == "UNKNOWN" else "")
        probe_url, mock_note = materialize_api_url(api_url)
        note = ("（占位符模拟: %s）" % mock_note) if mock_note else ""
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
                        result_rows.append([target_url, method + method_note, api_url,
                                            ret_redir[0], "正常", "重定向至登录页（已拦截）" + note, ""])
                    return
            # --- 步骤2: 跟随重定向后，取最终响应做判断 ---
            ret_no = _http_probe(probe_url, method, no_auth_hdrs, cfg, allow_redirects=True, data=default_body)
            if ret_no is None:
                with lock:
                    result_rows.append([target_url, method + method_note, api_url,
                                        "N/A", "正常", "请求失败/超时" + note, ""])
                return
            status_no, body_no, final_url_no = ret_no
            # 跟随重定向后最终落到登录页，说明请求已被拦截
            if (final_url_no and final_url_no.rstrip("/") != probe_url.rstrip("/")
                    and _is_login_redirect(final_url_no, target_url)):
                with lock:
                    result_rows.append([target_url, method + method_note, api_url,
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
                    auth_has_data = any(kw in body_auth for kw in kws)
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
                result_rows.append([target_url, method + method_note, api_url, status_no,
                                     risk, reason, contrast])
        except Exception as e:
            with lock:
                result_rows.append([target_url, method + method_note, api_url,
                                     "ERR", "正常", "探测异常: %s" % str(e)[:100] + note, ""])

    with ThreadPoolExecutor(max_workers=max(1, int(cfg["concurrency"]))) as ex:
        list(ex.map(probe_one, seen_urls.items()))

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
                   "静态接口数", "是否动态抓包", "动态接口数", "接口总数", "错误信息"],
                  [[s["target"], s["bundles"], s["external_js"], s["inline_js"], s["chunk_js"],
                    s["static_count"], s["dynamic_used"], s["dynamic_count"],
                    s["static_count"] + s["dynamic_count"], s["error"]] for s in target_stats])

        # 该目标的未授权检测结果
        if cfg.get("enable_unauth_scan") and target_rows:
            unauth_rows = unauth_scan(target, target_rows, cfg)
            if unauth_rows:
                write_csv(os.path.join(target_output, "unauth_report.csv"),
                          ["目标", "请求方法", "接口URL", "状态码", "检测结果", "判断依据", "带认证/不带认证对比"],
                          unauth_rows)
                risk_high = sum(1 for r in unauth_rows if r[4] == "高风险")
                risk_review = sum(1 for r in unauth_rows if r[4] == "待复核")
                log("[=] %s 未授权扫描完成: 检测=%d 高风险=%d 待复核=%d -> %s"
                    % (target, len(unauth_rows), risk_high, risk_review, target_output))

        log("[+] %s -> %s" % (target, target_output))

    log("[=] 全部输出完成: %s" % os.path.abspath(base_output))


if __name__ == "__main__":
    main()
