# HedyScan API Scanner 使用文档

作者：by_皓月

前端 JS 源码扫描工具：提取 API 接口路径、分析请求参数、生成 curl 命令、未授权访问检测。

## 1. 功能概览

| 功能 | 说明 |
|------|------|
| **API 接口提取** | 静态 AST 解析 + 动态 Puppeteer 抓包，全面提取前端 JS 中的 API 路径 |
| **请求方法识别** | 从 `fetch`/`axios`/`$.ajax`/`xhr.open` 等调用中识别 GET/POST/PUT/DELETE 等方法 |
| **请求体参数分析** | AST 阶段提取 POST/PUT/PATCH 请求体的参数结构和键名 |
| **curl 命令生成** | 为每个接口生成可直接执行的 curl 命令，含智能 mock 数据 |
| **智能 Mock 数据** | 根据字段名、URL路径、业务场景自动生成类型匹配的模拟参数 |
| **baseURL 检测** | 自动识别 JS 中的接口基地址配置，正确拼接后端域名 |
| **未授权访问检测** | 对提取的接口发起无认证请求，检测是否存在越权风险 |
| **多打包格式支持** | webpack4/5、Vite、RequireJS、AMD、UMD、ESM 等 |

## 2. 工作原理

```
targets.txt ──> 请求页面HTML ──> 提取 外链/内联 script、prefetch/preload 的JS
                                      │
              ┌───────────────────────┘
              ▼
   静态解析（优先）：下载JS ──> Node.js AST(@babel) 提取字符串/调用 ──> 正则兜底
        │         ├─ 识别 HTTP 方法（fetch/axios/$.ajax/xhr.open）
        │         ├─ 提取请求体参数结构（body keys + sample）
        │         ├─ 检测 baseURL 配置（接口基地址）
        │         └─ 自动识别并下载懒加载 chunk / 动态 import / AMD 依赖，递归解析
        │
        ├─ 静态接口数 > 0 ──────────────────────┐
        └─ 静态接口数 = 0 ──> Puppeteer 动态抓包 ─┤
                              (仅 fetch/xhr)      ▼
                                       按 method+url 去重
                                              ▼
                              生成 curl 命令 + 智能 mock body
                                              ▼
                              按目标分目录输出 report.csv / summary.csv
                                              ▼
                              （可选）未授权访问检测 ──> unauth_report.csv
```

## 3. 环境要求

- Windows（也可在 Linux/macOS 运行）
- Python 3.8+
- Node.js 16+（需加入 PATH）

## 4. 安装

### 方式一：一键安装（推荐）

**前置条件**：先安装好 [Python 3.8+](https://www.python.org/downloads/)（安装时勾选 "Add Python to PATH"）和 [Node.js 16+](https://nodejs.org/)，并保证联网。

**使用步骤**：

1. 在资源管理器中打开项目目录，**双击 `install.bat`**（也可在 PowerShell/CMD 中执行 `.\install.bat`）。
2. 等待脚本依次完成两步（Chromium 下载体积较大，耐心等待）：
   - `[1/2]` 安装 Python 依赖：`pip install -r requirements.txt`
   - `[2/2]` 安装 Node.js 依赖：进入 `js` 目录执行 `npm install`（含 Puppeteer 及 Chromium）
3. 看到 `安装完成！` 即成功，按任意键关闭窗口，然后参照第 5 节运行 `python scanner.py`。

**脚本行为说明**：

| 情况 | 脚本表现 |
|---|---|
| 未检测到 Python / Node.js | 提示"未检测到 ..."并给出下载地址，随后退出 |
| pip 安装失败 | 提示"Python 依赖安装失败"并退出，不继续执行第 2 步 |
| npm 安装失败（如 Chromium 下载超时） | 提示失败原因及镜像设置命令，设置后重新双击即可 |
| 重复运行 | 已安装的依赖会被跳过/更新，可安全重复执行 |

> 脚本可在任意目录运行（内部用脚本自身所在路径定位 `requirements.txt` 和 `js`），不会修改项目以外的文件。国内网络较慢时，先按下文"国内网络加速"设置镜像再运行。

### 方式二：手动安装

在项目根目录打开 PowerShell，依次执行：

```powershell
# 1) 安装 Python 依赖（requests、beautifulsoup4、PyYAML）
python -m pip install -r requirements.txt

# 2) 安装 Node 依赖（@babel/parser、@babel/traverse、puppeteer，会下载 Chromium）
cd js
npm install
cd ..
```

### 验证安装

```powershell
python --version      # 应显示 3.8 及以上
node --version        # 应显示 v16 及以上
python scanner.py     # 无报错并生成 output\ 目录即成功
```

### 国内网络加速（可选）

pip / npm / Chromium 下载慢或失败时，在安装前执行：

```powershell
python -m pip config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple
npm config set registry https://registry.npmmirror.com
$env:PUPPETEER_DOWNLOAD_BASE_URL="https://registry.npmmirror.com/-/binary/chromium-browser-snapshots"
```

> 不需要动态抓包（`enable_dynamic: false`）时，可跳过 Chromium 下载：`$env:PUPPETEER_SKIP_DOWNLOAD="true"` 后再 `npm install`。

## 5. 使用

### 基本用法

1. 编辑 `targets.txt`，一行一个 URL（`#` 开头为注释，缺少协议时自动补 `http://`，重复行自动去重）：

   ```
   https://example.com/login
   http://10.0.0.5:8080/app
   ```

2. 运行：

   ```powershell
   python scanner.py
   ```

3. 查看 `output/` 目录下的结果。

### 命令行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--config` | `./config.yaml` | 配置文件路径 |
| `--targets` | `./targets.txt` | 目标列表路径 |
| `--output` | `./output` | 输出根目录 |

示例：`python scanner.py --targets my.txt --output out1`

### 使用场景示例

#### 场景一：快速提取目标站所有 API 接口

```powershell
# 1. 编辑 targets.txt
echo https://target.example.com > targets.txt

# 2. 运行扫描
python scanner.py

# 3. 查看结果（按时间戳 + 目标域名分目录）
# output/20260115_143022/target.example.com/report.csv
```

#### 场景二：生成可直接执行的 curl 命令

扫描完成后，`report.csv` 的最后一列 "curl命令" 包含每个接口的完整 curl 命令：

```bash
# GET 接口
curl "https://target.example.com/api/users"

# POST 接口（自动填充智能 mock body）
curl -X POST "https://target.example.com/api/login" -d '{"username":"test","password":"test123"}' -H "Content-Type: application/json"

# POST 搜索接口
curl -X POST "https://target.example.com/api/search" -d '{"keyword":"测试","page":1,"pageSize":10}' -H "Content-Type: application/json"
```

可直接复制到终端执行，测试接口是否可访问。

#### 场景三：未授权访问检测

1. 编辑 `config.yaml`，开启未授权扫描：

   ```yaml
   enable_unauth_scan: true
   unauth_test_methods:
     - GET
     - POST
   ```

2. 运行扫描：

   ```powershell
   python scanner.py
   ```

3. 查看 `unauth_report.csv`，关注 "高风险" 和 "待复核" 的结果。

#### 场景四：带认证对比的未授权检测

填写已登录态的请求头，工具会自动做"带认证/不带认证"响应相似度对比：

```yaml
enable_unauth_scan: true
unauth_auth_headers:
  Cookie: "JSESSIONID=xxxx; token=yyyy"
  Authorization: "Bearer eyJhbGci..."
```

相似度 > 90% 且均含业务数据特征 → 高风险（接口不校验认证）。

#### 场景五：批量扫描多个目标

```
# targets.txt
https://app1.example.com
https://app2.example.com
https://app3.example.com:8443/admin
```

每个目标会生成独立的子目录：

```
output/20260115_143022/
├── app1.example.com/
│   ├── report.csv
│   ├── summary.csv
│   └── unauth_report.csv
├── app2.example.com/
│   └── ...
└── app3.example.com_8443_admin/
    └── ...
```

## 6. 配置项（config.yaml）

### 基础配置

| 配置项 | 默认 | 说明 |
|---|---|---|
| `concurrency` | 5 | 全局并发上限（同时进行的 HTTP 请求 / node 子进程数） |
| `request_timeout` | 15 | 单次请求超时（秒），也是 Puppeteer 导航超时基数 |
| `enable_dynamic` | true | 静态结果为 0 时是否自动降级动态抓包 |
| `puppeteer_wait_ms` | 3000 | 页面加载/点击后额外等待抓包时长（毫秒） |
| `login_button_selector` | "" | 动态阶段要点击的按钮 CSS 选择器，如 `#login-btn`；留空不点击 |
| `max_chunk_depth` | 2 | 懒加载 chunk 递归下载深度 |
| `max_js_size_kb` | 20480 | 单个 JS 体积上限（KB），超出跳过 |
| `max_inline_js` | 60 | 单页最多处理的内联 `<script>` 块数 |
| `user_agent` | Chrome UA | 请求使用的 UA |

### 未授权访问检测配置

> **注意**：未授权检测会向目标接口发起实际 HTTP 请求，仅在已获授权的测试/渗透环境中使用。

| 配置项 | 默认 | 说明 |
|---|---|---|
| `enable_unauth_scan` | false | 是否开启未授权扫描；默认关闭，需显式设置 `true` |
| `unauth_test_methods` | `[GET]` | 只对这些 HTTP 方法的接口发包；建议配置 `GET` + `POST` |
| `unauth_max_apis` | 300 | 单次运行最多测试的接口数量上限 |
| `unauth_min_body_len` | 10 | 响应体字符数低于此值时不参与数据特征/相似度判断 |
| `unauth_auth_headers` | `{}` | 已登录态的请求头；填写后开启"带认证/不带认证对比" |
| `unauth_data_keywords` | 见配置 | 命中这些关键词时认为接口返回了真实业务数据 |

## 7. 智能 Mock 数据

### 类型推断

工具会根据字段名自动推断数据类型，生成类型匹配的值：

| 字段名示例 | 推断类型 | 生成值 |
|-----------|---------|--------|
| `isEnabled`, `isActive`, `hasPermission` | boolean | `true` / `false` |
| `userId`, `orderId`, `page`, `amount` | number | `1` / `10` / `100.00` |
| `userIds`, `tags`, `files` | array | `[1, 2, 3]` |
| `filter`, `config`, `params` | object | `{}` |
| `username`, `phone`, `email` | string | `"test"` / `"13800138000"` |

### 字段覆盖

覆盖 60+ 种常见字段名：

| 类别 | 字段名 | 生成值 |
|------|--------|--------|
| 联系方式 | `phone` / `mobile` | `"13800138000"` |
| | `email` | `"test@example.com"` |
| 用户信息 | `username` / `account` | `"test"` |
| | `password` / `passwd` | `"test123"` |
| | `nickname` / `realname` | `"测试用户"` |
| | `avatar` | `"https://example.com/avatar.jpg"` |
| 时间日期 | `date` / `startTime` | `"2024-01-01"` |
| | `endTime` | `"2024-12-31"` |
| 认证 | `token` / `secret` | `"test_token_xxx"` |
| | `code` / `captcha` | `"123456"` |
| 内容 | `title` | `"测试标题"` |
| | `content` / `description` | `"测试内容"` |
| 状态 | `status` / `type` | `1` |
| 分页 | `page` / `pageNum` | `1` |
| | `pageSize` / `limit` | `10` |
| 金额 | `amount` / `price` | `100.00` |
| 尺寸 | `width` | `1920` |
| | `height` | `1080` |

### 业务场景模板

根据 URL 路径自动匹配业务场景，生成对应的请求体：

| URL 路径特征 | 生成的请求体 |
|-------------|-------------|
| `/login`, `/signin`, `/auth` | `{"username":"test","password":"test123"}` |
| `/register`, `/signup` | `{"username":"testuser","password":"test123","phone":"13800138000"}` |
| `/forgot`, `/reset` + `password` | `{"phone":"13800138000","code":"123456","newPassword":"test123"}` |
| `/sms`, `/captcha`, `/verify` | `{"phone":"13800138000","type":"login"}` |
| `/search` | `{"keyword":"测试","page":1,"pageSize":10}` |
| `/list`, `/query` | `{"page":1,"pageSize":10}` |
| `/export` | `{"page":1,"pageSize":100,"keyword":""}` |
| `/order` + `/create` | `{"productId":1,"quantity":1,"addressId":1}` |
| `/order` + `/cancel` | `{"orderId":1,"reason":"测试取消"}` |
| `/order` + `/pay` | `{"orderId":1,"payMethod":"alipay"}` |
| `/pay`, `/payment` | `{"orderId":1,"amount":100.00,"payMethod":"alipay"}` |
| `/withdraw` | `{"amount":100.00,"bankCard":"6222000000000000"}` |
| `/message` + `/send` | `{"title":"测试消息","content":"测试内容","type":1}` |
| `/collect`, `/favorite` | `{"targetId":1,"type":1}` |
| `/like`, `/thumb` | `{"targetId":1,"type":1}` |
| `/comment` + `/add` | `{"targetId":1,"content":"测试评论","parentId":0}` |
| `/batch`, `/bulk` | `{"ids":[1,2,3],"action":"update"}` |
| `/delete`, `/remove` | `{"id":1}` |
| `/user` + `/update` | `{"nickname":"测试用户","avatar":"..."}` |
| `/user` + `/password` | `{"oldPassword":"old123","newPassword":"new123"}` |
| `/config`, `/setting` | `{"key":"test","value":"test"}` |

### Mock 数据优先级

```
AST 提取的真实参数结构  >  URL 路径场景模板  >  默认空对象 {}
```

1. **AST 提取**：如果 JS 代码中有明确的参数对象（如 `axios.post('/api', {userId, name})`），直接使用提取到的键名和结构
2. **路径推断**：无 AST 信息时，根据 URL 路径匹配业务场景模板
3. **兜底**：以上均无匹配时，发送 `{}`

## 8. 输出说明

### 目录结构

每次运行按时间戳创建独立目录，每个目标一个子目录，不会覆盖历史结果：

```
output/
├── 20260115_143022/                    # 时间戳目录
│   ├── target.example.com/             # 目标1（域名作为目录名）
│   │   ├── report.csv                  # 接口明细 + curl 命令
│   │   ├── summary.csv                 # 扫描汇总
│   │   └── unauth_report.csv           # 未授权检测明细（开启时）
│   └── app2.example.com/               # 目标2
│       └── ...
└── 20260116_100000/                    # 下次运行
    └── ...
```

### report.csv（接口明细）

| 列 | 说明 |
|---|---|
| 目标 | 扫描目标 URL |
| 请求方法 | HTTP 方法；静态未识别到调用方式时为 `UNKNOWN` |
| 接口URL | 补全为绝对地址的接口 URL |
| 来源 | `ast`（AST 提取）/ `regex_backup`（正则兜底）/ `dynamic_puppeteer`（动态抓包） |
| 所在JS | 来源 JS 地址（内联 JS 为 `inline#N`，动态抓包为空） |
| 打包类型 | `webpack4/webpack5/vite/amd/umd/esm/native/dynamic` |
| curl命令 | 可直接执行的 curl 命令，POST 请求含智能 mock body |

### summary.csv（目标汇总）

`目标, 打包类型, 外链JS数, 内联JS数, chunk数, 静态接口数, 是否动态抓包(yes/no), 动态接口数, 接口总数, 错误信息`

### unauth_report.csv（未授权检测明细）

开启 `enable_unauth_scan: true` 后生成，每行一个测试结果：

| 列 | 说明 |
|---|---|
| 目标 | 扫描目标 URL |
| 请求方法 | 测试使用的 HTTP 方法；UNKNOWN 方法会分别用 GET 和 POST 测试 |
| 接口URL | 被测接口地址 |
| 状态码 | 不带认证时的 HTTP 响应状态码 |
| 检测结果 | `高风险` / `待复核` / `正常` |
| 判断依据 | 具体触发规则 |
| 带认证/不带认证对比 | 填写了 `unauth_auth_headers` 时显示两次响应的状态码及相似度 |

所有 CSV 均为 UTF-8 with BOM，Excel 可直接打开不乱码。

## 9. 未授权检测逻辑

### 检测流程

```
对每个接口发起无认证请求
        │
        ├── 步骤1: 不跟随重定向 ──> 302 指向登录页？──> 正常（已拦截）
        │
        ├── 步骤2: 跟随重定向 ──> 最终落在登录页？──> 正常（已拦截）
        │
        ├── 步骤3: 分析响应
        │       ├── HTTP 401/403 ──> 正常
        │       ├── 响应含鉴权失败标记 ──> 正常
        │       ├── HTTP 200 + JSON数据 + 业务关键词 ──> 高风险
        │       ├── HTTP 200 + JSON数据（无关键词）──> 高风险（疑似业务数据）
        │       ├── HTTP 200 + HTML页面 ──> 待复核
        │       └── HTTP 200 + 无特征 ──> 待复核
        │
        └── 步骤4（可选）: 带认证/不带认证对比
                ├── 相似度 > 90% + 均有业务数据 ──> 高风险
                └── 相似度 > 70% ──> 待复核
```

### 鉴权失败标记

响应中出现以下关键词时，认为接口已正确拒绝访问：

- 中文：`未登录`、`未授权`、`无权限`、`请先登录`、`登录已过期`、`token过期`
- 英文：`login required`、`unauthorized`、`forbidden`、`access denied`、`invalid token`、`session expired`
- JSON 错误码：`"code": 4xx~9xx`、`"errcode": 非0`、`"status": "error"`

### UNKNOWN 方法处理

对于静态分析无法确定 HTTP 方法的接口，会**同时使用 GET 和 POST** 两种方法分别测试，确保不遗漏。

## 10. 已知限制

- 静态解析无法还原：含变量插值的模板字符串拼接、运行时函数返回值、后端下发的地址。此时若静态结果为 0 会自动切换动态抓包，不会报错。
- 只要静态有任意结果就不会触发动态抓包。若想强制补充动态结果，需要后续自行调整逻辑。
- 第三方库（如 `chunk-vendors`）源码中的文档/测试 URL（如 `http://a`、`https://github.com/...`）会作为噪声出现在结果里，建议人工过滤。
- 动态抓包仅监听 `fetch`/`xhr`，并过滤 js/css/图片/字体等静态资源。
- 为安全起见，webpack chunk 地址函数在沙箱中求值前会经过白名单检查，只允许纯字符串拼接。
- Mock 数据为 JSON 格式（`Content-Type: application/json`），不支持 `application/x-www-form-urlencoded` 或 `multipart/form-data`。

## 11. 常见问题

- **提示"未找到 js/node_modules"**：双击 `install.bat` 重新安装，或进入 `js` 目录执行 `npm install`。
- **双击 install.bat 一闪而过 / 提示未检测到 Python 或 Node**：说明未加入 PATH，重装并勾选 "Add to PATH"，或重新打开终端后再试。
- **Chromium 下载失败/卡住**：按第 4 节"国内网络加速"设置镜像后重新运行。
- **动态抓包无结果/浏览器启动失败**：确认 Puppeteer 的 Chromium 已下载成功；如需登录触发接口，配置 `login_button_selector`。
- **HTTPS 证书错误**：工具已忽略证书校验，无需额外配置。

## 12. 目录结构

```
hedyscan_api_scan/
├─ scanner.py              主程序
├─ config.yaml             配置文件
├─ targets.txt             目标列表
├─ requirements.txt        Python 依赖
├─ install.bat             一键安装脚本（双击运行）
├─ js/
│  ├─ ast_extractor.js     AST 静态解析（提取接口 + 参数 + baseURL）
│  ├─ dynamic_capture.js   Puppeteer 动态抓包
│  └─ package.json         Node 依赖
└─ output/                 输出目录（按时间戳 + 目标域名分目录）
   └─ 20260115_143022/
      └─ target.example.com/
         ├─ report.csv
         ├─ summary.csv
         └─ unauth_report.csv
```
