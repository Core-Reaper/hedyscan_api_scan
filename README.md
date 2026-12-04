# HedyScan API Scanner 使用文档

作者：by_皓月

前端 JS 源码扫描工具：提取 API 接口路径、分析请求参数、生成 curl 命令、检测未授权访问、挖掘敏感信息泄露，并输出可直接用于 Burp 的 Markdown 报告。

> **采用 AST 抽象语法树解析 + 动态 JS 插桩技术，穿透混淆、压缩、打包后的 JS 代码；自动溯源隐藏 API，推导参数结构，智能构造仿真测试数据；依托高并发线程池批量发起检测，自动化识别未授权访问风险；结合熵校验与语义指纹，提取源码泄露的敏感凭证。告别手工扒 JS、找接口。**

## 1. 核心能力

| 维度 | 能力 | 实现要点 |
|------|------|----------|
| **穿透** | AST 抽象语法树解析 | `@babel/parser` + `@babel/traverse` 精确定位调用点，非正则盲匹配 |
| **穿透** | 动态 JS 插桩 | 静态取不到可信 baseURL 时自动降级 Puppeteer：hook `fetch`/`XHR`/`axios` 实时捕获真实请求 |
| **实证** | 登录触发 + baseURL 反推 | 自动识别登录表单用 mock 值提交，捕获真实登录接口，用「登录URL − 末端endpoint」反推业务前缀（如 `/index.php`）并回填修正静态结果 |
| **溯源** | 隐藏 API 自动挖掘 | 静态求值还原 `.concat()`/`+`/模板串/查表/`atob`/`String.fromCharCode` 等拼接与混淆，穿透 webpack/Vite/RequireJS 各打包形态 |
| **溯源** | 业务前缀智能还原 | 从 `"/api/".concat("admin","/")` 还原出 `/api/admin/xxx`；`location.origin+"/index.php"` 这类动态 baseURL 按访问域名补全，`index.php` 伪静态前缀不丢；多后端按路径前缀分流 |
| **推导** | 参数结构推导 | AST 提取请求体键名 + 嵌套结构，结合 URL 路径语义推断字段类型 |
| **构造** | 仿真测试数据生成 | 按字段名/路径/业务场景智能生成类型匹配的 mock 数据，支撑真实发包 |
| **检测** | 未授权访问自动化 | 高并发线程池批量发起无认证请求，状态码 + 数据特征 + 带认证相似度多重判定 |
| **检测** | 熵校验 + 语义指纹 | 正则权重 + 香农熵 + 模式特征 + 上下文语义综合打分，阈值分层降噪，极低误报 |

## 2. 功能概览

| 功能 | 说明 |
|------|------|
| **API 接口提取** | 静态 AST 解析 + 动态 Puppeteer 抓包，全面提取前端 JS 中的 API 路径 |
| **业务前缀自动识别** | 还原 `"/api/".concat("admin","/")` 等拼接，正确还原 `/api/admin/xxx` 业务前缀；`location.origin+"/index.php"` 动态 baseURL 按访问域名补全 |
| **混淆代码还原** | 支持数组/对象查表、`String.fromCharCode`、`atob`、`split().reverse().join()`、多层变量间接、三元、IIFE、运行时常量池等混淆写法 |
| **请求方法识别** | 从 `fetch`/`axios`/`ky`/`got`/`$.ajax`/`xhr.open` 等调用中识别 GET/POST/PUT/DELETE 等方法 |
| **请求体参数分析** | AST 阶段提取 POST/PUT/PATCH 请求体的参数结构和键名 |
| **curl 命令生成** | 为每个接口生成可直接执行的 curl 命令，含智能 mock 数据 |
| **智能 Mock 数据** | 根据字段名、URL路径、业务场景自动生成类型匹配的模拟参数 |
| **baseURL 检测** | 自动识别 JS 中的接口基地址配置（含 `location.origin` 动态拼接、Vite `BASE_URL`、qiankun publicPath），多后端按路径前缀分流，子目录部署自动补全 |
| **前端路由过滤** | 自动识别并剔除 Vue Router/React Router 的前端路由路径，避免混入接口结果 |
| **敏感信息检测** | 从 JS 中挖掘硬编码 AK/SK、账号口令、内网资产 IP/主机名等泄露 |
| **多特征置信度打分** | 正则权重 + 熵特征 + 模式特征 + 上下文特征综合打分，阈值分层降噪，误报率极低 |
| **未授权访问检测** | 对提取的接口发起无认证请求，检测是否存在越权风险 |
| **Markdown 报告** | 生成未授权 + 敏感信息的 MD 报告，含 Burp 可直接粘贴的完整原始数据包 |
| **多打包格式支持** | webpack4/5、Vite、RequireJS、AMD、UMD、ESM 等 |

## 3. 工作原理

```
targets.txt ──> 请求页面HTML ──> 提取 外链/内联 script、prefetch/preload 的JS
                                      │
              ┌───────────────────────┘
              ▼
   静态解析（优先）：下载JS ──> Node.js AST(@babel) 提取字符串/调用 ──> 正则兜底
        │         ├─ 静态求值还原拼接/混淆：+、.concat()、模板串、查表、atob 等 -> 业务前缀
        │         ├─ 识别 HTTP 方法（fetch/axios/ky/got/$.ajax/xhr.open）
        │         ├─ 提取请求体参数结构（body keys + sample）
        │         ├─ 检测 baseURL 配置（接口基地址）
        │         ├─ 检测敏感信息（AK/SK、账号口令、内网资产）──> 多特征置信度打分 + 阈值降噪
        │         └─ 自动识别并下载懒加载 chunk / 动态 import / AMD 依赖，递归解析
        │
        ├─ 静态接口数 > 0 且 baseURL 可信 ──────────────────────┐
        └─ 需要取真值时 ──> Puppeteer 动态抓包 + 主动触发登录 ───┤
                            (hook fetch/XHR/axios，仅记业务请求)  ▼
                             动态推导 baseURL(登录URL - endpoint) -> 回填修正静态结果
                             去重 + 过滤前端路由 + 过滤静态/上传目录
                                              ▼
                              生成 curl 命令 + 智能 mock body
                                              ▼
               按目标分目录输出 report.csv / summary.csv / sensitive_report.csv
                                              ▼
                   （可选）未授权访问检测 ──> unauth_report.csv ──> report.md
```

## 4. 环境要求

- Windows（也可在 Linux/macOS 运行）
- Python 3.8+
- Node.js 16+（需加入 PATH）

## 5. 安装

### 方式一：一键安装（推荐）

**前置条件**：先安装好 [Python 3.8+](https://www.python.org/downloads/)（安装时勾选 "Add Python to PATH"）和 [Node.js 16+](https://nodejs.org/)，并保证联网。

**使用步骤**：

1. 在资源管理器中打开项目目录，**双击 `install.bat`**（也可在 PowerShell/CMD 中执行 `.\install.bat`）。
2. 等待脚本依次完成两步（Chromium 下载体积较大，耐心等待）：
   - `[1/2]` 安装 Python 依赖：`pip install -r requirements.txt`
   - `[2/2]` 安装 Node.js 依赖：进入 `js` 目录执行 `npm install`（含 Puppeteer 及 Chromium）
3. 看到 `安装完成！` 即成功，按任意键关闭窗口，然后参照第 6 节运行 `python scanner.py`。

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

## 6. 使用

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

#### 场景三：未授权访问检测 + Markdown 报告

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

3. 查看 `unauth_report.csv`（关注 "高风险" 和 "待复核"），以及 `report.md`（含 Burp 可直接粘贴的原始数据包）。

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
│   ├── sensitive_report.csv        # 敏感信息泄露（默认开启）
│   ├── unauth_report.csv           # 未授权检测（开启时）
│   └── report.md                   # Markdown 报告（Burp 可直接粘贴）
├── app2.example.com/
│   └── ...
└── app3.example.com_8443_admin/
    └── ...
```

#### 场景六：敏感信息泄露挖掘

默认开启（`enable_secret_scan: true`），无需额外配置。扫描后查看 `sensitive_report.csv`：

- **高危**：云厂商 AK/SK、API Key、Token、私钥文件、数据库连接串、URL 内嵌凭证、URL 参数密钥
- **中危**：硬编码密钥/口令/中文口令、Bearer Token
- **低危**：硬编码账号、内网 IP、内网主机名

每条结果带**置信度**（高/中）与**置信分数**（0-100），由「正则权重 + 熵特征 + 模式特征 + 上下文特征」多特征打分，低于阈值（默认 40）的低置信结果已自动降噪丢弃（详见第 11 节）。

`report.md` 的「二、敏感信息泄露」章节会列出每条泄露、置信度、打分依据及上下文，外链 JS 的泄露还会附上获取该文件的 Burp 请求报文。

## 7. 配置项（config.yaml）

### 基础配置

| 配置项 | 默认 | 说明 |
|---|---|---|
| `concurrency` | 5 | 全局并发上限（同时进行的 HTTP 请求 / node 子进程数） |
| `request_timeout` | 15 | 单次请求超时（秒），也是 Puppeteer 导航超时基数 |
| `enable_dynamic` | true | 静态结果为 0 / baseURL 缺失 / 域名不一致 / 接口探活全 404 时，是否启用动态抓包取真值 |
| `puppeteer_wait_ms` | 3000 | 页面加载/点击后额外等待抓包时长（毫秒） |
| `login_button_selector` | "" | 动态阶段要点击的按钮 CSS 选择器，如 `#login-btn`；留空不点击 |
| `dynamic_auto_login` | true | 动态阶段自动识别登录表单并提交，捕获真实登录接口以反推业务前缀 |
| `dynamic_mock_user` | "test" | 自动登录用的 mock 账号（不读取真实凭据） |
| `dynamic_mock_pass` | "test123" | 自动登录用的 mock 密码 |
| `dynamic_max_routes` | 6 | 登录后遍历的同源路由/链接数量上限，用于激发更多 XHR；0 表示不遍历 |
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

### 敏感信息检测配置

| 配置项 | 默认 | 说明 |
|---|---|---|
| `enable_secret_scan` | true | 是否开启敏感信息检测；默认开启，无需配置即可使用 |
| `secret_max_per_js` | 200 | 单个 JS 文件最多上报的敏感信息条数上限，避免噪声刷屏 |
| `secret_min_confidence` | 40 | 多特征置信度阈值（0-100），低置信结果直接降噪丢弃。调低更全、调高更干净 |

## 8. 智能 Mock 数据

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

## 9. 输出说明

### 目录结构

每次运行按时间戳创建独立目录，每个目标一个子目录，不会覆盖历史结果：

```
output/
├── 20260115_143022/                    # 时间戳目录
│   ├── target.example.com/             # 目标1（域名作为目录名）
│   │   ├── report.csv                  # 接口明细 + curl 命令
│   │   ├── summary.csv                 # 扫描汇总
│   │   ├── sensitive_report.csv        # 敏感信息泄露（默认开启）
│   │   ├── unauth_report.csv           # 未授权检测明细（开启时）
│   │   └── report.md                   # Markdown 报告（Burp 可直接粘贴）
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
| 接口URL | 补全为绝对地址的接口 URL（已还原业务前缀，如 `/api/admin/balance`） |
| 来源 | `ast`（AST 提取）/ `regex_backup`（正则兜底）/ `dynamic_puppeteer`（动态抓包） |
| 所在JS | 来源 JS 地址（内联 JS 为 `inline#N`，动态抓包为空） |
| 打包类型 | `webpack4/webpack5/vite/amd/umd/esm/native/dynamic` |
| curl命令 | 可直接执行的 curl 命令，POST 请求含智能 mock body |

### summary.csv（目标汇总）

`目标, 打包类型, 外链JS数, 内联JS数, chunk数, 静态接口数, 是否动态抓包(yes/no), 动态接口数, 接口总数, 动态baseURL, 敏感信息数, 错误信息`

> `动态baseURL` 为动态抓包实证推导出的业务基地址（如 `http://host/index.php`），为空表示未启用动态或未能推导。

### sensitive_report.csv（敏感信息泄露）

默认开启（`enable_secret_scan: true`），按「风险级别 + 置信分数」降序排列，每行一条泄露。检测采用**多特征置信度打分模型**（详见第 11 节），列如下：

| 列 | 说明 |
|---|---|
| 目标 | 扫描目标 URL |
| 风险级别 | `高危` / `中危` / `低危` |
| 信息类型 | 如 `AWS AccessKey ID`、`疑似口令`、`内网IP`、`URL参数密钥` 等 |
| 敏感值 | 命中的敏感值 |
| 所在JS | 来源 JS 地址 |
| 上下文 | 命中位置周边的源码片段，便于人工确认 |
| 置信度 | `高`（≥60，直接告警）/ `中`（阈值~60，人工复核） |
| 置信分数 | 0-100 的置信度分数 |
| 打分依据 | 各特征权重的明细，如 `规则+60; 强上下文+30; 熵-10(均匀高熵串)` |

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
| 复现curl命令 | 可复现该请求的 curl 命令（带 `-k`，POST 含 mock body） |

### report.md（Markdown 报告）

每个目标自动生成，可直接复制进报告或工单，含两部分：

1. **一、未授权访问**：只列「高风险」「待复核」，每条给出
   - `http` 代码块：完整原始请求报文（请求行 + Host/UA/Content-Length + 空行 + body），**复制进 Burp Repeater 即可直接发包**
   - `bash` 代码块：curl 复现命令
2. **二、敏感信息泄露**：先汇总表（含风险级别、置信度、分数、类型、敏感值、所在JS），再逐条明细（含敏感值、置信度、置信分数、打分依据、上下文）；外链 JS 的泄露额外附上「获取该 JS 文件的 Burp 请求报文」

所有 CSV 均为 UTF-8 with BOM，Excel 可直接打开不乱码。

## 10. 未授权检测逻辑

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

## 11. 接口提取能力（业务前缀 + 混淆还原）

### 业务前缀自动识别

真实项目里接口路径常是拼接/混淆构造的，工具通过**静态求值**自动还原，无需任何配置：

| 源码写法 | 还原结果 |
|---------|---------|
| `"/api/".concat("admin","/")` | `/api/admin/` |
| `t.get("".concat(n,"balance"))` | `/api/admin/balance` |
| `` `${prefix}user/profile` `` | `/api/user/profile` |
| `T[0]+T[1]+T[2]+T[3]`（数组查表） | 拼接后的完整路径 |
| `tbl["a"]+tbl["b"]`（对象查表） | `api.base + api.agent` 形式的对象引用 |
| `String.fromCharCode(47,97,...)` | `/api/...` |
| `atob("L2FwaS9hZG1pbg==")` | `/api/admin` |
| `"/api/".split("").reverse().join("")` | 反向字符串还原 |
| `"/api-_admin".replace(/-_/g,"/")` | `replace` 还原 |
| `env==="prod"?"/api/prod":"/api/dev"` | 静态三元求值 |
| `(function(x,y){return x+y})("/api/","admin")` | IIFE 求值 |
| `et=()=>location.origin+"/index.php"; tt=et()` | 命名立即调用还原 |
| `window.location.origin+"/api"` | `{{ORIGIN}}/api`，按访问域名补全为真实地址 |
| `location.protocol+"//"+location.hostname+":8080/api"` | 协议/主机占位符组合还原 |
| `location.pathname+"/api"` | `{{PATHNAME}}/api`，按页面真实路径补全 |
| `import.meta.env.BASE_URL+"api"` | `{{BASEPATH}}api`，按页面部署目录补全（Vite） |
| `__INJECTED_PUBLIC_PATH_BY_QIANKUN__+"/svc"` | 按页面部署目录补全（qiankun / webpack publicPath） |
| `POOL.url="/api/x"; get(POOL.url)` | 运行时常量池还原 |

变量引用支持**多层间接**（`a->b->c`）与**词法作用域绑定解析**，压缩后同名变量不会跨模块互相污染。

### base 归一化与多后端分流

同一站点常同时存在多个后端（`api.a.com` 前端接口、`admin.a.com` 管理接口）和多套 base 写法，归一化时按以下规则处理：

| 场景 | 处理方式 |
|------|---------|
| 多个 base 域名 | 接口路径的前缀/首段与某个 base 匹配即归属该后端，例如 `/admin/...` → `https://admin.a.com`，其余回落打分最优域名 |
| 接口路径自带前缀 | `/admin-api/system/user` + base `/api` 不再叠成 `/api/admin-api/...` |
| 长短前缀冲突 | `/api/user` + `[/api/v2, /api]` 取 `/api`（最短匹配），`/api/v2/user` 才命中 `/api/v2` |
| 前缀重叠 | 自动去重合并：`/api` + `/user` → `/api/user`，`/api/v2` + `/v2/user` → `/api/v2/user` |
| 相对/点号 base | `api`、`./api`、`../api` 按页面所在目录归一化为绝对地址 |
| base 带查询串 | `https://api.a.com?token=1` 先剥离 query 再拼接 |
| 同 host 不同端口 | `:9090` 与 `:8080` 视为不同后端，不会被判成"页面自身域名"而降权 |
| 子目录部署 | 页面在 `/app/`、JS 只写 `/api/user` 且无 baseURL 时，兜底补成 `/app/api/user`（history 路由不误判） |


### location.* 动态域名 / index.php 伪静态前缀

大量老系统和 SPA 用运行时域名拼 baseURL，静态分析拿不到域名，但能拿到**拼接结构**。工具会保留 `{{ORIGIN}}`/`{{HOST}}`/`{{PROTOCOL}}` 占位符，扫描时按目标真实地址补全：

```js
et = () => { let r = window.location.origin;
  return r.split(":")[2] == "3000" ? "http://192.168.0.4/GameServer/Gm/index.php" : r + "/index.php" }
tt = et();  new Ye({ baseURL: tt })
```

- 条件判断依赖运行时端口、无法静态确定时，**优先取依赖当前页面域名的分支**，而不是源码里残留的内网开发地址
- 于是 `/User/Login` 会被正确还原为 `http://34.92.215.130:8002/index.php/User/Login`，`index.php` 作为业务前缀被保留

### 支持的 HTTP 客户端

`fetch`、`axios`（含 `axios.create` / `axios(config)`）、`ky`、`got`、`superagent`、`request`、`ofetch`、`$fetch`、`wretch`、`$.ajax`、`$.get/post`、`XMLHttpRequest.open`、`navigator.sendBeacon`、`new URL`、`new WebSocket`、`new EventSource` 等。

### 噪声过滤

以下内容会被自动剔除，避免污染结果：

- **前端路由**：Vue Router / React Router 的 `path`/`redirect`（带 `component`/`children` 的路由对象），跨 chunk 全局收集后统一过滤；若同名路径确实出现在 HTTP 调用中则豁免保留
- **静态/上传目录**：`/uploads/`、`/uploadfiles/`、`/uploaded/` 等文件目录（保留 `/api/upload` 这类动作端点）
- **第三方域**：CDN、文档站（github/npm/vuejs 等）、视频站（youtube/vimeo 等）、XML 命名空间（`purl.org`/`openoffice.org`）等
- **正则/模板残片**：含 `$1`、`${`、`{{` 的字符串

### 敏感信息检测规则

| 级别 | 覆盖类型 |
|------|---------|
| 高危 | AWS/阿里云/腾讯云 AK、Google API Key、GitHub/Slack/Stripe Token、JWT、私钥文件、数据库/JDBC 连接串、URL 内嵌凭证、Basic 认证头、URL 参数密钥（`?apikey=` 等） |
| 中危 | `api_key`/`secret`/`token`/`password` 赋值、中文键名口令、Bearer Token |
| 低危 | 硬编码账号、内网 IP（`10.`/`172.16-31.`/`192.168.`）、内网主机名 |

### 多特征置信度打分模型

传统方案是"正则命中即告警"，大量合法随机串会误报。本工具改为**多特征置信度打分**：

```
置信分数 = 正则匹配权重 + 熵特征权重 + 字典/模式特征 + 上下文特征
```

**熵维度**同时看「理论最大熵 `log2(长度)`」和「香农熵」，用二者比值判断构造方式：

| 样本 | 理论上限 | 香农熵 | 比值 | 调整 | 含义 |
|------|---------|--------|------|------|------|
| `aaaaa1234` | 3.17 | 1.88 | 0.59 | **+6** | 分布不均 → 偏人为构造 → 提升置信 |
| `8F2d%7sK9$pR0` | 3.70 | 3.70 | 1.00 | **-10** | 分布均匀 → 偏程序生成 → 降低置信 |

**阈值分层处置**：

| 分数区间 | 置信度 | 处置 |
|---------|--------|------|
| ≥ 60 | 高 | **直接告警** |
| 40 ~ 60 | 中 | **人工复核** |
| < 40 | 低 | **直接降噪丢弃**（抑制误报） |

**核心约束**：熵只用来调节置信度，**不能单独作为放行依据**。真实密钥本身也是高熵均匀随机串，因此**上下文关键词权重（+30 强上下文）必须高于熵降噪权重（-10）**，保证 `password="<高熵真实密钥>"` 这类不会被熵误杀。

**误报控制**（在打分之前先做的一票否决 / 值校验）：

- 所有启发式规则（疑似密钥/口令/账号）必须通过 `_looks_secret_like()` 值校验：排除 `password:"text"` 枚举值、`this.local` 成员访问、`change_me` 占位符、纯小写单词等
- 内置无害模式黑名单：UUID、版本号、颜色值、日期、纯十六进制哈希、静态资源名，命中即降噪
- 同一敏感值多规则命中时只保留最高危的一条；跨文件去重保留置信分数最高的一条

**实测**：18 类真实泄露样本 18/18 命中，13 类压缩 JS 噪声样本 0 误报。

## 12. 已知限制

- 静态解析无法还原：运行时函数返回值、后端下发的地址、加密后再解密的路径。此时会自动切换动态抓包，不会报错。
- 动态抓包的触发条件（任一满足）：静态结果为 0、静态接口全落内网/本地地址、静态接口域名与页面不一致、JS 里未解析出任何 baseURL、baseURL 只有裸 origin 且抽样接口探活全部 404。
- 动态阶段会自动识别 `input[type=password]` 登录表单，用 mock 账号密码提交（不读取真实凭据），从而捕获真实登录接口并反推业务前缀（如 `/index.php`），再回填修正静态结果。
- 动态抓包监听 `fetch`/`xhr` 及非 GET 的表单提交，并过滤 js/css/图片/字体等静态资源；同时通过 `evaluateOnNewDocument` hook `fetch`/`XMLHttpRequest`，覆盖被中止或前端拦截的请求。
- 为安全起见，webpack chunk 地址函数在沙箱中求值前会经过白名单检查，只允许纯字符串拼接。
- Mock 数据为 JSON 格式（`Content-Type: application/json`），不支持 `application/x-www-form-urlencoded` 或 `multipart/form-data`。
- 敏感信息检测基于静态规则 + 多特征置信度打分，已通过阈值分层降噪；命中结果仍建议结合上下文人工确认。
- 熵只用于调节置信度而非放行依据；若某类真实密钥被误降噪，可调低 `secret_min_confidence` 或补充上下文关键词规则。

## 13. 常见问题

- **提示"未找到 js/node_modules"**：双击 `install.bat` 重新安装，或进入 `js` 目录执行 `npm install`。
- **双击 install.bat 一闪而过 / 提示未检测到 Python 或 Node**：说明未加入 PATH，重装并勾选 "Add to PATH"，或重新打开终端后再试。
- **Chromium 下载失败/卡住**：按第 5 节"国内网络加速"设置镜像后重新运行。
- **动态抓包无结果/浏览器启动失败**：确认 Puppeteer 的 Chromium 已下载成功；如需登录触发接口，配置 `login_button_selector`。
- **HTTPS 证书错误**：工具已忽略证书校验，无需额外配置。
- **接口少了 / 两次结果数量不一致**：懒加载 chunk 发现顺序有波动，属正常现象；可适当增大 `max_chunk_depth` 或 `puppeteer_wait_ms`。

## 14. 目录结构

```
hedyscan_api_scan/
├─ scanner.py              主程序（接口提取 + 未授权检测 + 敏感信息检测 + 报告生成）
├─ config.yaml             配置文件
├─ targets.txt             目标列表
├─ requirements.txt        Python 依赖
├─ install.bat             一键安装脚本（双击运行）
├─ js/
│  ├─ ast_extractor.js     AST 静态解析（接口 + 参数 + baseURL + 敏感信息 + 路由过滤）
│  ├─ dynamic_capture.js   Puppeteer 动态抓包
│  └─ package.json         Node 依赖
└─ output/                 输出目录（按时间戳 + 目标域名分目录）
   └─ 20260115_143022/
      └─ target.example.com/
         ├─ report.csv              接口明细 + curl 命令
         ├─ summary.csv             扫描汇总
         ├─ sensitive_report.csv    敏感信息泄露
         ├─ unauth_report.csv       未授权检测明细
         └─ report.md               Markdown 报告（Burp 可直接粘贴）
```
