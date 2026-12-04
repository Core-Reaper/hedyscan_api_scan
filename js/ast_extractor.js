/**
 * ast_extractor.js
 * 作者：by_皓月
 * 对单个JS源码做AST静态解析（源码经 stdin 以 UTF-8 传入，避免Windows中文路径/命令行编码问题）。
 * 提取内容：
 *   - ast_strings     : 所有字符串字面量 / 无插值模板字符串
 *   - dynamic_imports : import("xxx") 的字面量参数
 *   - chunk_paths     : webpack4/5 chunk URL函数(jsonpScriptSrc / __webpack_require__.u)求值得到的chunk文件路径
 *   - public_paths    : webpack publicPath (__webpack_require__.p = "...")
 *   - amd_deps        : define([...]) / require([...]) / requirejs([...]) 的依赖模块ID
 *   - amd_base_url / amd_paths : require.config 的 baseUrl / paths
 *   - api_methods     : 从 fetch/axios/$.ajax/xhr.open 等调用中识别出的 "url字符串 -> HTTP方法" 映射
 *   - regex_strings   : AST失败或AST无结果时，正则兜底提取的引号内字符串
 * 输出: stdout 单行JSON；日志只走stderr。
 */
const vm = require('vm');
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;

// 兜底正则：提取单/双引号内的字符串
const REGEX_BACKUP = /["']([^"'\r\n]{2,500})["']/g;

function regexExtract(code) {
  const out = new Set();
  let m;
  REGEX_BACKUP.lastIndex = 0;
  while ((m = REGEX_BACKUP.exec(code)) !== null) out.add(m[1]);
  return Array.from(out);
}

function parseAst(code) {
  const base = {
    allowReturnOutsideFunction: true,
    allowImportExportEverywhere: true,
    allowAwaitOutsideFunction: true,
    errorRecovery: true,
    plugins: [
      'jsx', 'classProperties', 'classPrivateProperties', 'classPrivateMethods',
      'importMeta', 'optionalChaining', 'nullishCoalescingOperator', 'objectRestSpread',
      'exportDefaultFrom', 'exportNamespaceFrom', 'asyncGenerators', 'bigInt',
      'logicalAssignment', 'numericSeparator', 'topLevelAwait'
    ]
  };
  let lastErr = null;
  // unambiguous 自动判断 module/script；失败后用 script 再试一次
  for (const sourceType of ['unambiguous', 'script']) {
    try {
      return parser.parse(code, Object.assign({ sourceType }, base));
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr;
}

function keyName(k) {
  if (!k) return null;
  if (k.type === 'Identifier') return k.name;
  if (k.type === 'StringLiteral') return k.value;
  if (k.type === 'NumericLiteral') return String(k.value);
  return null;
}

// 提取字符串字面量/无插值模板字符串的静态值，其他节点返回null
function litStr(node) {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map((q) => (q.value && q.value.cooked) || '').join('');
  }
  return null;
}

const HTTP_METHODS = ['get', 'post', 'put', 'delete', 'patch', 'head', 'options'];

// 以"函数形式"直接吃喝的HTTP客户端：ky(url) / got(url) / superagent(url) / request(url) / $fetch(url) 等
// 这些客户端第一个参数即为URL，默认方法GET（options里的method会覆盖）
const BARE_CLIENT_FNS = new Set([
  'axios', 'ky', 'got', 'superagent', 'request', 'ofetch', '$fetch',
  'useFetch', 'useAsyncData', 'wretch', 'umiRequest', 'fetch',
]);
// 成员调用中，第一个参数即作为URL的方法名（非HTTP动词但取首个字符串参数）
const URL_FIRST_MEMBER_FNS = new Set(['request', 'fetch', 'send', 'download', 'upload']);

// 接口基地址相关的键名/变量名（增强版，支持更多配置模式）
const BASE_KEY = /^(base[_-]?(url|api|path|uri)|api[_-]?(base|url|host|root|prefix|path|domain|server)|vue_app_\w*(api|url|host|server)\w*|server[_-]?(url|host|api)|request[_-]?(url|base)|domain[_-]?url|axios[_-]?(base|url)|http[_-]?(base|url|host)|endpoint|gateway|backend|service[_-]?(url|host|api)|graphql[_-]?(url|endpoint|uri)|ws[_-]?(url|host|server|endpoint)|socket[_-]?(url|host|server))$/i;

// 用于从字符串字面量中提取可能的 API 域名（包含常见API关键词）
const API_DOMAIN_PATTERN = /^https?:\/\/[a-z0-9\-]+(?:api|admin|service|backend|gateway|cms|manage|console|portal|app)[a-z0-9\-]*\.[a-z0-9.\-]+/i;

// 更宽泛的完整URL检测（用于发现任何跨域URL）
const FULL_URL_PATTERN = /^https?:\/\/[a-z0-9\-]+(\.[a-z0-9\-]+)+(:\d+)?(\/[^\s]*)?$/i;

// WebSocket URL 检测
const WS_URL_PATTERN = /^wss?:\/\/[a-z0-9\-]+(\.[a-z0-9\-]+)+(:\d+)?(\/[^\s]*)?$/i;

// 环境变量模式（VUE_APP_*, VITE_*, REACT_APP_*, NEXT_PUBLIC_* 等）
const ENV_VAR_PATTERN = /^(VUE_APP_|VITE_|REACT_APP_|NEXT_PUBLIC_|NUXT_)[A-Z_]+(API|URL|HOST|BASE|SERVER|ENDPOINT)[A-Z_]*$/i;

// 全局变量注入模式（window.xxx）
const GLOBAL_VAR_PATTERN = /^(api|config|settings|env|runtime|app|appconfig|system|global)[_-]?(url|api|base|host|server|endpoint|config|settings)?$/i;

// SSR 框架注入变量
const SSR_VARS = ['__NUXT__', '__NEXT_DATA__', '__INITIAL_STATE__', '__APP_DATA__', '__PRELOADED_STATE__'];

// Proxy 配置中的 target 字段
const PROXY_TARGET_KEYS = /^(target|upstream|proxy[_-]?url|proxy[_-]?host)$/i;


// chunk URL函数只允许"纯字符串拼接"：白名单节点 + 禁止任何调用/任意属性访问，防止目标JS借vm执行恶意代码
const SAFE_TYPES = new Set([
  'BlockStatement', 'ReturnStatement', 'BinaryExpression', 'LogicalExpression', 'ConditionalExpression',
  'UnaryExpression', 'StringLiteral', 'NumericLiteral', 'BooleanLiteral', 'NullLiteral', 'TemplateLiteral',
  'TemplateElement', 'ObjectExpression', 'ObjectProperty', 'ArrayExpression', 'MemberExpression', 'Identifier'
]);

function isSafeFn(path) {
  const params = new Set();
  if (path.node.id && path.node.id.name) params.add(path.node.id.name); // 函数自身名称（FunctionDeclaration）
  for (const p of path.node.params) {
    if (p.type !== 'Identifier') return false;
    params.add(p.name);
  }
  let safe = true;
  path.traverse({
    enter(p) {
      const n = p.node;
      if (!SAFE_TYPES.has(n.type)) { safe = false; p.stop(); return; }
      if (n.type === 'MemberExpression') {
        // 仅允许 x.p(publicPath) 或 {对象/数组字面量}[key]
        const ok = n.computed
          ? (n.object.type === 'ObjectExpression' || n.object.type === 'ArrayExpression')
          : (n.property && n.property.name === 'p');
        if (!ok) { safe = false; p.stop(); }
      } else if (n.type === 'Identifier') {
        const par = p.parent;
        const isKey = par.type === 'ObjectProperty' && par.key === n && !par.computed;
        const isPubPath = par.type === 'MemberExpression' && !par.computed && par.property &&
          par.property.name === 'p';
        if (!isKey && !isPubPath && !params.has(n.name) && n.name !== 'undefined') {
          safe = false; p.stop();
        }
      }
    }
  });
  return safe;
}

// 对webpack chunk URL函数求值：把 x.p(publicPath) 替换为 "" 后，在沙箱中对每个chunk id调用
function evalChunkFns(fns, extraIds) {
  const out = new Set();
  for (const f of fns) {
    const ids = new Set([...f.ids, ...extraIds]);
    let fn;
    try {
      fn = vm.runInNewContext('(' + f.src + ')', Object.create(null), { timeout: 500 });
    } catch (e) { continue; }
    if (typeof fn !== 'function') continue;
    let n = 0;
    for (const id of ids) {
      if (++n > 3000) break;
      const cands = /^\d+$/.test(id) ? [Number(id), id] : [id];
      for (const c of cands) {
        try {
          const r = vm.runInNewContext('f(a)', { f: fn, a: c }, { timeout: 200 });
          // 排除哈希表缺项产生的 "undefined" 垃圾地址
          if (typeof r === 'string' && /\.m?js(\?|$)/.test(r) && !/undefined|NaN|\[object/.test(r)) {
            out.add(r);
            break;
          }
        } catch (e) { /* 忽略求值失败 */ }
      }
    }
  }
  return Array.from(out);
}

function extractViaAst(rootCode) {
  let code = rootCode; // 当前正在遍历的源码(顶层或eval字符串内的子源码)，供节点位置切片使用
  const ast = parseAst(code);
  const evalCodes = []; // webpack devtool=eval 模式下，模块源码被包在 eval("...") 字符串里
  const strings = new Set();
  const dynamicImports = new Set();
  const publicPaths = new Set();
  const amdDeps = new Set();
  const amdPaths = {};
  let amdBaseUrl = null;
  const chunkFns = [];
  const eIds = new Set();
  const apiMethods = {};
  const apiBodies = {};
  const baseUrls = new Set();
  const trustedBaseUrls = new Set();  // 仅来自显式配置键名/环境变量，可信度更高
  const routePaths = new Set();        // 前端路由路径(Vue Router 的 path/redirect)，非后端接口
  const memberAssigns = new Map();     // "obj.prop" -> valueNode，用于还原运行时常量池 POOL.url="/x"

  // 静态求值：还原字符串拼接与常见混淆，用于识别业务前缀与接口路径。
  // 支持：+、.concat()、模板字符串、变量引用（含多层间接）、数组/对象查表、
  //       String.fromCharCode、atob、split/reverse/join/slice/replace、三元、IIFE。
  // scope 用于把标识符解析到其词法绑定，避免不同模块同名压缩变量互相污染。
  // locals 用于 IIFE/函数体里对"形参"的临时绑定。
  const EVAL_GUARD = new Set();  // 递归防护：防止自引用声明导致无限递归

  // 当前页面源（window.location.origin 等）的占位符，Python 侧会替换为真实 scheme://host:port。
  // 大量 SPA 用 origin + "/index.php"、origin + "/api" 形式拼 baseURL，静态求值需保留该语义。
  // PATHNAME/BASEPATH 用于子目录部署：BASE_URL（Vite）= 页面目录，location.pathname = 页面完整路径。
  const ORIGIN_TOKEN = '{{ORIGIN}}';
  const LOCATION_TOKENS = {
    origin: '{{ORIGIN}}',
    protocol: '{{PROTOCOL}}',
    host: '{{HOST}}',            // host 含端口
    hostname: '{{HOSTNAME}}',    // hostname 不含端口
    pathname: '{{PATHNAME}}',    // 页面完整路径（/app/login）
  };
  // 把占位符替换成假值，便于复用"是否URL/路径"的判断
  const fillTokens = (v) => String(v)
    .replace(/\{\{ORIGIN\}\}/g, 'http://h.example')
    .replace(/\{\{PROTOCOL\}\}/g, 'http')
    .replace(/\{\{HOST\}\}/g, 'h.example')
    .replace(/\{\{HOSTNAME\}\}/g, 'h.example')
    .replace(/\{\{PATHNAME\}\}/g, '/page')
    .replace(/\{\{BASEPATH\}\}/g, '/base/');
  const isOriginExpr = (n) => {
    if (!n || n.type !== 'MemberExpression' || n.computed || !n.property || !n.property.name) return false;
    const prop = n.property.name;
    if (!LOCATION_TOKENS[prop]) return false;
    const o = n.object;
    const isLoc = (x) => x && ((x.type === 'Identifier' &&
      ['window', 'self', 'top', 'location', 'document', 'globalThis'].includes(x.name)) ||
      (x.type === 'MemberExpression' && !x.computed && x.property && x.property.name === 'location'));
    return isLoc(o);
  };
  const locationToken = (n) => LOCATION_TOKENS[n.property.name];

  // Vite: import.meta.env.BASE_URL —— 构建期注入的部署基路径（子目录部署时为 "/app/"），
  // 代表"页面所在目录"，用 {{BASEPATH}} 表示，Python 侧按真实访问路径展开。
  const isImportMetaEnv = (n, propName) => n && n.type === 'MemberExpression' && !n.computed &&
    n.property && n.property.name === propName && n.object &&
    n.object.type === 'MemberExpression' && !n.object.computed && n.object.property &&
    n.object.property.name === 'env' && n.object.object &&
    (n.object.object.type === 'MetaProperty' ||
     (n.object.object.type === 'MemberExpression' && n.object.object.property &&
      n.object.object.property.name === 'meta'));

  // webpack / qiankun 运行时注入的 publicPath 变量名，静态期等价于"页面部署目录"
  const RUNTIME_BASEPATH_VARS = ['__INJECTED_PUBLIC_PATH_BY_QIANKUN__', '__webpack_public_path__', '__public_path__'];

  // 非声明式赋值的函数（压缩后常见的 et=()=>{...}）登记表，供命名立即调用还原
  const fnAssigns = new Map();

  // 标识符 -> 函数节点（用于还原 tt = et() 这类"命名立即调用"）
  function resolveFnNode(name, scope) {
    if (fnAssigns.has(name)) return fnAssigns.get(name);
    if (!scope || typeof scope.getBinding !== 'function') return null;
    const b = scope.getBinding(name);
    if (!b || !b.path || !b.path.node) return null;
    if (b.path.node.type === 'VariableDeclarator' && b.path.node.init) {
      const init = b.path.node.init;
      if (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression') {
        return { node: init, scope: b.path.scope };
      }
    }
    return null;
  }

  // 求值 IIFE / 命名立即调用：绑定实参 + 预求值函数体内的局部变量声明（let r=location.origin）
  function evalIife(fnNode, fnScope, argNodes, callScope, locals) {
    const child = Object.assign({}, locals);
    fnNode.params.forEach((p, i) => {
      if (p.type === 'Identifier' && argNodes[i]) {
        const v = staticEval(argNodes[i], callScope, locals);
        if (v !== null) child[p.name] = v;
      }
    });
    const body = fnNode.body;
    if (body.type !== 'BlockStatement') return staticEval(body, fnScope, child);
    let ret = null;
    for (const st of body.body) {
      if (st.type === 'ReturnStatement') { ret = st.argument; break; }
      // 局部变量声明先静态求值一遍，供后续 return 表达式引用
      if (st.type === 'VariableDeclaration') {
        for (const d of st.declarations) {
          if (d.id && d.id.type === 'Identifier' && d.init) {
            const v = staticEval(d.init, fnScope, child);
            if (v !== null) child[d.id.name] = v;
          }
        }
      }
    }
    if (!ret) return null;
    return staticEval(ret, fnScope, child);
  }

  // 沿词法绑定回溯，得到"原始表达式节点"（标识符 -> 其 VariableDeclarator 的 init），返回 {node, scope}
  function resolveNode(node, scope) {
    let cur = node;
    const guard = new Set();
    while (cur && cur.type === 'Identifier' && scope && typeof scope.getBinding === 'function') {
      const b = scope.getBinding(cur.name);
      if (!b || !b.path || !b.path.node || b.path.node.type !== 'VariableDeclarator') return null;
      const dp = b.path.node;
      if (guard.has(dp)) return null;
      guard.add(dp);
      cur = dp.init;
      scope = b.path.scope;
    }
    if (!cur) return null;
    return { node: cur, scope };
  }

  // 求值为"字符串数组"（数组字面量 / split / reverse / slice），失败返回 null
  function evalStringList(node, scope, locals) {
    const r = resolveNode(node, scope);
    if (!r) return null;
    const n = r.node;
    if (n.type === 'ArrayExpression') {
      const out = [];
      for (const el of n.elements) {
        if (!el) { out.push(''); continue; }
        if (el.type === 'SpreadElement') return null;
        const v = staticEval(el, r.scope, locals);
        if (v === null) return null;
        out.push(v);
      }
      return out;
    }
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && !n.callee.computed && n.callee.property) {
      const prop = n.callee.property.name;
      if (prop === 'split') {
        const base = staticEval(n.callee.object, r.scope, locals);
        const sep = n.arguments[0] ? staticEval(n.arguments[0], r.scope, locals) : '';
        if (base !== null && sep !== null) return sep === '' ? base.split('') : base.split(sep);
      } else if (prop === 'reverse') {
        const arr = evalStringList(n.callee.object, r.scope, locals);
        if (arr) return arr.slice().reverse();
      } else if (prop === 'slice') {
        const arr = evalStringList(n.callee.object, r.scope, locals);
        if (arr) {
          const a = n.arguments[0] ? staticEval(n.arguments[0], r.scope, locals) : null;
          const b = n.arguments[1] ? staticEval(n.arguments[1], r.scope, locals) : null;
          return arr.slice(a === null ? 0 : parseInt(a, 10), b === null ? undefined : parseInt(b, 10));
        }
      }
    }
    return null;
  }

  function staticEval(node, scope, locals) {
    if (!node) return null;
    switch (node.type) {
      case 'StringLiteral':
        return node.value;
      case 'NumericLiteral':
        return String(node.value);
      case 'BooleanLiteral':
        return String(node.value);
      case 'TemplateLiteral': {
        let out = '';
        for (let i = 0; i < node.quasis.length; i++) {
          out += (node.quasis[i].value && node.quasis[i].value.cooked) || '';
          if (i < node.expressions.length) {
            const ev = staticEval(node.expressions[i], scope, locals);
            if (ev === null) return null;
            out += ev;
          }
        }
        return out;
      }
      case 'BinaryExpression': {
        const op = node.operator;
        const l = staticEval(node.left, scope, locals);
        if (l === null) return null;
        if (op === '+') {
          const r = staticEval(node.right, scope, locals);
          if (r === null) return null;
          return l + r;
        }
        // 静态比较（供三元条件还原）：env==="prod"
        if (op === '===' || op === '==' || op === '!==') {
          const r = staticEval(node.right, scope, locals);
          if (r === null) return null;
          const eq = (l === r);
          return String(op === '!==' ? !eq : eq);
        }
        return null;
      }
      case 'ConditionalExpression': {
        const t = staticEval(node.test, scope, locals);
        if (t === 'true') return staticEval(node.consequent, scope, locals);
        if (t === 'false') return staticEval(node.alternate, scope, locals);
        // 条件无法确定时，若两分支静态同值也可确定
        const c = staticEval(node.consequent, scope, locals);
        const a = staticEval(node.alternate, scope, locals);
        if (c !== null && c === a) return c;
        // 环境判断（如 port=="3000" ? devUrl : origin+"/index.php"）：
        // 真实扫描发生在线上环境，优先取"依赖当前页面 origin"的分支，而非写死的开发地址。
        if (c !== null && a !== null) {
          const cO = c.indexOf(ORIGIN_TOKEN) >= 0;
          const aO = a.indexOf(ORIGIN_TOKEN) >= 0;
          if (aO !== cO) return aO ? a : c;
        }
        return null;
      }
      // 逻辑运算：baseURL = import.meta.env.BASE_URL || '/'（左值能求值即采用）
      case 'LogicalExpression': {
        const l = staticEval(node.left, scope, locals);
        if (node.operator === '||') {
          if (l !== null && l !== '' && l !== 'false' && l !== '0') return l;
          return staticEval(node.right, scope, locals);
        }
        if (node.operator === '??') {
          if (l !== null) return l;
          return staticEval(node.right, scope, locals);
        }
        if (node.operator === '&&') {
          if (l === null) return null;
          if (l === '' || l === 'false' || l === '0') return l;
          return staticEval(node.right, scope, locals);
        }
        return null;
      }
      // 数组/对象查表：T[0]、tbl["a"]、api.base
      case 'MemberExpression': {
        // Vite: import.meta.env.BASE_URL -> 页面部署目录
        if (isImportMetaEnv(node, 'BASE_URL')) return '{{BASEPATH}}';
        // 微前端/运行时注入的 publicPath（qiankun __INJECTED_PUBLIC_PATH_BY_QIANKUN__、
        // webpack __webpack_public_path__）：静态期等价于页面部署目录
        if (node.object && node.object.type === 'Identifier' &&
            RUNTIME_BASEPATH_VARS.includes(node.object.name) &&
            node.property && /^(publicPath|public_path|base|baseUrl)$/i.test(node.property.name || '')) {
          return '{{BASEPATH}}';
        }
        // location.origin / window.location.origin / location.hostname 等
        // 用占位符表示"当前页面的源"，Python 侧会替换为真实 scheme://host:port
        if (isOriginExpr(node)) return locationToken(node);
        // 数组下标访问：x.split(":")[2]、arr[0]
        if (node.computed) {
          const idx = staticEval(node.property, scope, locals);
          if (idx !== null && /^\d+$/.test(idx)) {
            const arr = evalStringList(node.object, scope, locals);
            if (arr) {
              const v = arr[parseInt(idx, 10)];
              return v === undefined ? null : v;
            }
          }
        }
        // 运行时常量池：POOL.url = "/x"; get(POOL.url)  —— 属性在对象字面量之外赋值
        if (node.object.type === 'Identifier' && !node.computed && node.property && node.property.name) {
          const key = node.object.name + "." + node.property.name;
          const vn = memberAssigns.get(key);
          // 递归防护：压缩代码里存在 a.b = cond ? a.b : ... 这类自引用，直接求值会栈溢出
          if (vn && !EVAL_GUARD.has(vn)) {
            EVAL_GUARD.add(vn);
            try {
              const v = staticEval(vn, scope, locals);
              if (v !== null) return v;
            } finally {
              EVAL_GUARD.delete(vn);
            }
          }
        }
        const r = resolveNode(node.object, scope);
        if (!r) return null;
        let key;
        if (node.computed) key = staticEval(node.property, r.scope, locals);
        else key = node.property && (node.property.name || keyName(node.property));
        if (key === null) return null;
        if (r.node.type === 'ArrayExpression') {
          const idx = parseInt(key, 10);
          if (!isNaN(idx) && r.node.elements[idx]) return staticEval(r.node.elements[idx], r.scope, locals);
          return null;
        }
        if (r.node.type === 'ObjectExpression') {
          for (const p of r.node.properties) {
            if (p.type === 'ObjectProperty' && keyName(p.key) === key) return staticEval(p.value, r.scope, locals);
          }
          return null;
        }
        return null;
      }
      case 'CallExpression': {
        const c = node.callee;
        // IIFE：立即执行函数 (function(x){return x+"/a"})(base)
        if (c.type === 'FunctionExpression' || c.type === 'ArrowFunctionExpression') {
          return evalIife(c, scope, node.arguments, scope, locals);
        }
        if (c.type === 'Identifier') {
          // atob("L2FwaS9hZG1pbg==")
          if (c.name === 'atob' && node.arguments[0]) {
            const s = staticEval(node.arguments[0], scope, locals);
            if (s !== null) {
              try { return Buffer.from(s, 'base64').toString('binary'); } catch (e) { return null; }
            }
          }
          // 命名立即调用：const base = getBase(); getBase = () => window.location.origin + "/index.php"
          if (node.arguments.length <= 3) {
            const fn = resolveFnNode(c.name, scope);
            if (fn && !EVAL_GUARD.has(fn.node)) {
              EVAL_GUARD.add(fn.node);
              try {
                return evalIife(fn.node, fn.scope, node.arguments, scope, locals);
              } finally {
                EVAL_GUARD.delete(fn.node);
              }
            }
          }
          return null;
        }
        if (c.type === 'MemberExpression' && !c.computed && c.property) {
          const prop = c.property.name;
          // String.fromCharCode(47,97,...)
          if (prop === 'fromCharCode' && c.object.type === 'Identifier' && c.object.name === 'String') {
            let out = '';
            for (const a of node.arguments) {
              const v = staticEval(a, scope, locals);
              if (v === null) return null;
              out += String.fromCharCode(parseInt(v, 10));
            }
            return out;
          }
          // "".concat(...)
          if (prop === 'concat') {
            let base = staticEval(c.object, scope, locals);
            if (base === null) return null;
            for (const a of node.arguments) {
              const ev = staticEval(a, scope, locals);
              if (ev === null) return null;
              base += ev;
            }
            return base;
          }
          // [...].join(sep) / "x".split("").reverse().join("")
          if (prop === 'join') {
            const arr = evalStringList(c.object, scope, locals);
            if (arr) {
              const sep = node.arguments[0] ? staticEval(node.arguments[0], scope, locals) : ',';
              if (sep === null) return null;
              return arr.join(sep);
            }
            return null;
          }
          // "x".replace(a,b) / replaceAll  （a 支持字面量正则 /re/g）
          if (prop === 'replace' || prop === 'replaceAll') {
            const base = staticEval(c.object, scope, locals);
            if (base === null) return null;
            const a0 = node.arguments[0];
            const to = node.arguments[1] ? staticEval(node.arguments[1], scope, locals) : null;
            if (to === null) return null;
            if (a0 && a0.type === 'RegExpLiteral') {
              try {
                const re = new RegExp(a0.pattern, (a0.flags || '') + (prop === 'replaceAll' && !(a0.flags || '').includes('g') ? 'g' : ''));
                return base.replace(re, to);
              } catch (e) { return null; }
            }
            const from = staticEval(a0, scope, locals);
            if (from === null) return null;
            return prop === 'replaceAll' ? base.split(from).join(to) : base.replace(from, to);
          }
        }
        return null;
      }
      case 'Identifier': {
        // 微前端/运行时注入的 publicPath 变量本身：等价于页面部署目录
        if (RUNTIME_BASEPATH_VARS.includes(node.name)) return '{{BASEPATH}}';
        if (locals && Object.prototype.hasOwnProperty.call(locals, node.name)) return locals[node.name];
        if (!scope || typeof scope.getBinding !== 'function') return null;
        const b = scope.getBinding(node.name);
        if (b && b.path && b.path.node && b.path.node.type === 'VariableDeclarator') {
          const dp = b.path.node;
          // 递归防护：正在解析的声明节点不再重复进入
          if (EVAL_GUARD.has(dp)) return null;
          EVAL_GUARD.add(dp);
          try {
            return staticEval(dp.init, b.path.scope, locals);
          } finally {
            EVAL_GUARD.delete(dp);
          }
        }
        return null;
      }
      default:
        return null;
    }
  }

  // 明显的静态资源/CDN域名，不应被当作API基地址
  const CDN_HOST = /(^|\.)(cdn|static|assets?|img|image|images|oss|cos|s3|unpkg|jsdelivr|bootcdn|alicdn|qiniu|cloudfront)\b/i;

  // 以 "." / "-" 切分host后按整段匹配API关键词，避免 "cashadmin" 命中 "admin" 之类的子串误判
  const API_HOST_LABEL = /^(api|admin|service|backend|gateway|cms|manage|console|portal|server)$/i;
  const hostLooksApi = (host) => host.split(/[.\-]/).some((seg) => API_HOST_LABEL.test(seg));

  // 统一的 baseURL 登记入口：先过滤 CDN/静态域名，再决定是否加入可信集合
  const addBase = (v, trusted, tag) => {
    if (!v || baseUrls.has(v)) return;
    // 由 location.origin/hostname 或页面目录（BASE_URL）拼出的 base 必然指向当前站点，视为可信
    if (/\{\{(?:ORIGIN|HOST|HOSTNAME|PROTOCOL|PATHNAME|BASEPATH)\}\}/.test(v)) {
      baseUrls.add(v);
      trustedBaseUrls.add(v);
      if (tag) process.stderr.write(`[ast] ${tag}: ${v}\n`);
      return;
    }
    // 提取host：支持 https://host、http://host、协议相对 //host
    const h = (String(v).match(/^(?:https?:)?\/\/([^\/]+)/i) || [])[1] || '';
    if (h && CDN_HOST.test(h)) return;  // CDN/静态域名直接丢弃
    baseUrls.add(v);
    if (trusted && h) trustedBaseUrls.add(v);
    if (tag) process.stderr.write(`[ast] ${tag}: ${v}\n`);
  };

  // 启发式来源（字符串字面量/三元/数组等）加入 baseUrls；这些来源不可信
  const addHeuristicBase = (v, tag) => addBase(v, false, tag);

  // 记录疑似"接口基地址"的配置（增强版，覆盖更多场景）
  const recordBase = (name, valNode, scope) => {
    if (!name) return;
    // litStr 优先；失败则尝试静态求值（还原 "//ms.".concat(...) 之类的拼接）
    let v = litStr(valNode);
    if (v === null) v = staticEval(valNode, scope);
    if (!v || v.length > 300 || /[\s<>"'`]/.test(v)) return;
    const vFilled = fillTokens(v);
    // 相对 base 只接受"像路径"的值（./api、../api、api/v1、api），
    // 避免把 basePath:"production"、config:"prod" 这类普通枚举值误登记成 baseURL。
    const REL_PATH_WORD = /^(?:api|rest|ajax|gateway|service|services|admin|openapi|graphql|rpc|backend|v\d+)$/i;
    const isRelPath = /^\.{0,2}\/?[A-Za-z0-9_\-]+(?:\/[A-Za-z0-9_\-.]+)*\/?$/.test(vFilled)
      && (vFilled.indexOf('/') >= 0 || REL_PATH_WORD.test(vFilled));
    const isUrlOrPath = /^(https?:)?\/\/[^\/]+/i.test(vFilled)
      || (/^\/[A-Za-z0-9_\-.\/]+$/.test(vFilled) && vFilled !== '/')
      || isRelPath;

    // 1. 配置键名（baseURL, apiUrl, endpoint, graphqlUrl, wsUrl 等）-> 可信
    if (BASE_KEY.test(name)) {
      if (isUrlOrPath) addBase(v, true, `从配置键名 ${name} 检测到baseURL`);
      return;
    }

    // 2. 环境变量名（VUE_APP_*, VITE_*, REACT_APP_* 等）-> 可信
    if (ENV_VAR_PATTERN.test(name)) {
      if (isUrlOrPath) addBase(v, true, `从环境变量 ${name} 检测到baseURL`);
      return;
    }

    // 3. 全局变量名（api_url, config.api 等）-> 可信
    if (GLOBAL_VAR_PATTERN.test(name)) {
      if (isUrlOrPath) addBase(v, true, `从全局变量 ${name} 检测到baseURL`);
      return;
    }

    // 4. proxy target 配置键名 -> 不可信（是代理上游，未必是前端实际请求域名）
    if (PROXY_TARGET_KEYS.test(name)) {
      if (/^(https?:)?\/\/[^\/]+/i.test(v)) addBase(v, false, `从proxy配置键名 ${name} 检测到baseURL`);
      return;
    }

    // 5. 完整的跨域URL，且 host 的某一整段是API关键词 -> 不可信
    if (FULL_URL_PATTERN.test(v) && /^https?:\/\//i.test(v)) {
      const h = (v.match(/^https?:\/\/([^\/]+)/i) || [])[1] || '';
      if (h && hostLooksApi(h)) addBase(v, false, '从跨域URL检测到baseURL');
    }

    // 6. WebSocket URL -> 不可信
    if (WS_URL_PATTERN.test(v)) addBase(v, false, '检测到WebSocket URL');
  };

  // 收集chunk URL函数的源码(已去除publicPath引用)和其内部对象字面量的key(即chunk id)
  const collectChunkFn = (path) => {
    const node = path.node;
    if (node.end - node.start > 20000 || !isSafeFn(path)) return;
    const patches = [];
    const ids = new Set();
    path.traverse({
      MemberExpression(p) {
        const n = p.node;
        if (!n.computed && n.property && n.property.name === 'p') patches.push([n.start, n.end]);
      },
      ObjectExpression(p) {
        for (const prop of p.node.properties) {
          const k = keyName(prop.key);
          if (k !== null) ids.add(k);
        }
      }
    });
    let src = code.slice(node.start, node.end);
    patches.sort((a, b) => b[0] - a[0]);
    for (const [s, e] of patches) {
      src = src.slice(0, s - node.start) + '""' + src.slice(e - node.start);
    }
    chunkFns.push({ src, ids });
  };

  // 记录 url -> method；已有非GET结果时不被后来的GET覆盖
  const setMethod = (url, method) => {
    if (!url || !method) return;
    const m = String(method).toUpperCase();
    if (!HTTP_METHODS.includes(m.toLowerCase())) return;
    if (!apiMethods[url] || (apiMethods[url] === 'GET' && m !== 'GET')) apiMethods[url] = m;
  };

  // 从对象字面量中提取键名列表
  const extractObjectKeys = (node) => {
    if (!node || node.type !== 'ObjectExpression') return [];
    const keys = [];
    for (const prop of node.properties) {
      if (prop.type === 'ObjectProperty') {
        const k = keyName(prop.key);
        if (k) keys.push(k);
      }
    }
    return keys;
  };

  // 提取对象字面量的完整结构（字符串/数字/布尔直接取值，动态值标记为"<dynamic>"）
  const extractObjectStructure = (node) => {
    if (!node || node.type !== 'ObjectExpression') return null;
    const obj = {};
    for (const prop of node.properties) {
      if (prop.type !== 'ObjectProperty') continue;
      const k = keyName(prop.key);
      if (!k) continue;
      const v = prop.value;
      if (v.type === 'StringLiteral') obj[k] = v.value;
      else if (v.type === 'NumericLiteral') obj[k] = v.value;
      else if (v.type === 'BooleanLiteral') obj[k] = v.value;
      else if (v.type === 'NullLiteral') obj[k] = null;
      else if (v.type === 'ArrayExpression') obj[k] = [];
      else if (v.type === 'ObjectExpression') obj[k] = {};
      else obj[k] = '<dynamic>';
    }
    return obj;
  };

  // 记录请求体的body信息
  const recordBody = (url, bodyNode) => {
    if (!url || !bodyNode) return;
    const keys = extractObjectKeys(bodyNode);
    const structure = extractObjectStructure(bodyNode);
    if (keys.length > 0) {
      apiBodies[url] = { keys, sample: structure };
    } else if (bodyNode.type === 'Identifier') {
      // 变量引用，记录变量名但无法提取结构
      apiBodies[url] = { keys: [], varName: bodyNode.name };
    } else if (bodyNode.type === 'CallExpression') {
      // 如 JSON.stringify(obj)，尝试提取内部对象
      if (bodyNode.callee.type === 'MemberExpression' &&
          bodyNode.callee.property.name === 'stringify' &&
          bodyNode.arguments[0]) {
        const inner = bodyNode.arguments[0];
        const innerKeys = extractObjectKeys(inner);
        if (innerKeys.length > 0) {
          apiBodies[url] = { keys: innerKeys, sample: extractObjectStructure(inner) };
        }
      }
    }
  };

  // 从对象参数中取 {url, method|type}；url 支持拼接表达式静态求值
  const fromOptions = (obj, defMethod, scope) => {
    let url = null;
    let method = null;
    for (const prop of obj.properties) {
      if (prop.type !== 'ObjectProperty') continue;
      const k = keyName(prop.key);
      if (k === 'url') url = staticEval(prop.value, scope);
      else if (k === 'method' || k === 'type') method = litStr(prop.value);
    }
    return { url, method: method || defMethod };
  };

  // 首参为标识符时，回溯其词法绑定，解析成对象字面量（如 const cfg={url:"/x"}; axios(cfg)）
  const resolveObjectArg = (node, scope) => {
    if (!node) return null;
    if (node.type === 'ObjectExpression') return node;
    if (node.type === 'Identifier' && scope && typeof scope.getBinding === 'function') {
      const b = scope.getBinding(node.name);
      if (b && b.path && b.path.node && b.path.node.type === 'VariableDeclarator') {
        const dp = b.path.node;
        if (EVAL_GUARD.has(dp)) return null;
        EVAL_GUARD.add(dp);
        try {
          return resolveObjectArg(dp.init, b.path.scope);
        } finally {
          EVAL_GUARD.delete(dp);
        }
      }
    }
    return null;
  };
  // 识别 fetch / axios / $.ajax / xhr.open / 其他 request({url,method}) 调用
  const recordHttpCall = (callee, args, scope) => {
    const a0 = args[0];
    const a1 = args[1];
    if (callee.type === 'Identifier' && callee.name === 'fetch') {
      const u = staticEval(a0, scope);
      if (u === null) return;
      let m = 'GET';
      if (a1 && a1.type === 'ObjectExpression') {
        m = fromOptions(a1, 'GET', scope).method;
        // 提取 fetch 的 body 参数
        for (const prop of a1.properties) {
          if (prop.type === 'ObjectProperty') {
            const k = keyName(prop.key);
            if (k === 'body') {
              recordBody(u, prop.value);
            }
          }
        }
      }
      setMethod(u, m);
      return;
    }
    // 直接以URL为首参的客户端函数：axios(url) / ky(url) / got(url) / superagent(url) / request(url, opts) / ofetch(url)
    if (callee.type === 'Identifier' && BARE_CLIENT_FNS.has(callee.name)) {
      // axios(cfgVar) / client(cfgVar)：首参为对象变量时回溯其字面量配置
      const cfgObj = resolveObjectArg(a0, scope);
      if (cfgObj) {
        const { url, method } = fromOptions(cfgObj, null, scope);
        if (url) {
          setMethod(url, method || 'GET');
          for (const prop of cfgObj.properties) {
            if (prop.type === 'ObjectProperty') {
              const k = keyName(prop.key);
              if (k === 'body' || k === 'data') recordBody(url, prop.value);
            }
          }
        }
        return;
      }
      const u = staticEval(a0, scope);
      if (u !== null && u !== '') {
        let m = 'GET';
        if (a1 && a1.type === 'ObjectExpression') {
          m = fromOptions(a1, 'GET', scope).method;
          for (const prop of a1.properties) {
            if (prop.type === 'ObjectProperty') {
              const k = keyName(prop.key);
              if (k === 'body' || k === 'data') recordBody(u, prop.value);
            }
          }
        }
        setMethod(u, m);
      }
      return;
    }
    if (callee.type === 'MemberExpression' && !callee.computed && callee.property) {
      const name = callee.property.name;
      // xhr.open("POST", url)
      if (name === 'open' && args.length >= 2) {
        const m = litStr(a0);
        const u = staticEval(a1, scope);
        if (m && u !== null) setMethod(u, m);
        return;
      }
      // axios.post(url) / http.get(url) / this.$http.delete(url) 等
      if (HTTP_METHODS.includes(name) && a0) {
        const u = staticEval(a0, scope);
        if (u !== null && (u.startsWith('/') || /^(https?:)?\/\//.test(u) || /\//.test(u))) {
          setMethod(u, name);
          // POST/PUT/PATCH 的第二个参数是 body
          if (['post', 'put', 'patch'].includes(name.toLowerCase()) && a1) {
            recordBody(u, a1);
          }
          return;
        }
      }
      // 首参即URL的成员调用：navigator.sendBeacon(url, data) / $.request(url, opts) / client.fetch(url) 等
      if (URL_FIRST_MEMBER_FNS.has(name) || name === 'sendBeacon') {
        const u = staticEval(a0, scope);
        if (u !== null && u !== '' && (u.startsWith('/') || /^(https?:)?\/\//.test(u) || /\//.test(u))) {
          setMethod(u, 'GET');  // 后续如有 options.method 会由 config 分支覆盖
        }
      }
      // axios(configVar) / client(configVar)：首参为标识符，回溯到对象字面量再取 url/method
      const resolved = resolveObjectArg(a0, scope);
      if (resolved) {
        const { url, method } = fromOptions(resolved, null, scope);
        if (url) {
          setMethod(url, method || 'GET');
          for (const prop of resolved.properties) {
            if (prop.type === 'ObjectProperty') {
              const k = keyName(prop.key);
              if (k === 'data' || k === 'body') recordBody(url, prop.value);
            }
          }
        }
        return;
      }
    }
    // axios({url, method}) / $.ajax({url, type}) / request({url, method})
    if (a0 && a0.type === 'ObjectExpression') {
      const { url, method } = fromOptions(a0, null, scope);
      if (url) {
        setMethod(url, method || 'GET');
        // 提取 data 或 body 属性
        for (const prop of a0.properties) {
          if (prop.type === 'ObjectProperty') {
            const k = keyName(prop.key);
            if (k === 'data' || k === 'body') {
              recordBody(url, prop.value);
            }
          }
        }
      }
    }
  };

  const visitors = {
    StringLiteral(path) {
      const v = path.node.value;
      if (v) {
        strings.add(v);
        // 自动检测代码中出现的 API 域名字符串（过滤CDN域名）
        if (API_DOMAIN_PATTERN.test(v)) addHeuristicBase(v, '检测到API域名');
        if (WS_URL_PATTERN.test(v)) addHeuristicBase(v, '检测到WebSocket URL');
      }
    },
    TemplateLiteral(path) {
      // 仅提取无插值的静态模板；含表达式的拼接属运行时值，静态无法求值，交给动态抓包
      if (path.node.expressions.length === 0) {
        const v = path.node.quasis.map((q) => (q.value && q.value.cooked) || '').join('');
        if (v) {
          strings.add(v);
          // 自动检测模板字符串中的 API 域名（过滤CDN域名）
          if (API_DOMAIN_PATTERN.test(v)) addHeuristicBase(v, '检测到API域名');
          if (WS_URL_PATTERN.test(v)) addHeuristicBase(v, '检测到WebSocket URL');
        }
      }
    },
    VariableDeclarator(path) {
      const { id, init } = path.node;
      if (id && id.type === 'Identifier') {
        // 压缩代码里常见 et=()=>{...} 的裸赋值；先登记，便于后续 tt=et() 还原
        if (init && (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression')) {
          if (!fnAssigns.has(id.name)) fnAssigns.set(id.name, { node: init, scope: path.scope });
        }
        recordBase(id.name, init, path.scope);
        // 检测 SSR 框架注入的全局变量（如：const config = __NUXT__.config）
        if (init && init.type === 'MemberExpression') {
          let obj = init.object;
          // 遍历成员表达式链，查找 SSR 变量
          while (obj) {
            if (obj.type === 'Identifier' && SSR_VARS.includes(obj.name)) {
              // 提取属性路径作为配置键名
              const propPath = [];
              let curr = init;
              while (curr.type === 'MemberExpression' && curr.property) {
                if (curr.property.type === 'Identifier') {
                  propPath.unshift(curr.property.name);
                }
                curr = curr.object;
              }
              const configKey = propPath.join('.');
              // 如果是从 SSR 变量提取的配置，尝试记录
              const v = litStr(init);
              if (v && /^(https?:)?\/\/[^\/]+/i.test(v)) {
                addHeuristicBase(v, `从SSR变量 ${obj.name}.${configKey} 检测到baseURL`);
              }
              break;
            }
            obj = obj.object;
          }
        }
      }
    },
    AssignmentExpression(path) {
      const { left, right } = path.node;
      if (left.type === 'Identifier') {
        // 压缩产物常见 et=()=>{...} 裸赋值（无 var/let），登记以便 tt=et() 还原
        if (right.type === 'ArrowFunctionExpression' || right.type === 'FunctionExpression') {
          if (!fnAssigns.has(left.name)) fnAssigns.set(left.name, { node: right, scope: path.scope });
        }
        recordBase(left.name, right, path.scope);
      }
      else if (left.type === 'MemberExpression' && !left.computed && left.property) {
        // 运行时常量池：POOL.url = "/x"; 记录 obj.prop -> 右值，供 staticEval 还原 POOL.url
        if (left.object.type === 'Identifier' && left.property.type === 'Identifier') {
          memberAssigns.set(left.object.name + "." + left.property.name, right);
        }
        recordBase(left.property.name, right, path.scope);
        // 检测 window.xxx = "https://api.xxx.com" 形式的全局变量赋值
        if (left.object.type === 'Identifier' && left.object.name === 'window' && left.property.type === 'Identifier') {
          const v = litStr(right);
          if (v && /^(https?:)?\/\/[^\/]+/i.test(v)) addHeuristicBase(v, `从window全局变量 ${left.property.name} 检测到baseURL`);
        }
      }
      if (left.type !== 'MemberExpression' || left.computed || !left.property) return;
      // webpack5: __webpack_require__.u = e => "..."
      if (left.property.name === 'u' &&
          (right.type === 'FunctionExpression' || right.type === 'ArrowFunctionExpression')) {
        collectChunkFn(path.get('right'));
      }
      // webpack publicPath
      if (left.property.name === 'p' && right.type === 'StringLiteral') {
        publicPaths.add(right.value);
      }
    },
    Function(path) {
      // webpack4: function jsonpScriptSrc(e){ return __webpack_require__.p + "..." + ... + ".js" }
      const n = path.node;
      if (n.end - n.start > 3000) return;
      const s = code.slice(n.start, n.end);
      if (/\.p\s*\+/.test(s) && /\.js["']/.test(s)) collectChunkFn(path);
    },
    // 检测数组元素中的 API URL（如：urls = ["https://api.xxx.com"]）
    ArrayExpression(path) {
      const { elements } = path.node;
      for (const elem of elements) {
        if (elem && elem.type === 'StringLiteral') {
          const v = elem.value;
          if (API_DOMAIN_PATTERN.test(v)) addHeuristicBase(v, '从数组元素检测到API域名');
          if (WS_URL_PATTERN.test(v)) addHeuristicBase(v, '从数组元素检测到WebSocket URL');
        }
      }
    },
    // 检测函数参数默认值中的 API URL（如：function init(apiUrl = "https://api.xxx.com")）
    AssignmentPattern(path) {
      const { left, right } = path.node;
      if (left.type === 'Identifier') {
        const paramName = left.name;
        // 检查参数名是否匹配 baseURL 相关键名
        if (BASE_KEY.test(paramName) || ENV_VAR_PATTERN.test(paramName) || GLOBAL_VAR_PATTERN.test(paramName)) {
          const v = litStr(right);
          if (v && /^(https?:)?\/\/[^\/]+/i.test(v)) addHeuristicBase(v, `从函数参数默认值 ${paramName} 检测到baseURL`);
          if (v && WS_URL_PATTERN.test(v)) addHeuristicBase(v, `从函数参数默认值 ${paramName} 检测到WebSocket URL`);
        }
      }
    },
    // 检测对象属性中的 API URL（如：config = { apiUrl: "https://api.xxx.com" }）
    ObjectProperty(path) {
      recordBase(keyName(path.node.key), path.node.value, path.scope);
      // 收集前端路由路径：Vue Router 路由对象的 path/redirect 字段（非后端接口）
      const k = keyName(path.node.key);
      if ((k === 'path' || k === 'redirect') && path.node.value &&
          (path.node.value.type === 'StringLiteral' ||
           (path.node.value.type === 'TemplateLiteral' && path.node.value.expressions.length === 0))) {
        const v = litStr(path.node.value);
        if (v && v.startsWith('/')) routePaths.add(v);
      }
    },
    // 检测 process.env.* / import.meta.env.* 环境变量（如：VUE_APP_API_URL、VITE_BASE_URL）
    // 注意：这些值通常在构建时被替换，但有时会保留为字符串字面量
    MemberExpression(path) {
      const { object, property } = path.node;
      // 检测 process.env.VUE_APP_XXX 或 process.env.VITE_XXX 等
      const isProcessEnv = object.type === 'MemberExpression' && 
          object.object.type === 'Identifier' && 
          object.object.name === 'process' &&
          object.property.type === 'Identifier' &&
          object.property.name === 'env' &&
          property.type === 'Identifier';
      // 检测 import.meta.env.VITE_XXX（Vite）
      const isImportMetaEnvObj = object.type === 'MemberExpression' &&
          object.property && object.property.name === 'env' &&
          object.object && (object.object.type === 'MetaProperty' ||
            (object.object.type === 'MemberExpression' && object.object.property &&
             object.object.property.name === 'meta')) &&
          property.type === 'Identifier';
      if (isProcessEnv || isImportMetaEnvObj) {
        const envName = property.name;
        // 检查变量名是否匹配环境变量模式
        if (ENV_VAR_PATTERN.test(envName)) {
          // 如果父节点是赋值语句，尝试提取值
          const parent = path.parent;
          if (parent && parent.type === 'VariableDeclarator' && parent.init) {
            const v = litStr(parent.init) || staticEval(parent.init, path.scope);
            if (v && /^(https?:)?\/\/[^\/]+/i.test(v)) addHeuristicBase(v, `从${isImportMetaEnvObj ? 'import.meta.env' : 'process.env'}.${envName} 检测到baseURL`);
          }
        }
      }
    },
    // 检测逻辑或表达式中的 API URL（如：config.baseURL || 'https://api.xxx.com'）
    LogicalExpression(path) {
      const { left, right } = path.node;
      if (path.node.operator === '||') {
        if (right.type === 'StringLiteral' && API_DOMAIN_PATTERN.test(right.value)) addHeuristicBase(right.value, '从逻辑或表达式检测到baseURL');
        if (left.type === 'StringLiteral' && API_DOMAIN_PATTERN.test(left.value)) addHeuristicBase(left.value, '从逻辑或表达式检测到baseURL');
      }
    },
    // 检测三元表达式中的 API URL（如：env === 'production' ? prodUrl : devUrl）
    ConditionalExpression(path) {
      const { consequent, alternate } = path.node;
      if (consequent.type === 'StringLiteral' && API_DOMAIN_PATTERN.test(consequent.value)) addHeuristicBase(consequent.value, '从三元表达式检测到baseURL');
      if (alternate.type === 'StringLiteral' && API_DOMAIN_PATTERN.test(alternate.value)) addHeuristicBase(alternate.value, '从三元表达式检测到baseURL');
    },
    CallExpression(path) {
      const { callee, arguments: args } = path.node;
      if (callee.type === 'Import') {
        if (args[0] && args[0].type === 'StringLiteral') dynamicImports.add(args[0].value);
        return;
      }
      recordHttpCall(callee, args, path.scope);
      if (callee.type === 'Identifier' && callee.name === 'eval' && args[0] &&
          args[0].type === 'StringLiteral' && evalCodes.length < 5000) {
        evalCodes.push(args[0].value);
      }
      // __webpack_require__.e(chunkId)
      if (callee.type === 'MemberExpression' && !callee.computed && callee.property.name === 'e' &&
          args[0] && (args[0].type === 'NumericLiteral' || args[0].type === 'StringLiteral')) {
        eIds.add(String(args[0].value));
      }
      // AMD: define([..]) / require([..]) / requirejs([..])
      if (callee.type === 'Identifier' && ['define', 'require', 'requirejs'].includes(callee.name)) {
        const arr = args.find((a) => a.type === 'ArrayExpression');
        if (arr) for (const el of arr.elements) {
          if (el && el.type === 'StringLiteral') amdDeps.add(el.value);
        }
      }
      // require.config({baseUrl, paths}) / requirejs.config(...)
      if (callee.type === 'MemberExpression' && callee.property.name === 'config' &&
          callee.object.type === 'Identifier' && ['require', 'requirejs'].includes(callee.object.name) &&
          args[0] && args[0].type === 'ObjectExpression') {
        for (const prop of args[0].properties) {
          const k = keyName(prop.key);
          if (k === 'baseUrl' && prop.value && prop.value.type === 'StringLiteral') amdBaseUrl = prop.value.value;
          if (k === 'paths' && prop.value && prop.value.type === 'ObjectExpression') {
            for (const pp of prop.value.properties) {
              const pk = keyName(pp.key);
              if (pk && pp.value && pp.value.type === 'StringLiteral') amdPaths[pk] = pp.value.value;
            }
          }
        }
      }
    },
    // new WebSocket(url) / new EventSource(url) / new URL(path, base)
    NewExpression(path) {
      const { callee, arguments: args } = path.node;
      if (callee.type !== 'Identifier') return;
      const u = staticEval(args && args[0], path.scope);
      if (u === null || u === '') return;
      if (callee.name === 'WebSocket' || callee.name === 'EventSource') {
        // 只有带host的绝对地址才作为base候选；相对路径（如 /api/sse/stream）交给普通接口提取
        if (/^(?:https?:)?\/\/[^\/]+/i.test(u)) addHeuristicBase(u, `检测到${callee.name} URL`);
        else if (u.startsWith('/')) setMethod(u, 'GET');
      } else if (callee.name === 'URL' && u.startsWith('/')) {
        setMethod(u, 'GET');
      }
    }
  };

  traverse(ast, visitors);
  // 递归解析 eval("...") 内的子源码（webpack devtool=eval 模式，模块源码被包在字符串里）
  for (let i = 0; i < evalCodes.length && i < 5000; i++) {
    if (evalCodes[i].length > 2000000) continue;
    try {
      code = evalCodes[i];
      traverse(parseAst(code), visitors);
    } catch (e) { /* 子源码解析失败则忽略 */ }
  }
  code = rootCode;

  return {
    strings: Array.from(strings),
    dynamicImports: Array.from(dynamicImports),
    chunkPaths: evalChunkFns(chunkFns, eIds),
    publicPaths: Array.from(publicPaths),
    amdDeps: Array.from(amdDeps),
    amdBaseUrl,
    amdPaths,
    apiMethods,
    apiBodies,
    baseUrls: Array.from(baseUrls),
    trustedBaseUrls: Array.from(trustedBaseUrls),
    routePaths: Array.from(routePaths)
  };
}

function run(code) {
  let astOk = true;
  let r = { strings: [], dynamicImports: [], chunkPaths: [], publicPaths: [], amdDeps: [], amdBaseUrl: null, amdPaths: {}, apiMethods: {}, apiBodies: {}, baseUrls: [] };
  try {
    r = extractViaAst(code);
  } catch (e) {
    astOk = false;
    console.error('AST parse failed, fallback to regex: ' + e.message);
  }
  // 兜底条件：AST解析失败，或AST未提取到任何字符串
  let regexStrings = [];
  if (!astOk || r.strings.length === 0) regexStrings = regexExtract(code);

  process.stdout.write(JSON.stringify({
    ok: true,
    ast_ok: astOk,
    ast_strings: r.strings,
    dynamic_imports: r.dynamicImports,
    chunk_paths: r.chunkPaths,
    public_paths: r.publicPaths,
    amd_deps: r.amdDeps,
    amd_base_url: r.amdBaseUrl,
    amd_paths: r.amdPaths,
    api_methods: r.apiMethods,
    api_bodies: r.apiBodies,
    base_urls: r.baseUrls,
    trusted_base_urls: r.trustedBaseUrls || [],
    route_paths: r.routePaths || [],
    regex_strings: regexStrings
  }));
}

const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', () => {
  try {
    run(Buffer.concat(chunks).toString('utf8'));
  } catch (e) {
    process.stdout.write(JSON.stringify({ ok: false, error: String(e && e.message || e) }));
  }
});
