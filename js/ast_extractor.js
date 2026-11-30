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

// 接口基地址相关的键名/变量名
const BASE_KEY = /^(base[_-]?(url|api|path|uri)|api[_-]?(base|url|host|root|prefix|path|domain|server)|vue_app_\w*(api|url|host|server)\w*|server[_-]?(url|host|api)|request[_-]?(url|base)|domain[_-]?url)$/i;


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

  // 记录疑似“接口基地址”的配置：baseURL / baseUrl / VUE_APP_BASE_API / apiUrl 等键或变量名对应的字符串字面量
  const recordBase = (name, valNode) => {
    if (!name || !BASE_KEY.test(name)) return;
    const v = litStr(valNode);
    if (!v || v.length > 300 || /[\s<>"'`]/.test(v)) return;
    if (/^(https?:)?\/\/[^\/]+/i.test(v) || /^\/[A-Za-z0-9_\-.\/]+$/.test(v) && v !== '/') baseUrls.add(v);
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

  // 从对象参数中取 {url, method|type}
  const fromOptions = (obj, defMethod) => {
    let url = null;
    let method = null;
    for (const prop of obj.properties) {
      if (prop.type !== 'ObjectProperty') continue;
      const k = keyName(prop.key);
      if (k === 'url') url = litStr(prop.value);
      else if (k === 'method' || k === 'type') method = litStr(prop.value);
    }
    return { url, method: method || defMethod };
  };
  // 识别 fetch / axios / $.ajax / xhr.open / 其他 request({url,method}) 调用
  const recordHttpCall = (callee, args) => {
    const a0 = args[0];
    const a1 = args[1];
    if (callee.type === 'Identifier' && callee.name === 'fetch') {
      const u = litStr(a0);
      if (u === null) return;
      let m = 'GET';
      if (a1 && a1.type === 'ObjectExpression') {
        m = fromOptions(a1, 'GET').method;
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
    if (callee.type === 'MemberExpression' && !callee.computed && callee.property) {
      const name = callee.property.name;
      // xhr.open("POST", url)
      if (name === 'open' && args.length >= 2) {
        const m = litStr(a0);
        const u = litStr(a1);
        if (m && u !== null) setMethod(u, m);
        return;
      }
      // axios.post(url) / http.get(url) / this.$http.delete(url) 等
      if (HTTP_METHODS.includes(name) && a0) {
        const u = litStr(a0);
        if (u !== null && (u.startsWith('/') || /^(https?:)?\/\//.test(u) || /\//.test(u))) {
          setMethod(u, name);
          // POST/PUT/PATCH 的第二个参数是 body
          if (['post', 'put', 'patch'].includes(name.toLowerCase()) && a1) {
            recordBody(u, a1);
          }
          return;
        }
      }
    }
    // axios({url, method}) / $.ajax({url, type}) / request({url, method})
    if (a0 && a0.type === 'ObjectExpression') {
      const { url, method } = fromOptions(a0, null);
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
      if (path.node.value) strings.add(path.node.value);
    },
    TemplateLiteral(path) {
      // 仅提取无插值的静态模板；含表达式的拼接属运行时值，静态无法求值，交给动态抓包
      if (path.node.expressions.length === 0) {
        const v = path.node.quasis.map((q) => (q.value && q.value.cooked) || '').join('');
        if (v) strings.add(v);
      }
    },
    ObjectProperty(path) {
      recordBase(keyName(path.node.key), path.node.value);
    },
    VariableDeclarator(path) {
      const { id, init } = path.node;
      if (id && id.type === 'Identifier') recordBase(id.name, init);
    },
    AssignmentExpression(path) {
      const { left, right } = path.node;
      if (left.type === 'Identifier') recordBase(left.name, right);
      else if (left.type === 'MemberExpression' && !left.computed && left.property) recordBase(left.property.name, right);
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
    CallExpression(path) {
      const { callee, arguments: args } = path.node;
      if (callee.type === 'Import') {
        if (args[0] && args[0].type === 'StringLiteral') dynamicImports.add(args[0].value);
        return;
      }
      recordHttpCall(callee, args);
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
    baseUrls: Array.from(baseUrls)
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
