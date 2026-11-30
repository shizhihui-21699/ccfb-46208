"""基于 AST 的静态扫描器。

设计目标（对应题目里的三个难点）：
1. 别名/变体导入：完整维护 import 别名表（import x.y as z、from x import y as z），
   所有判定都走"解析后的真实模块/对象名"，而不是字符串硬匹配。
2. 数据流：对 verify / cert_reqs 这类参数做模块级+函数级的简单常量传播，
   识别 `flag = False` 后 `verify=flag`、字典解包 `**opts`、属性赋值 `s.verify = False`。
3. 误报控制：识别内部根证书的合法写法（verify="/path/ca.pem"、load_verify_locations、
   certifi.where()、CERT_REQUIRED），与关闭校验严格区分。
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

from . import catalog as C


@dataclass
class Finding:
    rule_id: str
    severity: str
    path: str
    lineno: int
    col: int
    snippet: str
    message: str
    confidence: str = "high"          # high / medium / low
    alias_chain: str = ""             # 解析出来的调用链，便于人工复核
    suggestion: str = ""


@dataclass
class _Scope:
    """函数/模块级变量表，存 AST 节点（用于回溯常量）。"""
    vars: dict = field(default_factory=dict)
    # 变量类型推断：name -> 解析出的构造器全限定名（如 s -> requests.Session）
    types: dict = field(default_factory=dict)
    # 对象属性的污点：name -> set(attr)，值节点也保留
    attrs: dict = field(default_factory=dict)


class StaticScanner(ast.NodeVisitor):
    def __init__(self, path: str, source: str):
        self.path = path
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        # 已报过 (rule, node) 的集合，避免同一条 verify=False 被家族规则和兜底规则重复报
        self._emitted_nodes: set = set()
        # import 别名：绑定名 -> 真实模块前缀（import a.b.c as x -> {"x": "a.b.c"}）
        self.mod_alias: dict[str, str] = {}
        # from 导入：绑定名 -> (模块, 原始名)
        self.from_alias: dict[str, tuple[str, str]] = {}
        # 作用域栈
        self.scopes: list[_Scope] = [_Scope()]

    # ------------------------------------------------------------------ utils
    def _emit(self, rule_id, severity, node, message, confidence="high",
              chain="", suggestion=""):
        dedupe_key = (rule_id, id(node))
        if dedupe_key in self._emitted_nodes:
            return
        self._emitted_nodes.add(dedupe_key)
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        snippet = self.lines[lineno - 1].strip() if 0 < lineno <= len(self.lines) else ""
        self.findings.append(Finding(
            rule_id=rule_id, severity=severity, path=self.path,
            lineno=lineno, col=col, snippet=snippet, message=message,
            confidence=confidence, alias_chain=chain, suggestion=suggestion,
        ))

    def _snippet_of(self, node):
        lineno = getattr(node, "lineno", 1)
        return self.lines[lineno - 1].strip() if 0 < lineno <= len(self.lines) else ""

    # ---------------------------------------------------------- import 解析
    def visit_Import(self, node):  # noqa: N802
        for alias in node.names:
            bind = alias.asname or alias.name.split(".")[0]
            # import a.b.c  -> 绑定 a；import a.b.c as x -> 绑定 x 指向 a.b.c
            self.mod_alias[bind] = alias.name if alias.asname else alias.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node):  # noqa: N802
        module = node.module or ""
        # 相对导入无法静态确定包，按模块名尾部匹配，仍可覆盖 from . import ssl 这类少见写法
        for alias in node.names:
            bind = alias.asname or alias.name
            if alias.name == "*":
                continue
            self.from_alias[bind] = (module, alias.name)
        self.generic_visit(node)

    def _resolve_attr_chain(self, node):
        """把一个表达式解析成 (模块或对象根名, 属性链)。

        例：u3.PoolManager -> ("urllib3", ["PoolManager"]) （经别名还原）
            s.verify      -> ("s", ["verify"])
        返回 None 表示无法解析成简单名字链。
        """
        chain = []
        cur = node
        while isinstance(cur, ast.Attribute):
            chain.append(cur.attr)
            cur = cur.value
        if not isinstance(cur, ast.Name):
            return None
        chain.reverse()
        return cur.id, chain

    def _resolve_module_of(self, root: str, chain: list[str]):
        """给定根名与属性链，推断它最终落到的真实模块名 + 末端符号名。

        返回 (full_module_or_None, terminal_name)。
        """
        # 0) 局部变量类型推断（c = pycurl.Curl() 后 c.setopt(...) 仍能认出 pycurl）
        inferred = None
        for scope in reversed(self.scopes):
            if root in scope.types:
                inferred = scope.types[root]
                break
        if inferred is not None:
            full = ".".join([inferred] + chain)
            return full, full
        # 1) import 模块别名
        if root in self.mod_alias:
            base = self.mod_alias[root]
            full = ".".join([base] + chain)
            return full, full
        # 2) from ... import 符号
        if root in self.from_alias:
            module, orig = self.from_alias[root]
            full = ".".join([module, orig] + chain) if module else ".".join([orig] + chain)
            return full, full
        # 3) 局部变量（可能是 Session() 之类的对象）——无法知道模块，返回根名
        return None, ".".join([root] + chain)

    def _call_target(self, node):
        """解析 Call 节点的调用目标，返回 (full_dotted, root, chain) 或 None。"""
        func = node.func
        if isinstance(func, ast.Attribute):
            parsed = self._resolve_attr_chain(func)
            if not parsed:
                return None
            root, chain = parsed
            full, _ = self._resolve_module_of(root, chain)
            return full, root, chain
        if isinstance(func, ast.Name):
            if func.id in self.from_alias:
                module, orig = self.from_alias[func.id]
                full = f"{module}.{orig}" if module else orig
                return full, func.id, [orig]
            if func.id in self.mod_alias:
                return self.mod_alias[func.id], func.id, []
            return func.id, func.id, []
        return None

    # ------------------------------------------------------ 常量/取值判定
    def _lookup_name(self, name):
        """沿作用域栈找变量的定义节点。"""
        for scope in reversed(self.scopes):
            if name in scope.vars:
                return scope.vars[name]
        return None

    def _is_falsy_literal(self, node):
        """节点是否求值为假（False / 0 / 空字符串/空容器），含一层变量回溯。"""
        if node is None:
            return False
        if isinstance(node, ast.Constant):
            return not bool(node.value)
        if isinstance(node, ast.Name):
            target = self._lookup_name(node.id)
            if target is not None and target is not node:
                return self._is_falsy_literal(target)
            return False
        if isinstance(node, (ast.List, ast.Tuple, ast.Dict, ast.Set)):
            return not getattr(node, "elts", getattr(node, "keys", lambda: [])())
        return False

    def _is_cert_none(self, node):
        """是否为 ssl.CERT_NONE（含别名、字符串写法 "CERT_NONE"/"NONE"）。"""
        if isinstance(node, ast.Attribute) and node.attr == "CERT_NONE":
            parsed = self._resolve_attr_chain(node)
            if parsed:
                root, chain = parsed
                # 根名经别名还原后的模块（chain 去掉末端 CERT_NONE 后可能仍含属性，
                # 但只要根绑定指向 ssl 即可）
                if root in self.mod_alias and self.mod_alias[root] == "ssl":
                    return True
                if root in self.from_alias and self.from_alias[root][0].endswith("ssl"):
                    return True
                # 形如 xxx.ssl.CERT_NONE 的深层属性链
                full, _ = self._resolve_module_of(root, chain[:-1])
                if full and full.rstrip(".").endswith("ssl"):
                    return True
        if isinstance(node, ast.Name) and node.id == "CERT_NONE":
            if node.id in self.from_alias and self.from_alias[node.id][0].endswith("ssl"):
                return True
            if "CERT_NONE" not in self.from_alias:
                # 未导入却使用，保守不报（可能是别的枚举）
                return False
            return True
        # urllib3 允许字符串形式：cert_reqs="CERT_NONE" / "NONE"
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and node.value in ("CERT_NONE", "NONE"):
            return True
        if isinstance(node, ast.Name):
            target = self._lookup_name(node.id)
            if target is not None and target is not node:
                return self._is_cert_none(target)
        return False

    def _is_cert_required(self, node):
        if isinstance(node, ast.Attribute) and node.attr == "CERT_REQUIRED":
            return True
        if isinstance(node, ast.Name) and node.id == "CERT_REQUIRED":
            return True
        return False

    def _is_ca_path_value(self, node):
        """节点是否是"合法 CA 路径"取值：非空字符串、certifi.where()、变量回溯到这些。"""
        if node is None:
            return False
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value:
            return True
        if isinstance(node, ast.Name):
            target = self._lookup_name(node.id)
            if target is not None and target is not node:
                return self._is_ca_path_value(target)
            return False
        # certifi.where() / 任何 .where() 调用
        if isinstance(node, ast.Call):
            target = self._call_target(node)
            if target and target[2] and target[2][-1] == "where":
                return True
        # 字符串拼接路径（"/etc" + "/ca.pem"）保守视为路径
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return True
        return False

    def _kwargs_of(self, node):
        """收集显式关键字参数 + **dict 解包里的键值。"""
        explicit = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        stars = [kw.value for kw in node.keywords if kw.arg is None]
        dict_literals = []
        for s in stars:
            resolved = s
            if isinstance(s, ast.Name):
                looked = self._lookup_name(s.id)
                if looked is not None:
                    resolved = looked
            if isinstance(resolved, ast.Dict):
                dict_literals.append(resolved)
        return explicit, dict_literals

    def _find_kw(self, node, names):
        """在显式 kwargs 和 **dict 字面量里找参数，返回 (value, source_node)。"""
        explicit, dicts = self._kwargs_of(node)
        for n in names:
            if n in explicit:
                return explicit[n], node
        for d in dicts:
            for k, v in zip(d.keys, d.values):
                if isinstance(k, ast.Constant) and k.value in names:
                    return v, d
        return None, None

    # ------------------------------------------------------ 作用域处理
    def _push_scope(self):
        self.scopes.append(_Scope())

    def _pop_scope(self):
        self.scopes.pop()

    def visit_FunctionDef(self, node):  # noqa: N802
        self._push_scope()
        # 默认参数注册进作用域
        for d in node.args.defaults + node.args.kw_defaults:
            if d is not None:
                self._record_assign_targets(d, d)
        for arg in node.args.args + node.args.kwonlyargs:
            self.scopes[-1].vars.setdefault(arg.arg, None)
        self.generic_visit(node)
        self._pop_scope()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):  # noqa: N802
        self._push_scope()
        self.generic_visit(node)
        self._pop_scope()

    def _record_assign_targets(self, value_node, target_node):
        """把赋值右边登记进作用域变量表。"""
        scope = self.scopes[-1]
        if isinstance(target_node, ast.Name):
            scope.vars[target_node.id] = value_node
        elif isinstance(target_node, (ast.Tuple, ast.List)):
            if isinstance(value_node, (ast.Tuple, ast.List)) and \
                    len(value_node.elts) == len(target_node.elts):
                for v, t in zip(value_node.elts, target_node.elts):
                    self._record_assign_targets(v, t)

    def visit_Assign(self, node):  # noqa: N802
        # 先访问右边，让嵌套调用也被检查
        self.visit(node.value)
        # 构造器类型推断：x = module.Class(...)
        if isinstance(node.value, ast.Call):
            ctarget = self._call_target(node.value)
            if ctarget and ctarget[0]:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.scopes[-1].types[t.id] = ctarget[0]
        for t in node.targets:
            self._record_assign_targets(node.value, t)
            self._check_attr_assignment(t, node.value)
            # 字典字面量登记
            if isinstance(t, ast.Name):
                self.scopes[-1].vars[t.id] = node.value

    def visit_AnnAssign(self, node):  # noqa: N802
        if node.value is not None:
            self.visit(node.value)
            if isinstance(node.target, ast.Name):
                self.scopes[-1].vars[node.target.id] = node.value
                self._check_attr_assignment(node.target, node.value)

    # ------------------------------------------------- 属性赋值 s.verify = ...
    def _check_attr_assignment(self, target, value):
        if not isinstance(target, ast.Attribute):
            return
        attr = target.attr
        parsed = self._resolve_attr_chain(target)
        if not parsed:
            return
        root, chain = parsed
        full, _ = self._resolve_module_of(root, chain[:-1])
        chain_str = f"{root}.{'.'.join(chain)}"

        if attr == "verify" and self._is_falsy_literal(value):
            self._emit("ST001", C.SEVERITY_HIGH, target,
                       f"对象属性 `{chain_str}` 被赋假值，等价于关闭 TLS 证书校验",
                       chain=chain_str,
                       suggestion="删除该赋值（默认 verify=True），或改为内部 CA bundle 路径字符串")
        elif attr == "check_hostname" and self._is_falsy_literal(value):
            self._emit("ST003", C.SEVERITY_HIGH, target,
                       f"`{chain_str} = False` 关闭了主机名校验",
                       chain=chain_str,
                       suggestion="保持 check_hostname=True，并通过 load_verify_locations 配置内部根证书")
        elif attr == "verify_mode" and self._is_cert_none(value):
            self._emit("ST002", C.SEVERITY_HIGH, target,
                       f"`{chain_str} = CERT_NONE` 关闭了证书校验",
                       chain=chain_str,
                       suggestion="改用 ssl.CERT_REQUIRED")
        elif attr in ("cert_reqs",) and self._is_cert_none(value):
            self._emit("ST002", C.SEVERITY_HIGH, target,
                       f"`{chain_str} = CERT_NONE` 关闭了证书校验",
                       chain=chain_str, suggestion="改用 ssl.CERT_REQUIRED")

    # ------------------------------------------------------------- 主入口
    def visit_Call(self, node):  # noqa: N802
        target = self._call_target(node)
        if target:
            full, root, chain = target
            self._check_call(node, full, root, chain)
        self.generic_visit(node)

    def visit_With(self, node):  # noqa: N802
        """with aiohttp.ClientSession() as s: —— 给 s 登记类型。"""
        for item in node.items:
            ctx = item.context_expr
            if isinstance(ctx, ast.Call) and item.optional_vars and \
                    isinstance(item.optional_vars, ast.Name):
                target = self._call_target(ctx)
                if target and target[0]:
                    self.scopes[-1].types[item.optional_vars.id] = target[0]
            self.visit(ctx)
            if item.optional_vars:
                self.visit(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    visit_AsyncWith = visit_With

    def _module_tail(self, full):
        return full or ""

    def _check_call(self, node, full, root, chain):
        full = full or ""
        terminal = chain[-1] if chain else full

        # 1) ssl._create_unverified_context()
        if full.endswith("ssl._create_unverified_context"):
            self._emit("ST010", C.SEVERITY_HIGH, node,
                       "调用 ssl._create_unverified_context()，返回不做证书/主机名校验的上下文",
                       chain=full,
                       suggestion="改用 ssl.create_default_context()，再用 load_verify_locations 加载内部根 CA")
            return

        # 2) load_verify_locations / create_default_context —— 合法 CA，不报
        if any(full.endswith(safe) for safe, _ in
               [(f"{m}.{a}", a) for m, a in C.SAFE_CA_API]):
            return

        # 3) 通用 verify= 家族（requests / httpx / 会话方法 / 构造器）
        self._check_verify_family(node, full, terminal)

        # 4) ssl.SSLContext(...) / urllib3 家族的 cert_reqs
        self._check_cert_reqs_family(node, full, terminal)

        # 5) aiohttp
        self._check_aiohttp(node, full, terminal)

        # 6) pycurl setopt
        self._check_pycurl(node, full, terminal)

        # 7) 告警压制
        self._check_warning_suppression(node, full, terminal)

        # 8) 子进程 curl -k / --insecure
        self._check_subprocess_curl(node, full, terminal)

        # 9) 兜底：任何调用上裸传 verify=False（未知库也提示人工确认）
        self._check_generic_verify_false(node)

    # ------------------------------------------------- verify= 家族
    def _check_verify_family(self, node, full, terminal):
        is_requests = full.startswith("requests") or ".requests" in full
        is_httpx = full.startswith("httpx")
        is_curl_cffi = full.startswith("curl_cffi") or "curl_cffi" in full
        # 会话对象方法：s.get/request/... 且 s 的推断类型来自 requests/httpx/curl_cffi
        root_type = self._inferred_root_type(node)
        is_session_method = (
            terminal in C.REQUESTS_LIKE_CALL_FUNCS
            and bool(root_type) and (
                "requests" in root_type or "httpx" in root_type
                or "curl_cffi" in root_type)
        )
        if not (is_requests or is_httpx or is_curl_cffi or is_session_method):
            return
        val, src = self._find_kw(node, ["verify"])
        if val is None:
            return
        if self._is_falsy_literal(val):
            self._emit("ST001", C.SEVERITY_HIGH, src or node,
                       f"`{full}(...)` 传入 verify={self._src(val)}，显式关闭证书校验",
                       chain=full,
                       suggestion="去掉 verify=False（默认校验）；内部服务用 verify='/path/internal-ca.pem'")
        elif self._is_ca_path_value(val):
            # 合法内部 CA —— 记录 info 级，默认不展示
            self._emit("ST090", C.SEVERITY_INFO, src or node,
                       f"verify 指向 CA bundle（合法内部根证书用法），已放行",
                       confidence="high", chain=full)

    def _check_generic_verify_false(self, node):
        # 已被上面家族覆盖的不再重复
        val, src = self._find_kw(node, ["verify"])
        if val is None:
            return
        target = self._call_target(node)
        if not target:
            return
        full = target[0] or ""
        if full.startswith(("requests", "httpx", "curl_cffi")):
            return
        if self._is_falsy_literal(val):
            self._emit("ST001", C.SEVERITY_MEDIUM, src or node,
                       f"调用 `{full or '未知函数'}` 传入 verify={self._src(val)}（非已知 HTTP 库，疑似关闭校验）",
                       confidence="low", chain=full,
                       suggestion="确认该库 verify 参数的语义；如确为 TLS 开关请改为 CA 路径或删除")

    def _inferred_root_type(self, node):
        """若调用是 obj.method(...)，返回 obj 的推断类型（无推断返回 None）。"""
        func = node.func
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
            return None
        name = func.value.id
        for scope in reversed(self.scopes):
            if name in scope.types:
                return scope.types[name]
        return None

    # ------------------------------------------------- cert_reqs 家族
    def _check_cert_reqs_family(self, node, full, terminal):
        is_ssl_context = full.endswith("SSLContext") or full.endswith("ssl.SSLContext")
        is_urllib3 = any(full.startswith(m) or m in full for m in C.URLLIB3_MODULES) and \
            (terminal in C.URLLIB3_CLASSES or terminal in {"connection_from_host", "connection_from_url"})
        if not (is_ssl_context or is_urllib3):
            return
        val, src = self._find_kw(node, ["cert_reqs"])
        if val is None:
            return
        if self._is_cert_none(val):
            self._emit("ST002", C.SEVERITY_HIGH, src or node,
                       f"`{full}(...)` 传入 cert_reqs=CERT_NONE，证书校验被关闭",
                       chain=full,
                       suggestion="改用 ssl.CERT_REQUIRED 并通过 ca_certs/load_verify_locations 指定内部 CA")
        elif self._is_cert_required(val):
            self._emit("ST090", C.SEVERITY_INFO, src or node,
                       "cert_reqs=CERT_REQUIRED（显式开启校验），已放行", chain=full)
        # check_hostname=False 同参
        hv, hsrc = self._find_kw(node, ["check_hostname"])
        if hv is not None and self._is_falsy_literal(hv):
            self._emit("ST003", C.SEVERITY_HIGH, hsrc or node,
                       f"`{full}(...)` 传入 check_hostname=False，主机名校验被关闭",
                       chain=full, suggestion="删除该参数（默认开启主机名校验）")

    # ------------------------------------------------- aiohttp
    def _check_aiohttp(self, node, full, terminal):
        in_aiohttp = any(full.startswith(m) or m in full for m in C.AIOHTTP_MODULES)
        for kw_name, rule, sev, msg, fix in (
            ("verify_ssl", "ST004", C.SEVERITY_HIGH, "verify_ssl=False 关闭 aiohttp TLS 校验",
             "删除 verify_ssl=False（默认 True），用 ssl= 传入加载了内部 CA 的 SSLContext"),
            ("ssl", "ST004", C.SEVERITY_HIGH, "ssl=False 关闭 aiohttp TLS 校验",
             "传入 create_default_context() 构建的上下文替代 False"),
            ("ssl_check_hostname", "ST003", C.SEVERITY_HIGH,
             "ssl_check_hostname=False 关闭主机名校验", "删除该参数"),
        ):
            val, src = self._find_kw(node, [kw_name])
            if val is None or not self._is_falsy_literal(val):
                continue
            if in_aiohttp:
                self._emit(rule, sev, src or node,
                           f"`{full}(...)` {msg}", chain=full, suggestion=fix)
            elif kw_name == "ssl":
                # 非 aiohttp 调用上传 ssl=False：低置信度提示人工确认
                self._emit("ST004", C.SEVERITY_MEDIUM, src or node,
                           f"调用 `{full or terminal}` 传入 ssl=False，疑似关闭 TLS 校验",
                           confidence="low", chain=full, suggestion=fix)

    # ------------------------------------------------- pycurl
    def _check_pycurl(self, node, full, terminal):
        if terminal != "setopt" or not any(full.startswith(m) for m in C.PYCURL_MODULES):
            return
        args = node.args
        if len(args) < 2:
            return
        opt = args[0]
        opt_name = ""
        if isinstance(opt, ast.Attribute):
            opt_name = opt.attr
        elif isinstance(opt, ast.Name):
            opt_name = opt.id
        if opt_name in C.PYCURL_DISABLE_OPTS and self._is_falsy_literal(args[1]):
            self._emit("ST005", C.SEVERITY_HIGH, node,
                       f"pycurl.setopt({opt_name}, 0) 关闭了对端证书/主机名校验",
                       chain=full,
                       suggestion="保持 SSL_VERIFYPEER=1、SSL_VERIFYHOST=2，用 CAINFO 指定内部 CA 路径")
        if opt_name == "CAINFO" and self._is_falsy_literal(args[1]):
            self._emit("ST006", C.SEVERITY_MEDIUM, node,
                       "pycurl.setopt(CAINFO, 空值)：旧版 libcurl 上空 CAINFO 会跳过证书校验",
                       confidence="medium", chain=full,
                       suggestion="删除该 setopt 让 libcurl 用默认信任库，或填入真实 CA 路径")

    # ------------------------------------------------- 告警压制
    def _check_warning_suppression(self, node, full, terminal):
        # warnings.simplefilter("ignore") / filterwarnings("ignore", ...)
        if terminal in {"simplefilter", "filterwarnings"} and \
                any(full.startswith(m) or m in full for m in C.WARNINGS_MODULES | {"warnings"}):
            args = [a for a in node.args]
            action = args[0] if args else None
            if isinstance(action, ast.Constant) and action.value == "ignore":
                # 是否点名 InsecureRequestWarning
                targets_insecure = False
                for a in args[1:]:
                    parsed = self._resolve_attr_chain(a)
                    if parsed and parsed[1] and parsed[1][-1] in C.INSECURE_WARNING_SIMPLE_NAMES:
                        targets_insecure = True
                    if isinstance(a, ast.Name) and a.id in C.INSECURE_WARNING_SIMPLE_NAMES:
                        targets_insecure = True
                # message= 关键字形式：filterwarnings("ignore", message="Unverified HTTPS...")
                msg_kw = next((kw.value for kw in node.keywords
                               if kw.arg == "message" and isinstance(kw.value, ast.Constant)
                               and isinstance(kw.value.value, str)), None)
                if msg_kw and "unverified https" in msg_kw.value.lower():
                    targets_insecure = True
                if targets_insecure:
                    self._emit("ST020", C.SEVERITY_MEDIUM, node,
                               "显式过滤 InsecureRequestWarning —— 通常与 verify=False 配套出现，"
                               "会掩盖证书校验缺失",
                               confidence="high", chain=full,
                               suggestion="恢复证书校验后删除该过滤；不要靠压制告警掩盖不安全连接")
                elif terminal == "simplefilter":
                    self._emit("ST021", C.SEVERITY_LOW, node,
                               "warnings.simplefilter('ignore') 全局压制告警，可能掩盖 InsecureRequestWarning",
                               confidence="low", chain=full,
                               suggestion="收窄过滤范围，避免全局 ignore")
        # urllib3.disable_warnings()（模块无法解析时按末端符号兜底，降为低置信度）
        if terminal == "disable_warnings":
            if "urllib3" in full:
                self._emit("ST020", C.SEVERITY_MEDIUM, node,
                           "urllib3.disable_warnings() 关闭安全告警（含 InsecureRequestWarning）",
                           chain=full,
                           suggestion="恢复证书校验后删除该调用")
            elif full == terminal:  # 裸名调用且来源不明
                self._emit("ST020", C.SEVERITY_LOW, node,
                           "调用 disable_warnings()，若来自 urllib3 将关闭 InsecureRequestWarning",
                           confidence="low", chain=full,
                           suggestion="确认来源；若为 urllib3，恢复证书校验后删除")

    # ------------------------------------------------- 子进程 curl
    def _check_subprocess_curl(self, node, full, terminal):
        if not any(full.endswith(x) for x in
                   ("subprocess.run", "subprocess.Popen", "subprocess.call",
                    "subprocess.check_call", "subprocess.check_output",
                    "os.system", "os.popen")):
            return
        # 收集字符串字面量参数
        strs = []
        for a in node.args:
            bucket = a.elts if isinstance(a, (ast.List, ast.Tuple)) else [a]
            for e in bucket:
                if isinstance(e, ast.Constant) and isinstance(e.value, str):
                    strs.append(e.value)
        for s in strs:
            if s in ("-k", "--insecure"):
                self._emit("ST030", C.SEVERITY_HIGH, node,
                           f"子进程 curl 使用 `{s}` 关闭证书校验",
                           chain=full,
                           suggestion="去掉 -k/--insecure，用 --cacert 指定内部 CA")
            if s.startswith("--cacert") and "=" in s and s.split("=", 1)[1] == "":
                self._emit("ST031", C.SEVERITY_MEDIUM, node,
                           "curl --cacert 传入空值，旧版 libcurl 可能跳过校验",
                           confidence="medium", chain=full,
                           suggestion="填入真实 CA 路径或删除该参数")

    def _src(self, node):
        try:
            return ast.unparse(node)
        except Exception:
            return "<expr>"


def scan_file(path: str) -> list[Finding]:
    """扫描单个 Python 文件，返回 Finding 列表；语法错误以 ST099 记录。"""
    # utf-8-sig 能同时正确处理带/不带 BOM 的 UTF-8 源码
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        source = fh.read()
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        return [Finding(
            rule_id="ST099", severity=C.SEVERITY_LOW, path=path,
            lineno=exc.lineno or 1, col=exc.offset or 0, snippet="",
            message=f"文件无法解析（语法错误），跳过 AST 扫描: {exc.msg}",
            confidence="high",
        )]
    scanner = StaticScanner(path, source)
    scanner.visit(tree)
    return scanner.findings
