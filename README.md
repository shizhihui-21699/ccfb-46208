# tls_audit — Python TLS 证书校验审计工具

面向券商量化团队那种"上百个数据采集脚本"的代码库，找出所有**关闭 TLS 证书校验**的写法与
环境配置。纯标准库实现，无需在被审计环境安装任何第三方包。

它同时从三个层面取证，互相印证：

| 层面 | 手段 | 抓什么 |
|---|---|---|
| 静态扫描 | AST 解析 + 别名还原 + 常量传播 | `verify=False`、`CERT_NONE`、不校验上下文、告警压制等源码写法 |
| 环境审计 | 进程环境 + `.env`/shell 文件 | 空字符串 CA 变量、`PYTHONHTTPSVERIFY=0`、坏路径 |
| 运行时自检 | 本机自签 TLS 服务 + 真实握手 | 环境变量/全局补丁**实际**造成的校验绕过（含 sitecustomize/.pth 猴子补丁） |

---

## 快速开始

```bash
# 全量：静态 + 环境 + 运行时
python -m tls_audit all ./scripts

# 只扫代码，输出 JSON 给 CI 消费
python -m tls_audit scan ./scripts --format json -o report.json

# 只做运行时自检
python -m tls_audit runtime

# 只审环境变量与 .env
python -m tls_audit env --env-file .env.prod

# 排除 vendor/第三方目录
python -m tls_audit scan . --exclude '*/vendor/*' --exclude '*/third_party/*'
```

> 工具自身只用 AST 读取源码，**从不 import 被审计脚本**，因此不会执行其中的任何代码。
> 运行时探测的子进程默认用 `python -I` 隔离启动，额外的"生产模式"用 `-E` 复现 site 初始化。

退出码：`0` 无高危；`1` 发现 HIGH 或运行时绕过；`2` 工具自身错误。可直接用于 CI 门禁。

---

## 三个难点是怎么解决的

### 1. 静态写法的变体与别名导入

字符串正则匹配会被 `import requests as rq`、`from urllib3 import PoolManager` 这类写法绕过。
本工具构建完整的导入别名表，所有判定都走**解析后的真实模块名**：

- `import requests as rq` → `rq.get(verify=False)` 仍识别为 `requests.get`
- `from urllib3 import PoolManager` → `PoolManager(cert_reqs=CERT_NONE)` 还原为 urllib3
- 变量间接：`flag = False` 后 `verify=flag`，沿作用域栈做常量回溯
- 字典解包：`opts = {"verify": False}` 后 `s.get(**opts)`
- 属性赋值：`s.verify = False`、`ctx.verify_mode = ssl.CERT_NONE`
- 类型推断：`c = pycurl.Curl()` 后 `c.setopt(...)`、`with Session() as s` 后 `s.get(...)`
- 字符串枚举：`cert_reqs="CERT_NONE"`（urllib3 接受的写法）

### 2. 运行时被环境变量隐式改变的行为

静态扫描看不到部署机上的环境变量。运行时自检在受控子进程里跑一组**环境变量矩阵**，
用真实 TLS 握手验证每个变量的实际效果：

- 干净隔离基线（必须全部拒绝，否则解释器已被全局改造）
- 生产模式（加载 `sitecustomize`/`.pth`，能抓到 `.pth` 里的猴子补丁）
- `CURL_CA_BUNDLE=''`、`PYTHONHTTPSVERIFY=0`、`REQUESTS_CA_BUNDLE=''`、坏 `SSL_CERT_FILE`

每个场景都带**阳性对照**：故意用 `_create_unverified_context()` 连一次，
若连不上说明探针本身坏了，其余"绿色"结果不可信。

### 3. 被压制的告警

`verify=False` 往往和告警压制配套出现，单独看代码容易漏掉：

- `urllib3.disable_warnings()`（含 `requests.packages.urllib3` 路径）
- `warnings.simplefilter("ignore", InsecureRequestWarning)`
- `warnings.filterwarnings("ignore", message="Unverified HTTPS request...")`
- 全局 `warnings.simplefilter("ignore")`（降为 low，因为可能与 TLS 无关）

### 4. 不误报合法的内部根证书

券商内部服务用私有 CA 是正常需求。以下写法**绝不产生告警**，只记录 `ST090` info 级放行痕迹：

- `verify="/etc/ssl/internal/root-ca.pem"`（非空字符串路径，含变量回溯到路径）
- `verify=certifi.where()`
- `ssl.create_default_context(cafile=...)` + `ctx.load_verify_locations(...)`
- `cert_reqs=ssl.CERT_REQUIRED`、`cert_reqs="CERT_REQUIRED"`

关键判据：**假值（False/0/""）= 关闭校验；非空路径 = 配置信任根**，两者严格区分。

---

## 静态规则清单

| 规则 | 级别 | 含义 |
|---|---|---|
| ST001 | high | requests/httpx/curl_cffi `verify` 假值（含属性赋值、变量间接、`**dict`） |
| ST002 | high | `cert_reqs=CERT_NONE` / `verify_mode=CERT_NONE` |
| ST003 | high | `check_hostname=False` / `ssl_check_hostname=False` |
| ST004 | high | aiohttp `verify_ssl=False` / `ssl=False` |
| ST005 | high | pycurl `SSL_VERIFYPEER=0` / `SSL_VERIFYHOST=0` |
| ST006 | medium | pycurl 空 `CAINFO`（旧 libcurl 风险） |
| ST010 | high | `ssl._create_unverified_context()` |
| ST020 | medium | InsecureRequestWarning 被压制 / `disable_warnings()` |
| ST021 | low | 全局 `simplefilter("ignore")` |
| ST030 | high | 子进程 curl `-k` / `--insecure` |
| ST031 | medium | curl 空 `--cacert` |
| ST090 | info | 合法内部 CA 用法（默认隐藏，`--show-info` 显示） |
| ST099 | low | 文件语法错误，跳过 AST 扫描 |

## 环境规则清单

| 规则 | 级别 | 含义 |
|---|---|---|
| ENV01 | high | 危险空变量（`CURL_CA_BUNDLE=''`，旧 libcurl 可静默关校验） |
| ENV02 | medium | 其他 CA 变量空字符串（异常配置） |
| ENV03 | high | `PYTHONHTTPSVERIFY=0`（Python < 3.13） |
| ENV04 | medium | CA 路径指向不存在的文件/目录 |
| ENV90 | low | 环境文件无法读取 |

---

## 环境变量语义的核实依据

工具对每个变量的判定不是拍脑袋，均核对过官方源码/文档，并用本机实验验证：

- **requests**（`sessions.py` `merge_environment_settings`）：
  `verify = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE") or verify`
  —— Python 的 `or` 会跳过空字符串，所以现代 requests 下空 `REQUESTS_CA_BUNDLE`
  **不会**关闭校验，只记 medium；非空坏路径则让请求显式抛 `SSLError`。
- **libcurl/curl**：`CURL_CA_BUNDLE` 空值在旧版本上等价于空 `CURLOPT_CAINFO`，
  历史上可导致对端证书不被校验；现代 curl（本机 8.7.1 实测）已修复，空值不再静默关闭。
  因为券商老部署机可能仍是旧版，空值仍按 high 提示，运行时自检会给出当前机器的实测结论。
- **CPython ssl**：本机实测 `SSL_CERT_FILE=''` 在 3.15 下不会关校验（回退默认信任库），
  但坏路径会让握手失败；`PYTHONHTTPSVERIFY` 在 3.13+ 已被移除（工具会按解释器版本标注）。
- **PEP 476**：`PYTHONHTTPSVERIFY=0` 是 stdlib 默认 HTTPS 上下文的手动关闭开关，仅 < 3.13 生效。

运行时报告的每个环境变量场景都带 `note` 字段说明上述版本差异，避免把"现代版本已修复"
误读成"这个配置永远安全"。

---

## 输出格式

- `text`（默认）：带颜色的分级报告，含代码片段、解析后的调用链、修复建议
- `json`：结构化结果，字段稳定，供 CI/看板消费
- `markdown`：表格形式，适合贴进工单或 Wiki

`--min-severity {high,medium,low,info}` 控制最低展示级别；`--show-info` 显示合法 CA 放行记录。

---

## 覆盖的库

`requests`、`httpx`、`urllib3`（含 `requests.packages.urllib3`）、`aiohttp`、
`pycurl`、`curl_cffi`、stdlib `ssl`/`http.client`/`urllib`、`httplib2`（环境变量）、
`botocore/boto3`（`AWS_CA_BUNDLE`）、子进程 curl CLI。

## 已知边界（诚实声明）

- 纯静态分析无法确定的动态表达式（`verify=os.environ.get(...)`、跨模块返回值）保持沉默，
  不报 high，避免误报；这类风险由运行时自检兜底。
- `subprocess.Popen("curl -k ...", shell=True)` 的字符串命令不做词法解析，只覆盖列表参数形式。
- 运行时自检只能反映**运行工具的这台机器/这个解释器**的真实行为；要审计多个部署环境，
  需在各环境分别运行（这正是设计成零第三方依赖、单文件可拷贝的原因）。
- 不扫描 `.pyi`、notebook 与压缩包内代码；不跟踪 `setattr(obj, "verify", x)` 这类动态属性。

## 测试

```bash
PYTHONPATH=. python -m unittest discover -s tests -p "test_*.py" -v
```

`tests/fixtures/` 下有 A–F 六组样本：坏写法全集、ssl/urllib3 变体、其他库、
**合法内部 CA（误报对照）**、边界混淆用例、curl_cffi/httpx 变体，以及一个 `.env.sample`。
