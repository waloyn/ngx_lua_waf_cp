# WAF项目分析文档

> **安全升级：** 不再提供默认管理员密码；后台仅监听 `127.0.0.1:9520`。升级前请阅读 [安全部署与迁移](SECURITY.md)，配置 PBKDF2 密码哈希、可信代理列表和请求扫描上限。

## 项目概述

这是一个基于 **OpenResty/Nginx + Lua** 实现的 **Web应用防火墙(WAF)** 项目。采用模块化设计，在Nginx请求处理的不同阶段进行安全检测和防护。

## 项目架构

### 核心文件结构

```
├── init.lua              # 初始化配置和规则加载
├── waf.lua               # 主要防护逻辑
├── header.lua            # 响应头处理
├── exit.lua              # 退出清理
├── conf.d/
│   ├── waf.conf         # WAF配置文件
│   ├── http.conf        # Nginx HTTP配置
│   ├── whiteIp          # IP白名单
│   ├── blackIp          # IP黑名单
│   ├── whitehost        # 域名白名单
│   └── 403.html         # 拦截页面
├── utils/
│   ├── cache.lua        # 缓存管理 (累积评分 + 固定窗口CC计数)
│   ├── count.lua        # 统计计数
│   ├── decoder.lua      # 载荷解码 (递归 URL + HTML 实体)
│   ├── ip.lua           # IP处理工具 / GeoIP2
│   ├── logger.lua       # 日志记录 (host 实例复用 + 异步)
│   ├── localFile.lua    # 文件读写
│   ├── router.lua       # API路由
│   ├── api.lua          # API接口
│   └── auth.lua         # 认证管理 (会话 + CSRF Token)
├── rules/
│   ├── sqli.lua         # SQL注入规则
│   ├── xss.lua          # XSS攻击规则
│   ├── cmd.lua          # 命令注入规则
│   ├── ssrf.lua         # SSRF攻击规则
│   ├── xxe.lua          # XXE攻击规则
│   ├── path.lua         # 路径遍历规则
│   ├── spring.lua       # Spring 漏洞利用与端点规则
│   ├── ldap.lua         # LDAP 与 JNDI 注入规则
│   └── ...              # 其他规则文件 (共 16 类)
└── tools/
    ├── validate_rules.lua     # 规则离线编译与语法规范校验工具
    ├── test_rule_hit_rate.lua  # 规则命中率与覆盖度基准测试工具
    └── test_payloads.lua      # 16 类攻防基准测试用例库 (attacks / legitimate)
```

## 核心功能

### 1. 防护能力

#### 攻击检测类型
- **SQL注入检测** (sqli.lua)
  - SELECT/UNION语句检测
  - 时间盲注检测 (sleep/benchmark)
  - information_schema访问检测
  - 布尔逻辑注入检测

- **XSS跨站脚本攻击** (xss.lua)
  - Script标签注入
  - Iframe/Object/Embed标签
  - JavaScript/VBScript URI
  - 事件处理器注入
  - HTML标签注入

- **命令注入检测** (cmd.lua)
  - PHP/Python/Ruby/Perl/Java命令执行函数与代码执行
  - Linux/Windows系统命令 (含 id、sh、bash、whoami 等高频命令)
  - 管道与操作符命令连接 (支持容空格模式匹配如 `| whoami`、`&& id`、`|| uname`)
  - 反弹 Shell 特征检测 (如 `bash -i >& /dev/tcp/...`、`nc -e /bin/sh` 等)
  - 敏感系统文件路径访问与环境变量提取

- **路径遍历检测** (path.lua)
  - 经典 `../` / `..\` 目录穿越及变体检测
  - 敏感系统文件探测 (如 `/etc/passwd`、`win.ini`、`/etc/shadow` 等)
  - 多点与双写绕过防御 (拦截针对后端单次替换漏洞的 `....//`、`..././`、`....\\` 等变体)
  - 双重 URL 编码绕过检测 (如 `%252e%252e%252f`)
  - 超长 UTF-8 编码穿越 (`\xc0\xaf` 等)

- **LDAP / JNDI 注入检测** (ldap.lua)
  - Log4j2 JNDI 注入及混淆绕过 (`${jndi:ldap:...}`, `${lower:...}`, `${::-...}`)
  - 经典 LDAP 逻辑过滤器注入 (`(&(...))`、`|`、`!`)
  - 属性通配符绕过探测 (`uid=*`, `cn=*`, `sAMAccountName=*`)
  - 对象类探测 (`objectClass=*`, `objectCategory=*`)
  - 空字节截断注入 (`%00`, `\x00`)

- **Spring 漏洞利用与端点访问** (spring.lua)
  - Spring Boot Actuator 敏感端点未授权访问 (`/actuator/env`, `/actuator/heapdump`, `/actuator/mappings` 等)
  - Swagger UI / OpenAPI 接口文档未授权泄露 (`/swagger-ui.html`, `/v2/api-docs`)
  - 探针误报治理：精准放行常规健康检查端点 (`/actuator/health`, `/actuator/healthcheck`, `/actuator/info`)，避免 Kubernetes 存活探针与监控误拦截

- **其他攻击类型**
  - SSRF 服务端请求伪造 (ssrf.lua)
  - XXE 外部实体注入 (xxe.lua)
  - 备份与临时文件泄露 (backup.lua)
  - 恶意机器人与扫描器识别 (bot.lua)
  - 敏感信息与私钥配置泄露 (sensitive.lua)
  - Java/PHP/Python 反序列化攻击 (deserialize.lua)
  - NoSQL 注入检测 (nosql.lua)
  - SSTI 模板注入检测 (ssti.lua)
  - 文件上传恶意脚本与 MIME 绕过 (upload.lua)
  - DNS 探测与带外回显 (dns.lua)

#### CC攻击防护
- 基于时间窗口的访问频率限制
- 可配置访问次数和时间窗口
- 随附配置：30 秒内 100 次请求；使用固定窗口，窗口内请求不会刷新到期时间

#### 人机挑战（行为特征检测 + 多级验证）
- **行为特征检测**（`utils/behavior.lua`）：对导航请求做轻量指纹评分，命中项包括：
  - UA 特征：空/超短 UA、curl/wget/python-requests/okhttp 等自动化客户端
  - 协议与头部完整性：HTTP/1.0、缺少 Accept / Accept-Language / Accept-Encoding
  - 浏览器一致性：Mozilla UA 缺少 `Sec-Fetch-*`、Chromium UA 缺少 `Sec-CH-UA`、Header 数量过少
  - 请求间隔规律性：仅对页面导航评估连续请求间隔稳定在 ±8ms 内、导航间隔 <60ms，不对 API 请求计入导航间隔分
  - 首次冷启动导航（无 Referer 且无 Cookie）
- **微信/企微小程序兼容**：匹配宿主 UA、HTTPS 官方 Referer、非空 AppID 与 Accept-Encoding，且无 Fetch Metadata 的请求不参与行为评分；不强制要求 Accept / Accept-Language。此头部组合不是身份认证，CC 限流及攻击规则检测仍生效。
- **四级挑战**：`js`（哈希工作量证明）、`redirect`（5 秒等待跳转）、`slider`（滑块对齐缺口）、`captcha`（内置 5x7 点阵 SVG 字符验证码，非文本节点）
- **auto 模式**：按同一 IP 的触发次数自动逐级升级，默认顺序 `js → redirect → slider → captcha`
- **通行凭据**：验证通过后按配置签发绑定客户端 IP 的签名 Cookie（`nova_waf_pass`），在 `cc_challenge_ttl` 内跳过行为检测，但不跳过 CC。GET/HEAD 使用放大 `cc_passed_factor` 倍的独立固定窗口，其他方法使用基础限额的独立窗口；`cc_challenge_ttl = 0` 时不签发 Cookie、不接受已有通行凭据。名单、区域、大小和内容规则仍然生效
- **防滥用**：挑战校验数据只存共享字典（滑块目标位置仅用于渲染缺口，页面不包含服务端答案文本）；同一 IP+UA 复用未过期挑战；单 IP 下发频率上限；失败次数达阈值后临时封禁
- **挑战响应**：下发挑战页返回 403；CC 超限且非导航、挑战关闭或下发失败时返回 429。行为判定需要挑战但非导航或下发失败时返回 403。静态资源不接受行为评分或 HTML 挑战，仍受名单、区域、CC 和内容规则约束
- **开放重定向防护**：验证后的跳转目标仅接受本站相对路径

验证端点（由 WAF 在 access 阶段直接处理，无需修改 nginx 配置）：`POST /_waf_challenge/verify`

验证请求是独立分支，不继续执行原业务请求。验证成功后返回 **303**，浏览器重新请求本站原地址，再从头经过 WAF；不会重放原 POST 正文。失败重试返回新的挑战页，达到失败上限临时封禁。完整闭环见下方[请求处理流程](#请求处理流程)。

### 2. 访问控制

#### IP管理
- **白名单**: 完全放行，不进行任何检测
- **黑名单**: 直接拦截访问
- **动态封禁**: 基于攻击行为自动封禁
- **CIDR支持**: 支持IP段配置 (如 192.168.1.0/24)
- **热更新**: 通过管理后台保存黑/白名单后立即生效,无需重载 nginx

#### 国家/地区访问控制

在管理后台“系统设置 → 区域控制”中选择国家/地区，保存后重载配置：

```ini
geo_policy = "off"           # off：关闭；deny：拒绝列表；allow：仅允许列表
geo_countries = "CN,US"      # ISO 3166-1 两位代码，忽略大小写并去重
geo_unknown_action = "allow" # 数据库正常但无国家记录：allow / deny
geo_private_action = "allow" # 私网来源：allow / deny
```

- 默认关闭；启用时地区列表不能为空。不支持省市级策略，IP 归属地也不代表用户身份或实际所在地。
- 普通请求在 IP 黑名单/动态封禁之后、CC/行为/内容检测之前检查。区域拒绝立即返回 **403，monitor 模式也不放行**；区域允许仅表示继续检测。WAF `off` 和 IP 白名单仍完全放行。
- 人机挑战通行 Cookie 不豁免区域策略；验证提交端点也检查区域，区域拒绝不下发挑战、不累计攻击评分、不自动封禁 IP。
- 客户端 IP 沿用可信代理/CDN 解析，不接受客户端提交的国家/地区头。
- 需要 `lua-resty-maxminddb`、其原生 `libmaxminddb` 依赖及 `conf.d/GeoLite2-Country.mmdb`。启用时预检失败会拒绝加载；后台重载失败保留旧策略。运行中查询异常直接 403，不按“无记录”放行。状态接口 `GET /api/geo-status` 需登录，仅反映处理该请求的工作进程。
- `database` 显示数据库构建日期（UTC）、天数和更新状态。`stale` 表示构建已满 90 天，仅提示更新，不代表查询失败。定期从授权渠道获取新库，替换前备份，运维检查并重载 Nginx 后核对日期、可用性和代表性地区；失败则恢复备份并重载。仅点后台重载不会更换已打开的数据库。
- “安全事件 → 区域访问控制”提供独立日志，记录国家代码、策略、原因和版本，不采集正文或查询串，不提供一键加黑。日志按 IP/原因节流；实际区域拒绝数不节流，纳入实际阻断但不纳入攻击、CC 或攻击源统计。关闭 `statistics` 时仍拦截并记录日志，但不累计计数。

定向回归：`python tools/test_geo.py`；读取实际数据库的附加检查：`python tools/test_geo.py --real-db`（需 Python `maxminddb`）。离线回归需要现有测试依赖 `lupa`，不是原生 OpenResty 验证。
后台联合回归：`python -B tools/test_geo_ui.py`（需 Playwright 和已安装的 Edge；可用 `--browser` 指定其他已安装浏览器）。测试使用临时配置、真实页面和 Lua API 业务代码，ngx/MMDB 为隔离适配，不接触运行中的业务服务。

#### 域名管理
- 不再允许客户端 Host 触发 WAF 豁免；`whitehost` 仅保留旧管理接口兼容，不影响防护。
- 站点隔离由 Nginx 的 server/location 配置完成；未知 Host 应由默认虚拟主机拒绝。

#### 名单热更新机制
- 所有后台写入和发布共用一把锁。保存配置或规则只改磁盘草稿；名单保存单独发布，不会顺带发布其他草稿。
- `nova_waf_publish` 保存校验后的配置、规则、名单和索引。发布成功才切换版本；各 worker 在后续请求中读取同一份快照，不重新读取可变的草稿。更新失败仍使用旧版本并重试。
- `GET /api/geo-status` 返回 `publication.published`（已发布版本）、`applied`（当前 worker 已应用版本）和 `digest`（已应用快照摘要）。这是当前进程的状态，不代表所有进程均已更新。
- 保留共享内存的平滑重载沿用已发布快照。**冷启动则读取磁盘**，停机前应处理所有待发布草稿，并备份已知可用的配置、规则及名单。

### 3. 工作模式

```
monitor     # 评分规则、黑名单、CC、行为只监控；区域拒绝仍直接403
protection  # 执行名单、区域、CC、行为、大小和内容规则处置
off         # 普通业务请求跳过防护；统计开关和Nginx自身限制仍独立生效
```

### 4. 置信度评分系统

#### 评分机制
- **置信度等级**: 1(低) / 2(中) / 3(高)
- **累计评分**: 防护模式下按 IP 累加评分规则的置信度，观察项不加分
- **阈值触发**: 达到配置阈值后拦截；监控模式仅记录检测结果

#### 配置参数
```
possibly_timeout = 300    # 疑似攻击统计时间窗口(秒)
possibly_count = 2        # 触发拦截的置信度阈值（低置信度规则窗口内累计，2 单次即拦）
block_count = 3           # 恶意行为次数阈值
block_time = 600          # 恶意行为检测时间窗口(秒)
block_timeout = 600       # IP封禁时长(秒)
```

### 5. 动态封禁策略

#### 封禁逻辑
1. 命中评分规则 → 累加置信度
2. 置信度达到阈值 → 记录一次应拦截的攻击请求
3. 攻击次数达到阈值 → 封禁 IP
4. 重复攻击 → 延长封禁时间(倍数增长)

#### 封禁时长计算
```lua
封禁时长 = block_timeout × 攻击次数
```

## 请求处理流程

初始化发生在启动或运维重载时，不是每个请求执行；worker 退出清理也不是每次响应的后续步骤。普通业务入口为 `waf.lua` 的 `Waf:process()`，验证端点由 `utils/challenge.lua` 独立处理。

```mermaid
flowchart TD
    START[启动或运维重载 Nginx] --> INIT[加载并校验配置、名单和规则；启用区域时预检 GeoIP]
    INIT --> READY[配置有效，worker 提供服务]
    INIT -->|加载失败| FAIL[拒绝新配置加载]
    READY --> REQ[收到请求：Nginx 自身协议与大小限制仍生效]
    REQ --> ENTRY{管理后台入口?}
    ENTRY -->|是| ADMIN[独立管理路由：登录限流、会话、写操作 CSRF]
    ENTRY -->|否| CTX[刷新配置和名单；提取可信客户端 IP，构建上下文]
    CTX --> VERIFY{路径为挑战验证端点?}

    VERIFY -->|否| COUNT[累计普通请求统计]
    COUNT --> BYPASS{WAF off 或 IP 白名单?}
    BYPASS -->|是| BUSINESS[继续业务处理或反向代理]
    BYPASS -->|否| LIST[检查 IP 黑名单与动态封禁]
    LIST -->|protection 命中| DENY[403，结束本次请求]
    LIST -->|未拒绝；monitor 只告警| REGION{区域策略允许或关闭?}
    REGION -->|拒绝，含 monitor| DENY
    REGION -->|是| PASS[校验挑战通行 Cookie]
    PASS --> CC{按通行状态使用相应 CC 窗口，是否超限?}
    CC -->|超限且 monitor| CCMON[节流记录 CC 事件]
    CCMON --> SIZE[请求大小预检查]
    CC -->|超限且 protection| CCACT{无有效通行凭据且可下发导航挑战?}
    CCACT -->|是| PAGE[返回 403 挑战页，结束本次业务请求]
    CCACT -->|否或下发失败| RATE[429；累计独立违规窗口，必要时临时封禁]
    CC -->|未超限| BEHAVIOR{无有效通行凭据且行为判定命中?}
    BEHAVIOR -->|否| SIZE
    BEHAVIOR -->|是且 monitor| BEHMON[节流记录行为事件]
    BEHMON --> SIZE
    BEHAVIOR -->|protection 直接阻断| DENY
    BEHAVIOR -->|protection 需要挑战| BEHCHAL{导航请求且挑战下发成功?}
    BEHCHAL -->|是| PAGE
    BEHCHAL -->|否| DENY
    SIZE -->|protection 正文超限| LARGE
    SIZE -->|未拒绝| SCAN[受限读取正文；URI、请求头和正文归一化；JSON、表单与文件分流扫描]
    SCAN -->|protection 正文、JSON 复杂度或单文件扫描超限| LARGE[413，结束本次请求]
    SCAN --> RESULT[评分命中、观察项或解析异常：按规则及模式处置]
    RESULT -->|protection 达阻断条件或正则执行异常| DENY
    RESULT -->|未拒绝| AUDIT[记录命中或按需审计；monitor 解析失败可停止扫描但不阻断]
    AUDIT --> BUSINESS

    PAGE -->|客户端提交答案，发起新请求| REQ
    VERIFY -->|是| VREGION{WAF off、IP 白名单或区域允许?}
    VREGION -->|否| DENY
    VREGION -->|是| VMODE{protection 模式?}
    VMODE -->|否| NOTFOUND[404，结束验证请求]
    VMODE -->|是| VCHECK[检查 POST、提交频率、正文上限、动态封禁、挑战 ID 与绑定 IP]
    VCHECK -->|无效| VERROR[返回 405、429 或 403；本次验证结束]
    VCHECK -->|有效| ANSWER{消费挑战 ID，答案正确?}
    ANSWER -->|错误且达到失败上限| BAN[临时封禁，返回 403]
    ANSWER -->|错误且未达上限| RETRY{重新下发同类型挑战成功?}
    RETRY -->|是| PAGE
    RETRY -->|否| DENY
    ANSWER -->|正确| SUCCESS[清理失败和短期行为状态；按 TTL 配置签发通行 Cookie]
    SUCCESS --> REDIRECT[303 跳转到本站原地址；本次验证结束]
    REDIRECT -->|浏览器发起新的 GET，从头检查| REQ

    ADMIN --> RESPONSE[响应头阶段：header.lua 统计实际 HTTP 状态码]
    BUSINESS --> RESPONSE
    DENY --> RESPONSE
    RATE --> RESPONSE
    LARGE --> RESPONSE
    PAGE --> RESPONSE
    NOTFOUND --> RESPONSE
    VERROR --> RESPONSE
    BAN --> RESPONSE
    REDIRECT --> RESPONSE
    READY -. worker 退出事件 .-> EXIT[exit.lua 冲刷日志、保存统计快照；不清空共享小时计数]
```

### 模式与短路边界

- 图中的“继续业务”表示 WAF 放行，由 Nginx 后续内容处理器或上游服务生成响应。
- **区域拒绝是 monitor 的明确例外**；普通规则、黑名单、动态封禁、CC 和行为判定在 monitor 中不阻断。WAF 关闭不取消 Nginx 自身的协议、正文和访问限制。
- 验证端点先执行适用的区域检查，再判断模式；因此 monitor 下区域拒绝为 403，区域允许为 404。off 下该端点也为 404，不进入业务处理。IP 白名单只豁免验证入口的区域检查，不能代替答案验证。
- 验证请求不进入普通 CC、行为和内容规则链；验证器有独立提交限流和 4 KiB 正文上限。普通验证请求不计入业务请求数；被区域拒绝的验证请求会累计请求数与区域拒绝数。
- 通行凭据不重置 CC 窗口或挑战升级历史；已通过挑战仍超出相应 CC 限额时直接 429。`cc_challenge_ttl = 0` 时验证成功仍可 303 回跳，但不获得 Cookie 豁免。
- WAF 与 Nginx 的 5 MiB 上限均指正文，不含请求行与头，含 multipart 封装。防护模式下正文、单文件扫描或 JSON 复杂度超限返回 413；JSON 超限单独计入 `json_limit_requests`，不计攻击分，建议拆分批次。monitor 只记录，不能绕过 Nginx 自身限制。
- 区域拒绝不读取正文、不累计攻击分。CC／行为事件的日志及攻击统计可节流；区域实际拒绝数不受日志节流影响。响应状态码统计与业务请求／阻断统计是不同口径。
- 普通请求通过后，才可能执行上游业务；验证成功只是要求浏览器重发请求，不代表原地址已被 WAF 放行。

### 配置与后台生命周期

管理后台在示例配置中单独监听本机端口并豁免业务 access 检测，防止保存配置时自锁，但管理 API 仍执行认证和 CSRF 校验。

| 变更 | 生效方式 |
|---|---|
| IP 黑白名单及旧 Host 名单 | 保存后广播名单版本，各 worker 后续请求刷新；Host 名单不豁免防护 |
| `waf.conf` 和 `rules/*.lua` 规则数据 | 保存后调用重载配置接口，事务加载并广播；失败保留旧状态 |
| Lua 源码、Nginx 配置、MMDB 数据库 | 运维执行 Nginx 配置检查和重载，不由后台配置重载替代 |
| 后台 HTML、JS、CSS | 刷新浏览器加载，无需重载 Nginx |

配置切换不是所有 worker 同时完成；刷新失败的 worker 保留旧状态，并在后续请求重试。

## 核心机制详解

### 1. 多层URL解码

防止攻击者通过多次编码绕过检测。归一化逻辑独立在 `utils/decoder.lua`：

```lua
-- waf.lua 在 access 阶段对 uri/header/body 调用
local decoder = require "decoder"
local normalized = decoder.unescape(input, max_decode_count)
-- 内部两阶段递归至稳定或达上限：
-- 1) URL 解码  : ngx.unescape_uri 反复展开 %XX、%25XX 等多层编码
-- 2) HTML 实体: 支持 &#NNN;(十进制) / &#xNN;(十六进制) / &name;(命名实体)
--    >255 码点编为 UTF-8；递归超过 decode_max_count 视为恶意嵌套，返回 nil → 拦截
```

注意：因为引擎已递归解码标准 `%XX`,规则中**不应**再写 `%2f`、`%c0%af` 这类字面百分编码;
非标准 IIS Unicode 编码(`%u2215` 等)和解码后字节(`\xc0\xaf`)可以正常匹配。

### 2. 规则匹配引擎

#### 规则结构
```lua
{
    name = "规则名称",
    desc = "规则描述",
    level = "high/medium/low",
    position = "uri,body,cookie",  -- 检测位置(CSV)
    rules = {
        {
            pattern = "正则表达式",
            name = "特征名称",
            confidence = 3,  -- 置信度，整数 1–3
            action = "score" -- 默认计分，audit 只观察
        }
    }
}
```

#### 数据格式与 position 约定
- `position` 合法取值: **`uri` / `body` / `cookie` / `user-agent` / `headers`**，未知值拒绝加载。
- 规则文件仅支持纯数据表（`return {...}` 或 `local _M = {...}; return _M`）；禁止函数、条件、循环和任意 Lua 执行。
- 按输入位置匹配。URI 包含查询串；请求头按每个值单独扫描，格式为 `名称: 值`。JSON 按解码后的键名和字符串值逐项扫描，上传文件内容单独应用上传规则。
- POST、PUT、PATCH 直接上传 XLS、DOC、PPT、XLSX、DOCX、PPTX 或 PDF 时，请使用对应的标准媒体类型或 `application/octet-stream`。WAF 同时核对文档容器结构，不以扩展名决定检测方式。无法识别或类型不符时继续按普通请求正文检测。
- 识别出的直传文件与 multipart 文件都按原始字节应用上传规则；URI、请求头、文件名及普通表单字段仍接受检测。单文件超过 `file_scan_max_size` 时，防护模式返回 413，监控模式仅记录；正文大小和 Nginx 上限仍独立生效。

#### 匹配流程
1. `action="audit"` 只产生可疑访问候选，不增加攻击计数或 IP 分数，不中断其他规则检测。通用 HTTP 客户端、常规外部跳转参数、部分通用压缩包名、ViewState 字段和 XML 类文件扩展名按此处理。CC、行为检测和其他评分规则仍独立生效。
2. `action="score"`（默认）按每个输入、每个规则族取首个评分命中。一次请求累加各次命中的置信度，按最高置信度的主规则分类，仅统计一次规则攻击请求。`level` 是分类信息，不代替 `confidence` 决定处置。
3. 仪表盘 `rule_hits` 为评分规则命中次数，不含观察项。日志 `rule_match` 标明主规则、位置、等级和置信度，`other_rules` 在日志预算内最多保留四项附加命中。`action` 区分审计、监控记录、计分放行与阻断。
4. 仅有观察项时遵循可疑访问审计开关和节流。关闭审计不会把观察项改为计分项。管理文档、敏感配置、内部资源访问仍按站点保护规则处理。

### 3. 缓存机制

使用 `ngx.shared.DICT` 实现高性能共享内存缓存:

```lua
-- 缓存字典
nova_waf        # 50MB - 主缓存(IP封禁、攻击计数等)
nova_waf_keys   # 64KB - 独立挑战签名密钥
nova_waf_count   # 10MB - 实时计数
nova_waf_history # 32MB - 日汇总、启动基线和近期样本
nova_waf_publish # 16MB - 配置发布快照，发布期间须容纳新旧两份
dict_locks      # 5MB  - 分布式锁
sessions        # 1MB  - 会话管理
```

#### 缓存键设计
```
block:{ip}          # IP封禁状态
possibly:{ip}       # 疑似攻击置信度
attack:{ip}         # 攻击次数
attackCount:{ip}    # 历史攻击计数
ccw:{ip}            # CC固定窗口计数
ccpw:{ip}           # 已通过挑战者的独立固定窗口计数
beh:{ip}            # 行为检测：最近请求时间/间隔/规律计数
behc:{ip}           # 行为检测采样计数
chal:{id}           # 挑战内容（类型/IP/时间/答案/回跳地址）
chalip:{ip}:{ua}    # 同 IP+UA 的挑战复用索引
chalissue:{ip}      # 单IP挑战下发频次
chalfail:{ip}       # 挑战失败次数
chaln:{ip}          # CC触发的挑战升级计数
behchaln:{ip}       # 行为触发的挑战升级计数
session:{id}        # 带类型的用户和CSRF单记录（管理后台）
```

#### 窗口计数
`cacheFixedIncr(key, inc, ttl)` 仅在键创建时设置 TTL，用于 CC 固定窗口；窗口到期归零，持续低频请求不会无限累积。
`cacheIncr` 的递增和刷新 TTL 仅用于累积评分/空闲重置状态，不宣称为最近 N 秒的滑动窗口。

### 4. 日志系统

#### 攻击日志正文留存
- `log_body_limit = 2048`：审计/攻击日志 `request_data` 转义后的最大字节数，`0` 表示不记录正文
- 正文留档便于人工核查；表单、multipart、JSON、XML 中的凭证字段值统一脱敏为 `***(字节数)B`
- 输出前按预算截断并标注，二进制转义为 `\xNN`；记录总长度受 `log_message_limit` 约束并自动裁剪字段，避免整条审计记录被丢弃
- `max_dynamic_keys = 2048`：Host/Referer/IP 等动态统计键的单前缀基数上限，超出归并到 `overflow` 键

#### 异步缓冲写入
- 缓冲区大小: 4KB
- 刷新超时: 1 秒
- 按域名和日期分类存储
- 同 host 的 logger 实例**模块级复用**,跨请求共享 buffer,batching 真正生效
- `Waf:recordRequest` 通过 `ngx.timer.at(0, ...)` 把磁盘 IO 推出 access 热路径
- 文件名取自配置的 `server_name`，经 `sanitizeHost` 清理；Host 实例有容量上限，溢出归入 `unknown`，不预分配大型缓冲表。

#### 编码安全
- JSON 编码使用 `cjson.safe`: 遇到非法 UTF-8 字节返回 nil+err,不会 raise 中断攻击处理
- 403 拦截页模板用 function 形式 `gsub` + `htmlEscape`,避免替换串中的 `%` 元字符污染或反射 XSS

#### 日志格式 (JSON)
```json
{
    "request_id": "唯一请求ID",
    "attack_type": "攻击类型",
    "ip": "客户端IP",
    "request_time": "请求时间",
    "http_method": "HTTP方法",
    "request_uri": "请求URI",
    "request_protocol": "协议版本",
    "query_string": "查询串（敏感参数值脱敏）",
    "request_data": "请求正文（保留现场便于人工核查，敏感字段值脱敏，超长截断）",
    "user_agent": "用户代理",
    "headers": {}
}
```
- `request_data` 转义后最长 `log_body_limit` 字节（默认 2048，`0` 表示不记录正文），超出追加 `...(body truncated: N > M bytes)`；二进制字节转义为 `\xNN`
- 敏感字段（password / pwd / token / secret / authorization / cookie / session / csrf / api_key 等，含 `access_token` 这类包含式键名）只保留键名，值落盘为 `***(字节数)B`；`k=v` 表单/查询串、multipart、JSON 与 XML 均适用
- 每个请求至多一条现场记录：命中规则时 `attack_type` 为规则名；CC/行为/封禁类判定使用对应记录名；超限为 `Request size limit`

#### 可疑访问与业务审计

`monitor` 和 `protection` 均支持独立审计，`off` 模式不审计。审计只记录未被其他安全事件归类的请求，不触发挑战、拦截或封禁，也不进入攻击统计。配置文件 `conf.d/waf.conf`：

| 配置 | 默认值 | 说明 |
|---|---|---|
| `suspicious_audit` | `on` | 记录可疑访问。升级后防护模式也会留档，设为 `off` 关闭该分类及计数 |
| `business_audit` | `off` | 可选记录普通 POST、PUT、PATCH、DELETE。OPTIONS 预检不属于业务写入 |
| `audit_log_interval` | `60` | 同一 IP 每类审计在间隔内只记首条，单位秒，范围 0–86400，0 表示不节流 |

探测路径按路径段忽略大小写匹配（如 `/.env`、`/wp-admin`），优先于业务写入。普通 `/admin`、`/swagger`、`/console` 路径不单独构成可疑。非静态 GET/HEAD 若缺少 Accept 和 Sec-Fetch-Mode，且 UA 不含 Mozilla，也会标为可疑。

两类日志均为 `Request Audited`，带 `audit_only=true`、`audit_kind`（`suspicious` 或 `business`）和 `audit_reason`。只留请求元数据，可疑访问额外保留 UA，不保存正文、查询串或其他请求头。开启统计时，仪表盘与 `/api/stats` 的 `suspicious_requests` 按请求计数，不受日志节流影响。旧审计记录仍可在“全部审计留档”查看，不追溯为可疑访问。

### 5. 统计分析

#### 统计维度
- 总请求数 / 拦截请求数
- 操作系统分布
- 访问域名分布
- 来源分析 (Referer)
- IP来源分析
- 响应状态码分布
- 爬虫识别

#### 数据存储
- 仪表盘读取共享内存中的实时计数、日汇总和最近 100 条检测样本，不读历史日志文件，不通过拒绝量或样本推算攻击量。行为是 CC 的子集，挑战总数和分项分别计数。
- 冷启动时从 `log_path/count/YYYY-MM-DD/HH.json` 汇总最近 30 个自然日，当前小时原有记录仅作一次基线。关闭的桶落盘成功后才清理；退出时写入快照，不叠加到存活进程的实时数据。异常断电可能丢失尚未落盘的增量。`process` 从本次共享内存初始化开始，平滑重载不会清零。
- `coverage` 标明样本范围、截断与归档读取异常；动态维度受配额限制，溢出量归入 `other`，不作为独立 IP。按日汇总每类保留最多 512 条明细，跨日合并最多 2048 条，访问排行显示前 20 项，攻击来源显示前 100 项。需要完整明细时使用外部日志系统。
- 首次升级请一并部署两个新增共享字典、Lua 文件及后台资源。旧版小时键格式不同，应先备份、正常停机完成快照，再冷启动并核对小时和日累计。不要让两个实例同时写同一归档目录。运行回归：`python -B tools/test_runtime.py`（需 `lupa`）。

## 管理后台

### 安全机制
- **会话 ID**: 由安全随机源生成，用户与 CSRF Token 以带类型的单条记录存入 `sessions` 共享字典；无有效密码哈希时禁止登录
- **Cookie 属性**: `HttpOnly; SameSite=Strict`,HTTPS 时动态附加 `Secure`
- **CSRF Token**: 登录响应 `data.csrf_token`,POST/PUT/DELETE 必须携带 `X-CSRF-Token` header(`/api/login` 豁免)
- **后台边界**: 默认仅监听本机，管理请求不经过业务 WAF；会话令牌及挑战签名密钥不使用 `math.random` 生成

### API接口 (端口9520)

#### 认证接口
- `POST /api/login` - 用户登录
- `POST /api/logout` - 用户登出

#### 统计接口
- `GET /api/stats` - 获取统计数据
- `GET /api/stats/attack_distribution` - 攻击分布
- `GET /api/stats/request_trend` - 请求趋势
- `GET /api/geo-status` - 当前工作进程的 GeoIP 可用性、区域策略版本及合法国家代码

#### 配置管理
- `POST /api/reload-config` - 广播重载 `waf.conf`、`rules/*.lua` 数据与名单（规则与 `waf.conf` 变更需调用；名单变更无需调用）。该接口不会加载新的 Lua 源码：修改 `waf.lua`、`utils/*.lua`、`init.lua`、`header.lua`、`exit.lua` 或 Nginx 配置后仍需执行 `nginx -s reload`/重启

#### IP管理(变更后立即生效,无需重载)
- `GET /api/blacklist` - 获取黑名单
- `POST /api/blacklist` - 添加黑名单
- `DELETE /api/blacklist` - 删除黑名单
- `GET /api/whitelist` - 获取白名单
- `POST /api/whitelist` - 添加白名单
- `DELETE /api/whitelist` - 删除白名单

#### 规则管理
- `GET /api/rules` - 获取规则列表
- `GET /api/rules/{file}` - 获取规则内容
- `PUT /api/rules/{file}` - 更新规则/开关规则

#### 日志查询
- `GET /api/logs?host=&date=&limit=&kind=all` - 在日志读取预算内先按类别过滤，再返回最新记录。`kind` 可选 `all`、`suspicious`、`business`、`audit`（全部审计）、`capacity`（检查容量限制）、`region`（区域访问控制）、`behavior`、`attack`（攻击与其他检测）

#### 文件操作
- `GET /api/read-file?file=` 和 `GET /api/rules/{file}` 返回 `content`、`revision`。
- `POST /api/save-file` 提交 `{file, content, revision}`，整文件 `PUT /api/rules/{file}` 也需提交读取时的 `revision`。缺少版本返回 428；版本冲突返回 409，保留草稿并与磁盘最新版合并后再提交。
- 名单发布失败可能返回 503 和 `saved=true`，表示已写盘、未发布。检查错误日志，使用返回的新 `revision` 重试保存。配置或规则保存后还需 `/api/reload-config`。

## 配置说明

### waf.conf 主要配置项

```ini
# 工作模式
mode = "protection"  # monitor/protection/off

# 调试模式
debug = "on"  # on/off

# 代理与CDN配置
trust_proxy = "off"   # 是否信任反向代理转发头（X-Forwarded-For / X-Real-IP）
cdn_mode = "off"      # CDN加速模式开关（站点接入阿里ESA、Cloudflare等CDN时开启）
cdn_header = ""       # CDN开启时明确指定提供商的权威头；不自动识别其他头
cdn_ips = ""          # 明确受信任CDN节点IP/CIDR；空列表不信任
proxy_ips = ""        # trust_proxy开启时明确指定代理IP/CIDR；XFF从右向左剥离

# 日志路径
log_path = "e:/website/openresty/logs/waf"

# 置信度配置
possibly_timeout = 300    # 疑似攻击统计时间(秒)
possibly_count = 2        # 触发拦截的置信度阈值（低置信度规则窗口内累计，2 单次即拦）

# 封禁配置
block_timeout = 600       # IP封禁时长(秒)
block_count = 3           # 触发封禁的攻击次数
block_time = 600          # 攻击次数统计时间(秒)

# 规则开关
exp_backup = "on"         # 备份路径检测
exp_bot = "on"            # 恶意机器人检测
exp_cmd = "on"            # 命令注入检测
exp_deserialize = "on"    # 反序列化攻击检测规则
exp_dns = "on"            # DNS攻击检测
exp_ldap = "on"           # LDAP注入检测
exp_nosql = "on"          # NoSQL注入检测规则
exp_path = "on"           # 路径遍历检测
exp_sensitive = "on"      # 敏感信息检测
exp_spring = "on"         # Spring Boot检测规则
exp_sqli = "on"           # SQL注入检测
exp_ssrf = "on"           # SSRF攻击检测
exp_ssti = "on"           # SSTI模板注入检测规则
exp_upload = "on"         # 文件上传检测规则
exp_xss = "on"            # XSS攻击检测
exp_xxe = "on"            # XXE攻击检测


# 请求限制
body_max_size = 5242880   # 正文上限 5 MiB（须与 http.conf 的 client_max_body_size 一致）
scan_max_size = 5242880   # Lua 实际扫描上限，超限拒绝
file_scan_max_size = 5242880 # 单文件专用扫描上限 5 MiB
decode_max_count = 10     # 最大解码次数

# CC防护
cc_defence = "on"         # CC攻击防护开关
cc_limit = 100            # 访问频率限制
cc_seconds = 30           # 时间窗口(秒)

# CC 人机挑战
cc_challenge = "auto"     # off/js/redirect/slider/captcha/auto
cc_challenge_order = "js,redirect,slider,captcha"  # auto 升级顺序
cc_challenge_ttl = 1800   # 通过后免验证时长(秒)；0 表示不签发通行 Cookie/不启用免验证
cc_challenge_delay = 5    # 5秒跳转等待时长
cc_challenge_pow = 3      # JS 工作量证明难度(前导零位数 1~6)
cc_challenge_max_fail = 5 # 挑战失败封禁阈值
cc_challenge_fail_time = 600  # 失败计数窗口/封禁时长(秒)
cc_challenge_issue_max = 20   # 单IP下发挑战上限(防刷页)
cc_passed_factor = 6      # 已通过者CC阈值放大倍数
challenge_secret = ""     # Cookie 签名密钥(留空自动生成)

# 行为特征检测
behavior_defence = "on"            # 总开关
behavior_window = 60               # 采样窗口(秒)
behavior_sample = 10               # 前N个请求仅采样不判定
behavior_challenge_score = 6       # 触发挑战的风险分
behavior_block_score = 0           # 直接403的风险分(0=不启用)

# 其他功能
inject_trap = "on"        # 诱捕功能
statistics = "on"         # 统计功能
```

## 技术特点

### 优势
1. **高性能**: 基于OpenResty，使用Lua JIT编译
2. **低延迟**: 共享内存缓存，避免外部存储访问
3. **模块化**: 规则文件独立，易于扩展和维护
4. **灵活配置**: 支持多种工作模式和细粒度规则控制
5. **智能防护**: 置信度评分系统，减少误报
6. **动态封禁**: 自适应封禁时长，有效防止持续攻击
7. **完整日志**: JSON格式日志，便于分析和审计
8. **可视化管理**: Web管理后台，操作便捷
9. **人机挑战**: 行为特征检测 + JS工作量证明 / 5秒跳转 / 滑块 / 验证码四级挑战，兼顾防护强度与正常用户可达性

### 防绕过机制
1. 多层URL解码(递归至稳定,超 `decode_max_count` 视为恶意)
2. HTML实体解码(十进制 `&#NNN;` / 十六进制 `&#xNN;` / 命名实体 / 非 ASCII 编 UTF-8)
3. 大小写不敏感匹配(`ngx.re.match` 的 `i` flag)
4. 正则表达式深度匹配
5. 多位置检测(URI/Header/Body/Cookie/User-Agent),header 多值逐值入,避免 join 误命中
6. body 落盘兜底:大 body 写到 `client_body_temp_path` 时,WAF 回读文件而非放过
7. headers 无 100 上限(`get_headers(0)`),消除"发 >100 个 header 绕过"的盲区
8. 多点与双写绕过识别: 针对后端单次替换修复的 `....//`、`..././`、`....\\` 等变体及双重 URL 编码穿越
9. 反弹 Shell 与管道容空格支持: 精确覆盖 `bash -i >&`、`nc -e` 及 `| whoami`、`&& id` 模式
10. 生产探针误报治理: 放行 `/actuator/health`、`/actuator/info` 等探针，杜绝 Kubernetes 健康检查误杀

## 规则校验与基准测试工具

项目在 `tools/` 目录下提供了完善的规则离线测试与质量保障工具链，支持在不重启或不上线的情况下验证规则语法有效性、检出率与误报表现：

### 1. 规则语法与编译校验 (`validate_rules.lua`)

- **功能**: 离线加载所有 `rules/*.lua` 文件，验证每个规则模块的 Lua 语法、`ngx.re.match` 正则表达式编译合法性（针对 OpenResty PCRE 引擎）、以及 `position` 字段白名单，避免规则因正则编译错误而在运行时被静默忽略。
- **特性**: 支持 Windows 控制台代码页自适应（通过 Win32 API 动态适配 CP936/ANSI 与 UTF-8），避免控制台输出中文乱码或换行丢失。
- **运行命令**:
  ```bash
  perl -x E:/WebSite/openresty/resty tools/validate_rules.lua
  ```
- **结果**：逐文件显示规则数量或校验错误，使用与线上相同的纯数据加载器校验 `action`、`confidence` 和正则。

### 2. 命中率与覆盖度基准测试 (`test_rule_hit_rate.lua`)

- **功能**: 对照基准测试用例库，全自动化测试 WAF 各模块的**攻击样本检出率 (TP)**、**良性样本误报率 (FP)** 以及**规则激活覆盖率 (Rule Coverage)**，并自动审计与列举 0 命中的规则盲区。
- **范围**：单模块文本匹配，观察项只计入激活覆盖度，不算攻击检出或误报。支持参数过滤与外部用例扩展。
- **常用选项**:
  - `-h, --help`: 显示帮助信息
  - `--type <name>`: 仅测试指定分类规则（例如 `--type sqli`、`--type cmd`）
  - `-d, --detail`: 展示各规则具体命中频次明细及 0 命中盲区清单
  - `-u, --uncovered`: 仅展示各模块未被覆盖的 0 命中规则清单
  - `--file <path>`: 外挂指定的外部 JSON 格式测试用例文件
- **运行命令**:
  ```bash
  # 全量运行基准测试
  perl -x E:/WebSite/openresty/resty tools/test_rule_hit_rate.lua

  # 仅测试命令注入规则并展示命中明细
  perl -x E:/WebSite/openresty/resty tools/test_rule_hit_rate.lua --type cmd --detail

  # 仅查看未覆盖规则盲区
  perl -x E:/WebSite/openresty/resty tools/test_rule_hit_rate.lua --uncovered
  ```
- **业务回归**：`tools/test_security.py` 将合法样本送入启用全部规则的请求处理链，并覆盖 JSON 键值、连续观察、跨模块计数、日志及最终处置。模块命中率不等于线上请求阻断率。

### 3. 测试用例库 (`test_payloads.lua`)

- 包含 16 类攻防维度的基准测试载荷，分为两大集合：
  - **attacks**: 包含真实渗透、编码绕过、混淆畸变等攻击样本（如多重 URL 编码、反弹 shell、LDAP 逻辑注入、JNDI 绕过等）。
  - **legitimate**: 包含容易产生误报的合法业务载荷（如包含技术关键词的搜索词、带数学比较符号的评论、K8s 健康检查端点、正常用户邮箱与 JSON 数据包等）。

## 部署环境

- **平台**: Windows
- **Web服务器**: OpenResty (Nginx + Lua)
- **安装路径**: `e:/website/openresty/`
- **WAF路径**: `e:/website/openresty/waf/`
- **日志路径**: `e:/website/openresty/logs/waf/`
- **管理端口**: 9520

## 集成方式

在 Nginx 配置中引入:

```nginx
# http.conf
lua_shared_dict nova_waf 50m;
lua_shared_dict nova_waf_keys 64k;
lua_shared_dict nova_waf_count 10m;
lua_shared_dict nova_waf_history 32m;
lua_shared_dict nova_waf_publish 16m;
lua_shared_dict dict_locks 5m;
lua_shared_dict sessions 1m;

lua_package_path "e:/website/openresty/waf/?.lua;;";
lua_package_cpath "e:/website/openresty/waf/?.so;;";

init_by_lua_file "e:/website/openresty/waf/init.lua";
access_by_lua_file "e:/website/openresty/waf/waf.lua";
header_filter_by_lua_file "e:/website/openresty/waf/header.lua";
exit_worker_by_lua_file "e:/website/openresty/waf/exit.lua";
```

## 总结

这是一个功能完善的企业级WAF解决方案，具备:
- ✅ 实时攻击检测和防护
- ✅ 灵活的配置和规则管理
- ✅ 智能的置信度评分系统
- ✅ 动态IP封禁机制
- ✅ 完整的日志和统计分析
- ✅ 可视化管理后台
- ✅ 高性能和低延迟

适用于需要Web应用安全防护的各类场景。
