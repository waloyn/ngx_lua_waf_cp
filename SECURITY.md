# 安全部署与升级说明

本次升级修复深度审查中 17 项优先问题。存在以下有意的不兼容变更，请先在预发布环境验证业务。

## 1. 管理后台：没有默认密码

- 示例配置只监听 `127.0.0.1:9520`。远程操作使用 SSH 隧道或具备 TLS/ACL 的可信管理代理。
- `server_name localhost` 不是访问控制，不应据此公开管理端口。
- `admin_password_hash` 为空时登录禁用，不再接受 `admin/admin`。
- 安装 `lua-resty-openssl`（例如通过 OpenResty 包管理器安装 `fffonion/lua-resty-openssl`），保证 `resty.openssl.kdf` 在 `lua_package_path` 中可加载。密码使用 PBKDF2-HMAC-SHA256；缺失依赖时认证失败关闭，不降级。
- 使用安全随机源 `resty.random`（lua-resty-string）；Linux 离线环境可使用 `/dev/urandom`。Windows 没有安全随机源时令牌生成失败，不使用 `math.random` 兜底。

生成密码哈希（不将密码放入命令行参数）：

```bash
python3 tools/hash_admin_password.py
```

将输出写入 `conf.d/waf.conf`，配置用户名：

```ini
admin_username = "admin"
admin_password_hash = "pbkdf2-sha256$600000$...盐的十六进制...$...32字节摘要的十六进制..."
```

示例占位值不是有效凭证。初次设置通过运维启动/重载 Nginx，不依赖尚未可登录的管理 API。限制配置文件、日志和目录的读写权限。

会话使用独立 `session:<64位随机ID>` 类型记录，有效期 1 小时，认证响应前续期；注销与其他写 API 一样需要有效会话和 CSRF。旧会话在升级后失效。

## 2. 代理与站点边界

直连部署保持：

```ini
trust_proxy = "off"
cdn_mode = "off"
```

CDN 模式必须设置该提供商的权威头和受信节点列表：

```ini
cdn_mode = "on"
cdn_header = "CF-Connecting-IP"
cdn_ips = "...实际供应商节点CIDR列表..."
```

普通代理模式：

```ini
trust_proxy = "on"
proxy_ips = "10.0.0.10/32,10.0.0.11/32"
```

空列表不信任任何转发头；私网来源也不自动受信。XFF 从右侧逐跳剥离已配置代理，遇到第一个不可信地址停止。CDN 不自动识别其他厂商头；代理应清洗客户端自带转发头。以 **socket peer** 为信任依据：若 Nginx realip 模块已改写 `$remote_addr`，不要再对同一链重复做信任解析，应保持 WAF 转发头信任关闭或调整部署使其看到实际对端。

`whitehost` 不再豁免检测，旧文件/管理接口仅为兼容保留。需要站点隔离时使用 Nginx 的 server/location 静态配置，默认虚拟主机拒绝未知 Host。IP 白名单仍代表显式完全放行，应谨慎维护。

区域策略使用上述真实客户端 IP，不信任国家/地区请求头。启用区域控制后，拒绝会立即返回 403，`monitor` 模式同样生效；只有 WAF `off` 或 IP 白名单完全放行。区域允许不会绕过后续规则，人机挑战也不能绕过区域拒绝。GeoIP 无记录、私网来源分别配置；依赖或数据库不可用时拒绝启用，运行中查询异常拒绝请求。归属地存在误差，不应代替身份认证。配置重载按 worker 后续请求生效，失败 worker 保留旧策略；更换数据库须运维重载 Nginx。

## 3. 有界请求与上传扫描

默认值：

```ini
body_max_size = 5242880
scan_max_size = 5242880
file_scan_max_size = 5242880
```

- 总读取预算为 body/scan 上限的较小值。超限拒绝，不截断后放行；临时文件最多读预算加 1 字节。
- 原本的 50 MiB 默认限制曾收紧为 1 MiB；本项目按上传业务调整到 5 MiB。大文件上传仍需独立隔离上传服务与扫描器；单纯提高 `body_max_size` 不会提高 `scan_max_size`，`client_max_body_size` 也必须同步。
- multipart 必须是明确的 CRLF 分段结构；重复参数、畸形段头、缺失结束分隔符、过多段拒绝处理。为减少解析差异，非空 preamble/epilogue 不支持。
- 普通字段及文件元数据参与通用规则；完整有界文件正文参与专用 upload 规则。二进制正文不会套用所有通用 SQL/命令规则，避免随机字节误报，但也不构成杀毒/完整文件安全保证。
- 直接上传 Office 或 PDF 时需同时符合媒体类型与结构特征。仅检查 OLE 头部和根目录、标准 Office ZIP 的目录与主部件、PDF 文件头及尾部交叉引用；不解压、不验证宏或文档语义。ZIP64、带注释或超过 4096 个目录项的包不走 Office 文件识别。识别出的上传请求只在正文日志中保留字节数，不保存文件片段。
- JSON 按解码后的键名和字符串值逐项检测，包括 Unicode 转义。限制 16 层、2048 个访问节点（含对象键）。防护模式下复杂度超限仍拒绝处理，返回 413 并单独计量，不按格式错误累计攻击分。正文大小限制不包含请求行和头，multipart 封装计入正文。
- Nginx 层仍需配置 `client_max_body_size`、body/header 超时和连接限额，Lua 的有界回读不能阻止 Nginx 先接收/落盘整个请求体。
- `/_waf_challenge/verify` 独立限制 4096 字节及每 IP 10 秒 20 次验证。建议为该精确 location 配置 `client_max_body_size 4k`，保持继承 WAF 的 access handler；不要通过覆盖 access handler 让该入口绕过验证。

## 4. 规则只允许纯数据

保留 `.lua` 文件和现有规则编辑器兼容，但生产端由 `utils/rule_loader.lua` 读取，**不执行**规则文件。

支持：

```lua
local _M = {
    name = "Example",
    position = "uri,body",
    rules = {
        { name = "Example pattern", pattern = [[dangerous-pattern]], confidence = 3 }
    }
}
return _M
```

也支持直接 `return {...}`。允许注释、字符串（含 Lua 长字符串）、数字、布尔值和表；拒绝函数、条件、循环、模块调用、元表、字节码以及返回后的额外代码。源码/节点/嵌套/正则长度均有限额。非法规则导致配置加载失败，保留旧 worker 状态。

## 5. 热更新与文件发布

- 名单、配置和规则保存与发布共用一把锁，以临时文件替换。整文件保存须携带读取时的 `revision`，缺失返回 428，过期返回 409；名单已写盘但未发布返回 503。版本摘要只用于区分内容，不能作为鉴权依据。
- 名单 I/O 失败保留旧名单，并且不推进版本。
- 保存配置/规则后调用 `POST /api/reload-config`；验证配置、名单和规则后，将完整镜像写入 `nova_waf_publish`，再切换版本。必须为发布字典留出新旧镜像同时存在的空间。其他 worker 在后续请求应用同一份镜像。平滑重载保留共享镜像，冷启动重新校验并加载磁盘文件，停机前应核对未发布的草稿。
- 广播重载仅覆盖配置数据、名单数据与 `rules/*.lua` 规则文件（按纯数据重新读取）。`waf.lua`、`utils/*.lua`、`init.lua`、`header.lua`、`exit.lua` 等 Lua 源码受 `lua_code_cache` 与 `package.loaded` 缓存影响，更新后必须执行 `nginx -s reload`（或重启）；`init.lua` 的初始化函数只会在 master 加载时重新执行。
- 新配置加载失败不改变当前 worker 防护状态；新旧版本切换是按请求进行的，不是所有 worker 同一微秒的全局切换。外部进程直接写文件仍必须使用原子替换并走版本广播流程。
- 修改 Nginx 本身配置时，仍由运维使用正确的实例路径执行 `nginx -t` 和 master 重载。
- 管理后台静态 HTML/JS 由磁盘直接提供，修改后刷新浏览器即可生效，不需要 `nginx -s reload`。
- 签名密钥使用新增共享字典 `nova_waf_keys 64k`，与攻击计数隔离。更新 `conf.d/http.conf` 中的字典声明；旧 MD5 通行 Cookie 升级后失效，新 Cookie 使用 HMAC。自定义 `challenge_secret` 至少 32 字节。
- 初始化路径默认 `<nginx prefix>/waf/`；其他位置可设置 `WAF_ROOT`。Nginx 保留环境变量需要在**主配置上下文**声明 `env WAF_ROOT;`，同时相应更新示例中的 Lua 文件和 package 路径。

## 6. 限流、日志和统计语义

- CC 使用固定窗口：首次请求创建窗口，TTL 不随请求刷新。低频持续请求不会无限累积；固定窗口边缘可能接收两个窗口的相邻突发。需要更严格平滑限流时可另行部署令牌桶。
- 已通过挑战不跳过 CC：GET/HEAD 使用独立高水位固定窗口，其他方法使用基础限额的独立窗口；它只跳过行为检测，不能绕过名单、区域、大小或内容规则。超出相应窗口直接 429，不反复下发挑战。
- `/_waf_challenge/verify` 是独立验证分支，先执行适用的区域检查；区域允许后仅 protection 处理验证，其他模式返回 404。验证成功按 TTL 配置签发 Cookie，再 303 跳回本站地址；浏览器的新请求重新经过 WAF，不在验证器内执行业务或重放原正文。TTL 为 0 时不签发、不接受通行 Cookie。完整闭环见[请求处理流程](README.md#请求处理流程)。
- 日志按配置的 server_name 归桶，未知/超出 Host 缓存预算统一归桶；小型缓冲替代每 Host 20,000 槽预分配。默认最多 64 个站点实例加一个溢出桶。
- 默认仅持久化截断后的请求现场：`log_body_limit=2048`（`0` 可关闭），且 `log_message_limit` 约束整条日志；产生 Unicode 转义或二进制转义时可能提前截断。
- 日志持久化前对 body/query 中的凭证字段脱敏（表单、multipart、JSON、XML；含 session/csrf/api_key 等），请求头排除 Cookie/Authorization/token/secret/key/session/csrf；不会记录完整原始凭证。
- `monitor` 与 `protection` 都支持 `Request Audited`（`audit_only=true`）。可疑访问默认开启，普通业务写入默认关闭。两类审计不留正文、查询串或其他请求头，仅可疑访问额外保留 UA；不进入攻击统计和攻击日志聚合。按 IP、类别节流不影响可疑访问计数。
- 检测、拒绝和挑战分别统计；普通规则、CC 和行为的 monitor 记录不增加实际阻断数，但区域拒绝在 monitor 中也直接 403。下发挑战页使用 403。区域拒绝独立计数，不计入漏洞、CC 或攻击摘要；攻击摘要采用检测攻击数，不直接使用阻断数。攻击分类从规则族名产生，不依赖 URI 子串。
- `action="audit"` 只提供观察依据，不参与 IP 累计；其余评分项仍继续检测。规则攻击按请求统计，评分规则命中次数另计。仅凭客户端类型或文件类型不能判断内容是否安全，服务端仍需执行鉴权、回调目标和上传内容校验。
- 日志 API 有界尾读；仪表盘只合并共享统计与 `nova_waf_history` 中的日汇总，最近 100 条检测样本只用于展示。动态明细配额按统一的 UTC 日界线更新，核心请求计数不依赖排行榜。行为检测属于 CC 子集，不能重复相加。
- 日志按事件日期分桶，`log_message_limit` 包含换行。每站点最多缓冲 128 KiB，写入失败最多尝试 3 次；退出时最后刷新，无法保留的记录计入 `log_dropped_since_start`。追加写故障可能留下部分记录，重试并非恰好一次。小时计数文件经临时文件写入、关闭及替换成功后才确认，未完成的桶留在共享内存等待重试。

## 7. 回归与验证边界

离线安全回归：

```bash
python3 -m venv /tmp/waf-tests
/tmp/waf-tests/bin/pip install lupa
/tmp/waf-tests/bin/python tools/test_security.py
```

需要系统 PCRE2 动态库；Windows 可设置 `PCRE2_LIB` 指向 `pcre2-8.dll`。脚本通过 LuaJIT 执行业务模块，使用真实 PCRE2、Python PBKDF2/HMAC 与仅测试用的 CSPRNG 适配，并使用隔离请求/共享字典。它会在临时目录测试原子写入，不修改业务配置；原有挑战套件一起执行。

**上述离线测试不是原生 OpenResty 集成测试。** 另提供真实 Nginx/ngx_lua 临时实例测试：

```bash
python3 tools/test_native.py --nginx /usr/sbin/nginx \
  --openssl-lib /path/to/lua-resty-openssl/lib \
  --random-lua /path/to/lua-resty-string/lib/resty/random.lua
```

该脚本默认针对 Debian 动态模块路径，使用临时业务副本、随机回环端口和两个 worker，退出时停止实例并删除临时目录。测试专用 `/_test/` endpoint 只存在于生成的临时配置，绝不能加入生产配置。

规则基准只度量单模块匹配，`tools/test_security.py` 另对合法业务样本做全规则请求回归。现有 `tools/test_native.py` 面向 Linux；Windows 原生验证应使用已安装的 OpenResty，在临时目录创建隔离配置、仅监听回环随机端口，使用真实 Lua/FFI 依赖，退出后关闭实例并清理临时文件，不复用生产管理员凭据或配置。Windows 发行版存在多 worker 限制，启动参数不能代替实际多进程请求覆盖证据。

上线前仍应在实际 OpenResty 版本和目标 OS 上验证并发资源预算、长时间窗口恢复、上传误报及部署配置。Windows 配置发布还应覆盖 `MoveFileExA` 原子替换的成功、权限不足和目标占用路径，配置路径建议 ASCII。
