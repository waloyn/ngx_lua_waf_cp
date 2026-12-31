local _M = {
  name = "SSRF",
  desc = "检测服务器端请求伪造攻击，包括内网访问、云元数据服务访问等。",
  level = "high",
  position = "uri,body",
  rules = {
    {
      pattern = [[ (?:gopher|doc|php|glob|file|phar|zlib|ftp|ldap|dict|ogg|data|smb|tftp|rsync|telnet|jdbc|rmi|dns|ws|wss|sftp|jar|netdoc|mailto|ssh2):// ]],
      name = "Dangerous Protocol SSRF",
      confidence = 3
    },
    {
      -- (?<![\d.]) 左边界：避免 110.45.67.89 命中子串 10.45.67.89、10.0.0.0/8 命中子串 0.0.0.0
      pattern = [[ (?<![\d.])(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|0\.0\.0\.0|0x7f[0-9a-f]{6}|2130706433|017700000001)(?::|/|$) ]],
      name = "Localhost Access",
      confidence = 3
    },
    {
      pattern = [[ (?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::|/|$) ]],
      name = "Private IP Address Access",
      confidence = 2
    },
    {
      pattern = [[ (?:169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2)(?::|/|$) ]],
      name = "Cloud Metadata Service Access",
      confidence = 3
    },
    {
      pattern = [[ /latest/(?:meta-data|user-data|dynamic|api/token)|/metadata/v1/ ]],
      name = "Cloud Metadata Endpoint",
      confidence = 3
    },
    {
      pattern = [[ (?:::1|::ffff:|fe80::|fc00::|fd00::)(?::|/|$) ]],
      name = "IPv6 Localhost/Private Access",
      confidence = 3
    },
    {
      pattern = [[ (?:http|https)://(?:\d+|\[[\da-f:]+\])(?:/|:|\?) ]],
      name = "Numeric/IPv6 URL Access",
      confidence = 2
    },
    {
      pattern = [[ (?:^|[?&;])(?:url|uri|path|file|page|src|href|target|redirect|callback|next|return|goto|link|fetch|load|include)=\\\\ ]],
      name = "Network Share Parameter",
      confidence = 2
    },
    {
      -- 公网回调和跳转参数本身不是攻击证据，地址及协议风险仍由独立规则检查。
      pattern = [[ (?:^|[?&;])(?:url|uri|path|file|page|src|href|target|redirect(?:_uri|_url)?|callback|next|return|goto|link|fetch|load|include)=(?:https?:)?// ]],
      name = "External URL Parameter",
      action = "audit",
      confidence = 1
    },
    {
      pattern = [[ @(?:127\.0\.0\.1|localhost|10\.\d|172\.(?:1[6-9]|2\d|3[01])|192\.168)(?::|/|$) ]],
      name = "URL Credential Bypass SSRF",
      confidence = 3
    },
    {
      pattern = [[ (?:^|[=/?&:\s]|@(?=[\w.-]+[:/]))(?:[\w-]+\.)+(?:internal|local|corp|lan|home|intranet|private)(?=[:/?#&\s]|$) ]],
      name = "Internal Domain Access",
      confidence = 2
    },
    {
      pattern = [[ \b0177\.0+\.0+\.0*1\b|\b0x7f\.0x0\.0x0\.0x1\b|\b017700000001\b ]],
      name = "Octal/Hex Encoded Localhost",
      confidence = 3
    },
    {
      pattern = [[ \b127(?:\.\d{1,3}){1,2}(?:[:/?]|$)|\bhttps?://127(?:[:/?]|$) ]],
      name = "Short-form Localhost (127.x)",
      confidence = 3
    },
    {
      pattern = [[ \b(?:nip\.io|sslip\.io|xip\.io|traefik\.me|localtest\.me|lvh\.me)\b ]],
      name = "DNS Rebinding Service",
      confidence = 3
    }
  }
}

return _M
