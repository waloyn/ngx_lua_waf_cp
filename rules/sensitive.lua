local _M = {
  name = "Sensitive File Exposure",
  desc = "检测是否存在敏感文件暴露在应用程序中。",
  level = "medium",
  position = "uri",
  rules = {
    {
      pattern = [[ (?:^|[/_.?&=-])(?:config|settings|database|env|plist)\.(?:xml|json|ini|cfg|conf|properties|ya?ml)(?!\w) ]],
      name = "Configuration File Exposure",
      confidence = 2
    },
    {
      pattern = [[ (?:^|[/_.?&=-])(?:key|cert|pem|rsa|id_rsa|id_dsa)\.(?:pub|pem|key)(?!\w) ]],
      name = "Key or Certificate File Exposure",
      confidence = 2
    },
    {
      pattern = [[ (?:^|[/_.?&=-])(?:password|passwd|credentials|secret|token)\.(?:txt|csv|log|docx?|xlsx?|pdf|json|ya?ml)(?!\w) ]],
      name = "Password or Credentials File Exposure",
      confidence =2
    },
    {
      pattern = [[ (?:^|[/_.?&=-])(?:backup|bak|old|log|dat|db)\.(?:xml|json|ini|cfg|conf|properties|ya?ml|txt|csv|log|docx?|xlsx?|pdf|dat|db)(?!\w) ]],
      name = "Backup or Log File Exposure",
      confidence = 2
    }
  }
}

return _M
