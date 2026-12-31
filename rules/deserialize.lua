local _M = {
    name = "Deserialization",
    desc = "检测不安全的反序列化攻击，包括Java/PHP/Python/.NET等平台的反序列化漏洞。",
    level = "high",
    position = "uri,body,cookie",
    rules = {
        -- 长度前缀串（H4sIAxxx、rO0ABxxx）命中率极低：任何 gzip'd/base64 业务字段都可能以 H4sIA 打头
        -- （如报表 SOAP 接口的 gzip 报表数据），故去掉该段，只保留 ACC ED 魔数
        {
            pattern = [[rO0AB|aced0005]],
            name = "Java Serialized Object (Base64/Hex)",
            confidence = 3
        },
        {
            -- gzip 压缩的 Java 序列化流：base64 前缀 H4sI + Java 序列化魔数/常见 gadget 包名
            pattern = [[H4sI[A-Za-z0-9+/]{16,}[A-Za-z0-9+/]*?(?:rO0AB|org/apache|com/sun/org/apache|aced0005)]],
            name = "Gzip Java Serialized Object",
            confidence = 3
        },
        {
            pattern = [[org\.apache\.commons\.collections\.(?:Transformer|functors)|org\.apache\.xalan\.xsltc\.trax\.]],
            name = "Java Commons Collections Gadget",
            confidence = 3
        },
        {
            pattern = [[com\.sun\.org\.apache\.(?:xalan|xerces)|javax\.management\.|java\.lang\.Runtime|java\.lang\.ProcessBuilder]],
            name = "Java Dangerous Class",
            confidence = 3
        },
        {
            pattern = [[org\.springframework\.(?:beans|context)|com\.mchange\.v2\.c3p0\.|org\.hibernate\.engine\.]],
            name = "Java Framework Gadget",
            confidence = 3
        },
        {
            pattern = [[ysoserial|JRMPClient|JRMPListener|CommonsCollections[0-9]|Jdk7u21|Groovy1]],
            name = "Ysoserial Payload",
            confidence = 3
        },
        -- PHP 反序列化
        {
            pattern = [=[O:\d+:"[^"]+":\d+:\{]=],
            name = "PHP Serialized Object",
            confidence = 2
        },
        {
            pattern = [[a:\d+:\{(?:s:\d+:|i:\d+;)]],
            name = "PHP Serialized Array",
            confidence = 1
        },
        {
            pattern = [[phar://|php://filter.*convert|data://text/plain]],
            name = "PHP Wrapper Deserialization",
            confidence = 3
        },
        {
            pattern = [[__(?:destruct|wakeup|toString|call|callStatic|get|set|isset|unset|invoke|set_state|clone|debugInfo)\s*\(]],
            name = "PHP Magic Method in Payload",
            confidence = 2
        },
        -- Python 反序列化
        {
            pattern = [[(?:pickle|cPickle|_pickle)\.(?:loads|load|dumps|dump)|__reduce__|__reduce_ex__]],
            name = "Python Pickle Deserialization",
            confidence = 3
        },
        {
            pattern = [[c(?:builtin|posix|nt)\n(?:system|popen|exec|spawn)|cos\nsystem\n]],
            name = "Python Pickle RCE Payload",
            confidence = 3
        },
        {
            pattern = [[yaml\.(?:load|unsafe_load|full_load)\s*\(|!!python/(?:object|module|name)]],
            name = "Python YAML Deserialization",
            confidence = 3
        },
        -- .NET 反序列化
        {
            pattern = [[System\.(?:Data\.DataSet|Windows\.(?:Data|Markup))|Microsoft\.VisualStudio\.|ObjectDataProvider|XamlReader]],
            name = ".NET Dangerous Type",
            confidence = 3
        },
        {
            pattern = [[TypeNameHandling|ObjectCreationHandling|\$type.*System\.]],
            name = ".NET JSON Deserialization",
            confidence = 3
        },
        {
            pattern = [[BinaryFormatter|ObjectStateFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter]],
            name = ".NET Serializer",
            confidence = 2
        },
        {
            pattern = [[(?:^|[?&;])__ViewState(?:Encrypted)?=]],
            name = ".NET ViewState",
            action = "audit",
            confidence = 1
        },
        -- Ruby 反序列化
        {
            pattern = [[Marshal\.(?:load|restore)|YAML\.(?:load|unsafe_load)|ERB\.new]],
            name = "Ruby Deserialization",
            confidence = 3
        },
        -- Node.js 反序列化
        {
            -- 库名仅匹配完整单词，避免 gzip/Base64 业务数据内嵌 CrYO 等片段误报。
            pattern = [[\b(?:node-serialize|serialize-javascript|funcster|cryo)\b|_\$\$ND_FUNC\$\$_]],
            name = "Node.js Deserialization",
            confidence = 3
        }
    }
}

return _M
