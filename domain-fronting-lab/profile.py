"""
Malleable C2 Profile 最小解析器与流量构造器（纯 Python 标准库）。

设计目标：让「CS 上具体配置什么文件」有一份可打开、可解析、可实测的实物，
而不是背概念。语法向 Cobalt Strike 的 .profile 靠拢，只实现 web_js.profile
中出现的语句子集：

    set <key> "<value>";
    http-get / http-post {
        set uri "<path>";
        client { header "<K>" "<V>"; metadata { base64url; header "Cookie"; } }
        server { header "<K>" "<V>"; output { base64; prepend "/* "; append " */"; print; } }
    }

解析器用 token 流 + 块栈实现：
    token 分三类：双引号字符串、块符号({ } ;)、标识符。
    遇到标识符后若紧跟 { 则压栈进入新块，否则按语句解析并以 ; 收尾。
    用栈中 section 名字拼接出路径（如 client.metadata / server.output），
    这样同名指令（header）在「定义头」和「指定放置位置」两种语境下不会混淆。

编码与调度：
    metadata / output 支持 base64 与 base64url（无填充两种形式）。
    jitter 按 sleeptime * (1 + jitter% * (2*random()-1)) 计算，即 ±jitter% 均匀分布；
    传入固定 seed 的 Random 实例即可复现心跳序列。
"""

import base64
import random
import re

TOKEN_RE = re.compile(r'"([^"]*)"|([{};])|([A-Za-z_][A-Za-z0-9_-]*)')


def _tokenize(text):
    """把去掉注释后的 profile 文本切成 (kind, value) token 列表。"""
    tokens = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        pos = 0
        while pos < len(line):
            if line[pos].isspace():
                pos += 1
                continue
            m = TOKEN_RE.match(line, pos)
            if not m:
                raise ValueError("无法解析的 profile 片段: %r" % line[pos:pos + 40])
            if m.group(1) is not None:
                tokens.append(("str", m.group(1)))
            elif m.group(2) is not None:
                tokens.append(("sym", m.group(2)))
            else:
                tokens.append(("id", m.group(3)))
            pos = m.end()
    return tokens


def _encode(data, encoding):
    """把 bytes 按指定编码转成 ASCII 字符串。"""
    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    if encoding == "base64url":
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    raise ValueError("不支持的编码: %r" % encoding)


class BlockSpec:
    """一个 http-get / http-post 块解析后的全部配置。"""

    def __init__(self):
        self.uri = ""
        self.client_headers = []
        self.server_headers = []
        self.client_spec = {"encoding": "base64url", "location": "header", "name": "Cookie"}
        self.server_spec = {"encoding": "base64", "prepend": "", "append": ""}


class Profile:
    """一份解析完成的 Malleable C2 Profile。"""

    def __init__(self, settings, blocks):
        self.sleeptime = int(settings.get("sleeptime", "60000"))
        self.jitter = int(settings.get("jitter", "0"))
        self.useragent = settings.get("useragent", "python-urllib")
        self.blocks = blocks

    def build_get_request(self, metadata, block="http-get"):
        """按 profile 生成一条 GET 心跳的 (uri, headers)。"""
        spec = self.blocks[block]
        headers = dict(spec.client_headers)
        headers["User-Agent"] = self.useragent
        value = _encode(metadata, spec.client_spec["encoding"])
        headers[spec.client_spec["name"]] = value
        return spec.uri, headers

    def build_post_request(self, data, block="http-post"):
        """按 profile 生成一条 POST 回传的 (uri, headers, body)。"""
        spec = self.blocks[block]
        headers = dict(spec.client_headers)
        headers["User-Agent"] = self.useragent
        value = _encode(data, spec.client_spec["encoding"])
        body = "%s=%s" % (spec.client_spec["name"], value)
        return spec.uri, headers, body

    def encode_server_output(self, data, block="http-get"):
        """按 server.output 规则把 C2 命令包成看似静态资源的响应体。"""
        spec = self.blocks[block].server_spec
        value = _encode(data, spec["encoding"])
        return spec["prepend"] + value + spec["append"]

    def next_sleep_ms(self, rng=None):
        """按 sleeptime ± jitter% 计算下一次心跳间隔（毫秒）。"""
        rng = rng or random.Random()
        base = self.sleeptime
        factor = self.jitter / 100.0
        return int(round(base * (1.0 + factor * (2.0 * rng.random() - 1.0))))

    def summary(self):
        """导出关键字段，供证据 JSON 落盘。"""
        get_spec = self.blocks["http-get"]
        post_spec = self.blocks["http-post"]
        return {
            "sleeptime_ms": self.sleeptime,
            "jitter_percent": self.jitter,
            "useragent": self.useragent,
            "http_get_uri": get_spec.uri,
            "http_get_client_headers": get_spec.client_headers,
            "http_get_metadata": get_spec.client_spec,
            "http_get_server_headers": get_spec.server_headers,
            "http_get_server_output": get_spec.server_spec,
            "http_post_uri": post_spec.uri,
            "http_post_output": post_spec.client_spec,
        }


def parse_profile(text):
    """把 profile 文本解析成 Profile 对象。"""
    tokens = _tokenize(text)
    settings = {}
    blocks = {}
    stack = []  # 每项为 {"type": "block"|"section", "name": str}
    i = 0

    def current_block():
        for item in reversed(stack):
            if item["type"] == "block":
                return item["name"]
        return None

    def current_path():
        return ".".join(item["name"] for item in stack if item["type"] == "section")

    while i < len(tokens):
        kind, value = tokens[i]
        if kind == "sym":
            if value == "{":
                raise ValueError("多余的 {")
            if value == "}":
                if not stack:
                    raise ValueError("多余的 }")
                stack.pop()
                i += 1
                continue
            raise ValueError("孤立的符号: %s" % value)

        if kind != "id":
            raise ValueError("期望标识符，得到字符串: %r" % value)

        # 块声明：标识符后紧跟 { 则压栈
        if i + 1 < len(tokens) and tokens[i + 1] == ("sym", "{"):
            stack.append({"type": "section" if value in ("client", "server", "metadata", "output") else "block",
                          "name": value})
            i += 2
            continue

        # 语句解析，直到 ;
        stmt = []
        i += 1
        while i < len(tokens) and tokens[i] != ("sym", ";"):
            stmt.append(tokens[i])
            i += 1
        if i >= len(tokens):
            raise ValueError("语句缺少分号: %s" % value)
        i += 1  # 吞掉 ;

        if not stmt and value not in ("base64", "base64url", "print"):
            raise ValueError("空语句: %s" % value)

        args = [v for k, v in stmt]
        path = current_path()
        block_name = current_block()
        target = blocks.setdefault(block_name, BlockSpec()) if block_name else None

        if value == "set":
            key, val = args[0], args[1]
            if target is None:
                settings[key] = val
            elif not path:
                if key == "uri":
                    target.uri = val
            else:
                raise ValueError("set 语句位置不支持: %s" % path)
        elif value == "header":
            if len(args) == 2 and target is not None:
                pair = (args[0], args[1])
                if path.startswith("client"):
                    target.client_headers.append(pair)
                elif path.startswith("server"):
                    target.server_headers.append(pair)
            elif len(args) == 1 and target is not None:
                if path.endswith("metadata"):
                    target.client_spec["location"] = "header"
                    target.client_spec["name"] = args[0]
                elif path.endswith("output"):
                    target.server_spec["name"] = args[0]
        elif value in ("base64", "base64url"):
            if path.endswith("metadata") and target is not None:
                target.client_spec["encoding"] = value
            elif path.endswith("output") and target is not None:
                if path.startswith("server"):
                    target.server_spec["encoding"] = value
                else:
                    target.client_spec["encoding"] = value
        elif value in ("prepend", "append"):
            if path.endswith("output") and target is not None and path.startswith("server"):
                target.server_spec[value] = args[0]
        elif value in ("print", "parameter"):
            if value == "parameter" and path.endswith("output") and target is not None:
                target.client_spec["location"] = "parameter"
                target.client_spec["name"] = args[0]
        else:
            raise ValueError("不支持的 profile 指令: %s" % value)

    if stack:
        raise ValueError("profile 块未闭合: %r" % stack)
    return Profile(settings, blocks)


def load_profile(path):
    """从文件加载 Profile。"""
    with open(path, "r", encoding="utf-8") as fh:
        return parse_profile(fh.read())
