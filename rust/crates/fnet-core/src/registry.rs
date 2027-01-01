// Fnet feature catalogue: 57 features / 14 categories / 2 pcap defaults /
// 5 log defaults. Keep in sync with fnet-features handler_registry() and docs/FEATURES.md.

use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feature {
    pub checkbox: &'static str,
    pub title: &'static str,
    pub handler: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub default: bool,
    pub needs: &'static [&'static str],
    pub title_en: &'static str,
    pub description_en: &'static str,
    pub shardable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Category {
    pub key: &'static str,
    pub name: &'static str,
    pub name_en: &'static str,
}

pub const CATEGORIES: &[Category] = &[
    Category { key: "text", name: "文本与关键字", name_en: "Text & keywords" },
    Category { key: "http", name: "HTTP / Web", name_en: "HTTP / Web" },
    Category { key: "webshell", name: "Webshell / Shiro", name_en: "Webshell / Shiro" },
    Category { key: "sql", name: "SQL 注入", name_en: "SQL injection" },
    Category { key: "c2", name: "C2 / 远控", name_en: "C2 / remote access" },
    Category { key: "auth", name: "认证与凭据", name_en: "Auth & credentials" },
    Category { key: "flow", name: "协议流量", name_en: "Protocol flows" },
    Category { key: "ics", name: "工控协议", name_en: "Industrial protocols" },
    Category { key: "usb", name: "USB / 外设", name_en: "USB / peripherals" },
    Category { key: "wireless", name: "无线与蓝牙", name_en: "Wireless & Bluetooth" },
    Category { key: "tls", name: "TLS / 加密", name_en: "TLS / encryption" },
    Category { key: "misc", name: "杂项", name_en: "Miscellaneous" },
    Category { key: "rdp", name: "RDP 重放", name_en: "RDP replay" },
    Category { key: "log", name: "日志分析", name_en: "Log analysis" },
];

pub const FEATURES: &[Feature] = &[
    Feature {
        checkbox: "checkBox_10",
        title: "关键字检测",
        handler: "text_scan.keyword_scan",
        category: "text",
        description: "在流量中查找 flag/关键字（支持自定义正则、十六进制、编码关键词）",
        default: true,
        needs: &[],
        title_en: "Keyword scan",
        description_en: "Find flags and keywords (custom regex, hex and encoded variants) in the capture",
        shardable: true,
    },
    Feature {
        checkbox: "checkBox_30",
        title: "HTTP数据提取",
        handler: "http.extract",
        category: "http",
        description: "提取 HTTP 请求/响应、URI、Host、状态码、Cookie 与认证头",
        default: true,
        needs: &[],
        title_en: "HTTP extraction",
        description_en: "Extract HTTP requests/responses, URIs, hosts, status codes, cookies and auth headers",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_32",
        title: "HTTP下载文件分析",
        handler: "http.export_files",
        category: "http",
        description: "导出 HTTP 传输的文件，识别文件类型并计算 MD5",
        default: false,
        needs: &[],
        title_en: "HTTP file analysis",
        description_en: "Carve files transferred over HTTP, identify their type and compute MD5 hashes",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_42",
        title: "shiro流量解密",
        handler: "webshell.shiro",
        category: "webshell",
        description: "Shiro rememberMe 反序列化流量解密（自动识别密钥 / 手动密钥）",
        default: false,
        needs: &[],
        title_en: "Shiro decryption",
        description_en: "Decrypt Shiro rememberMe deserialization traffic with automatic or manual keys",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_26",
        title: "SQL盲注流量分析",
        handler: "sql.blind",
        category: "sql",
        description: "根据界面上的正则与成功条件还原布尔/时间盲注结果",
        default: false,
        needs: &[],
        title_en: "Blind SQL injection",
        description_en: "Reconstruct boolean/time based blind SQL injection results from configurable patterns",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_46",
        title: "SQL二分盲注增强",
        handler: "sql.binary",
        category: "sql",
        description: "二分法盲注的增强还原（按字符区间推断）",
        default: false,
        needs: &[],
        title_en: "Binary-search blind SQLi",
        description_en: "Enhanced reconstruction of binary-search blind SQL injection (character range inference)",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_34",
        title: "SQL盲注日志分析",
        handler: "sql.log_analysis",
        category: "sql",
        description: "从已保存的盲注日志推断注入内容",
        default: false,
        needs: &[],
        title_en: "Blind SQLi log analysis",
        description_en: "Infer injected data from a previously saved blind SQL injection log",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_15",
        title: "Cobalt Strike流量分析",
        handler: "cs.analyze",
        category: "c2",
        description: "CS beacon 元数据/任务解密（需要 .cobaltstrike.beacon_keys）",
        default: false,
        needs: &[],
        title_en: "Cobalt Strike analysis",
        description_en: "Decrypt CS beacon metadata and tasks (requires .cobaltstrike.beacon_keys)",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_43",
        title: "WINRM流量解密",
        handler: "winrm.decrypt",
        category: "c2",
        description: "WinRM 凭据认证流量还原（NTLM hash 或 password）",
        default: false,
        needs: &[],
        title_en: "WinRM decryption",
        description_en: "Recover WinRM authentication traffic using an NTLM hash or password",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_39",
        title: "NTLM HASH提取",
        handler: "ntlm.extract",
        category: "auth",
        description: "从 NTLMSSP 认证中提取 NetNTLM 哈希（hashcat 格式）",
        default: false,
        needs: &[],
        title_en: "NTLM hash extraction",
        description_en: "Extract NetNTLM hashes from NTLMSSP authentication in hashcat format",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_45",
        title: "Kerberos解析破解",
        handler: "kerberos.parse",
        category: "auth",
        description: "提取 AS-REQ/AS-REP/TGS-REP 并生成 hashcat 哈希；支持 keytab/密码解密、AES 19600/19700、PAC 与用户时间线",
        default: false,
        needs: &[],
        title_en: "Kerberos parsing & cracking",
        description_en: "Extract AS/TGS messages, emit hashcat hashes, decrypt with keytab/password, parse PAC and build a user timeline",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_20",
        title: "ICMP流量分析",
        handler: "flows.icmp",
        category: "flow",
        description: "ICMP 载荷中的隐藏数据与分块隧道路由",
        default: false,
        needs: &[],
        title_en: "ICMP analysis",
        description_en: "Hidden data in ICMP payloads and chunked tunnel reassembly",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_19",
        title: "Telnet流量分析",
        handler: "flows.telnet",
        category: "flow",
        description: "Telnet 会话内容还原",
        default: false,
        needs: &[],
        title_en: "Telnet analysis",
        description_en: "Reconstruct Telnet session contents",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_27",
        title: "FTP流量分析",
        handler: "flows.ftp",
        category: "flow",
        description: "FTP 账号密码、命令与传输文件",
        default: false,
        needs: &[],
        title_en: "FTP analysis",
        description_en: "FTP credentials, commands and transferred files",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_37",
        title: "MYSQL数据分析",
        handler: "flows.mysql",
        category: "flow",
        description: "MySQL 握手认证、查询与结果集、LOAD DATA/LOAD_FILE 文件内容",
        default: false,
        needs: &[],
        title_en: "MySQL analysis",
        description_en: "MySQL handshake authentication, queries, result sets and LOAD DATA/LOAD_FILE contents",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_28",
        title: "SMTP流量分析",
        handler: "flows.smtp",
        category: "flow",
        description: "SMTP MIME 与附件还原、投递链；同时解析 IMAP / POP3 命令与附件",
        default: false,
        needs: &[],
        title_en: "Mail protocol analysis",
        description_en: "SMTP MIME/attachment and delivery chain recovery plus IMAP/POP3 commands and attachments",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_23",
        title: "DNS流量分析",
        handler: "flows.dns",
        category: "flow",
        description: "DNS 查询与隐蔽隧道检测：分块按序重组（base32/base64/hex）、隧道时间线与解码数据落盘",
        default: false,
        needs: &[],
        title_en: "DNS analysis",
        description_en: "DNS queries and covert tunnel detection with ordered base32/base64/hex chunk reassembly, timeline and decoded output",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_41",
        title: "4G/5G通信协议分析",
        handler: "flows.gtp",
        category: "flow",
        description: "GTP 隧道与错误 TEID 检测",
        default: false,
        needs: &[],
        title_en: "4G/5G (GTP) analysis",
        description_en: "GTP tunnels and wrong-TEID detection",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_35",
        title: "UDP流分析（混乱数据多）",
        handler: "flows.udp",
        category: "flow",
        description: "UDP 会话与载荷提取",
        default: false,
        needs: &[],
        title_en: "UDP flow analysis",
        description_en: "UDP conversations and payload extraction",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_33",
        title: "TCP流分析（混乱数据多）",
        handler: "flows.tcp",
        category: "flow",
        description: "TCP 流重组与内容提取",
        default: false,
        needs: &[],
        title_en: "TCP flow analysis",
        description_en: "TCP stream reassembly and content extraction",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_66",
        title: "端口扫描与行为画像",
        handler: "flows.scan",
        category: "flow",
        description: "识别 SYN 半开扫描、全连接扫描与批量端口探测（IPv4/IPv6），输出源→目标、端口集合、探针数、速率与置信度",
        default: false,
        needs: &[],
        title_en: "Port scan & host profiling",
        description_en: "Detect SYN half-open scans, connect scans and bulk port probes with source/target, port set, probe count, rate and confidence",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_67",
        title: "SNMP流量分析",
        handler: "snmp.analyze",
        category: "flow",
        description: "解析 SNMP v1/v2c/v3：community 凭据、PDU 类型、OID/值、SNMPv3 USM 用户与认证/加密标志、Trap 目标及请求-响应配对",
        default: false,
        needs: &[],
        title_en: "SNMP analysis",
        description_en: "Analyse SNMP v1/v2c/v3: community credentials, PDU types, OIDs/values, SNMPv3 USM users and auth/priv flags, trap targets and request-response pairing",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_44",
        title: "ARP协议分析",
        handler: "arp.analyze",
        category: "flow",
        description: "ARP 流量、IP/MAC 冲突与异常字段分析",
        default: false,
        needs: &[],
        title_en: "ARP analysis",
        description_en: "ARP traffic, IP/MAC conflicts and anomalous fields",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_29",
        title: "工控协议mms分析",
        handler: "ics.summary",
        category: "ics",
        description: "MMS 协议会话概览",
        default: false,
        needs: &[],
        title_en: "MMS analysis",
        description_en: "MMS session overview",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_11",
        title: "工控协议modbus分析",
        handler: "ics.modbus",
        category: "ics",
        description: "Modbus 功能码、地址与异常帧检测",
        default: false,
        needs: &[],
        title_en: "Modbus analysis",
        description_en: "Modbus function codes, addresses and exception frames",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_12",
        title: "工控协议iec60870分析",
        handler: "ics.iecd",
        category: "ics",
        description: "IEC 60870-5-104 类型标识、传送原因与会话概览",
        default: false,
        needs: &[],
        title_en: "IEC 60870-5-104 analysis",
        description_en: "IEC 60870-5-104 type IDs, cause of transmission and session overview",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_13",
        title: "工控协议mqtt分析",
        handler: "ics.mqtt",
        category: "ics",
        description: "MQTT 主题与消息提取",
        default: false,
        needs: &[],
        title_en: "MQTT analysis",
        description_en: "MQTT topics and message extraction",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_22",
        title: "工控协议omron分析",
        handler: "ics.omron",
        category: "ics",
        description: "OMRON FINS 会话概览",
        default: false,
        needs: &[],
        title_en: "OMRON FINS analysis",
        description_en: "OMRON FINS session overview",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_14",
        title: "工控协议s7comm分析",
        handler: "ics.s7comm",
        category: "ics",
        description: "S7comm 读写请求分析",
        default: false,
        needs: &[],
        title_en: "S7comm analysis",
        description_en: "S7comm read/write request analysis",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_38",
        title: "工控协议goose分析",
        handler: "ics.goose",
        category: "ics",
        description: "GOOSE 报文概览",
        default: false,
        needs: &[],
        title_en: "GOOSE analysis",
        description_en: "GOOSE message overview",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_16",
        title: "USB-键盘流量分析",
        handler: "usb.keyboard",
        category: "usb",
        description: "USB HID 键盘按键还原",
        default: false,
        needs: &[],
        title_en: "USB keyboard analysis",
        description_en: "Reconstruct USB HID keyboard keystrokes",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_17",
        title: "USB-鼠标流量分析",
        handler: "usb.mouse",
        category: "usb",
        description: "USB HID 鼠标轨迹还原",
        default: false,
        needs: &[],
        title_en: "USB mouse analysis",
        description_en: "Reconstruct USB HID mouse movement",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_40",
        title: "EV3数据提取",
        handler: "misc.ev3",
        category: "usb",
        description: "LEGO EV3 蓝牙数据还原",
        default: false,
        needs: &[],
        title_en: "EV3 data extraction",
        description_en: "Reconstruct LEGO EV3 Bluetooth data",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_21",
        title: "蓝牙流量分析",
        handler: "flows.bluetooth",
        category: "wireless",
        description: "Bluetooth/BTHCI 协议概览",
        default: false,
        needs: &[],
        title_en: "Bluetooth analysis",
        description_en: "Bluetooth/BTHCI protocol overview",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_18",
        title: "无线流量暴力破解",
        handler: "wifi.crack",
        category: "wireless",
        description: "WPA/WPA2 握手包字典破解（需要 aircrack-ng）；提供 PSK 时可解密数据帧并把明文交回 HTTP/DNS/凭据分析",
        default: false,
        needs: &["aircrack"],
        title_en: "Wi-Fi handshake cracking",
        description_en: "WPA/WPA2 handshake dictionary cracking (aircrack-ng) and, with a PSK, CCMP data-frame decryption feeding the HTTP/DNS/credential features",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_24",
        title: "TLS流量解密",
        handler: "tls.decrypt",
        category: "tls",
        description: "解密 TLS/QUIC 流量，提取证书链、KeyUpdate、HTTP/2、WebSocket、HTTP/3 与明文凭据",
        default: false,
        needs: &[],
        title_en: "TLS decryption",
        description_en: "Decrypt TLS/QUIC traffic and extract certificate chains, KeyUpdate, HTTP/2, WebSocket, HTTP/3 and plaintext credentials",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_47",
        title: "RDP流量重放",
        handler: "rdp.handler",
        category: "rdp",
        description: "用私钥/Key log 解密 RDP 会话并生成重放文件",
        default: false,
        needs: &["pyrdp_player"],
        title_en: "RDP replay",
        description_en: "Decrypt RDP sessions with a private key/keylog and generate replay files",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_36",
        title: "SCSI传输数据提取",
        handler: "misc.scsi",
        category: "misc",
        description: "SCSI 读写数据提取",
        default: false,
        needs: &[],
        title_en: "SCSI data extraction",
        description_en: "SCSI read/write data extraction",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_31",
        title: "IPID数据分析（通常关闭）",
        handler: "misc.ipid",
        category: "misc",
        description: "IP ID 字段的隐蔽信道分析",
        default: false,
        needs: &[],
        title_en: "IP ID analysis (usually off)",
        description_en: "Covert channel analysis of the IP ID field",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_48",
        title: "LDAP流量分析",
        handler: "ldap.analyze",
        category: "flow",
        description: "LDAP 绑定凭据/SASL 机制、查询 base/filter、条目属性（AD 账号等）与 StartTLS 告警",
        default: false,
        needs: &[],
        title_en: "LDAP analysis",
        description_en: "LDAP bind credentials, SASL mechanisms, search base/filters, entry attributes (AD accounts) and StartTLS alerts",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_49",
        title: "SMB流量分析",
        handler: "smb.analyze",
        category: "flow",
        description: "SMB2/3 共享与会话、NTLM 身份、文件读写还原落盘、加密/压缩告警",
        default: false,
        needs: &[],
        title_en: "SMB analysis",
        description_en: "SMB2/3 shares, sessions, NTLM identities, file read/write recovery and encryption/compression alerts",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_50",
        title: "MongoDB流量分析",
        handler: "mongodb.analyze",
        category: "flow",
        description: "OP_MSG 命令与集合、SCRAM 认证交换、GridFS 文件还原落盘",
        default: false,
        needs: &[],
        title_en: "MongoDB analysis",
        description_en: "OP_MSG commands and collections, SCRAM authentication exchanges and GridFS file recovery",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_51",
        title: "PostgreSQL流量分析",
        handler: "postgres.analyze",
        category: "flow",
        description: "查询语句与参数、结果摘要、明文口令消息与 COPY 数据",
        default: false,
        needs: &[],
        title_en: "PostgreSQL analysis",
        description_en: "Queries and parameters, result summaries, cleartext password messages and COPY data",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_52",
        title: "Redis流量分析",
        handler: "redis.analyze",
        category: "flow",
        description: "RESP 命令、AUTH/ACL 凭据、敏感键读取与写入值摘要（支持非标准端口）",
        default: false,
        needs: &[],
        title_en: "Redis analysis",
        description_en: "RESP commands, AUTH/ACL credentials, sensitive key reads and written values (non-standard ports supported)",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_53",
        title: "SSH流量分析",
        handler: "ssh.analyze",
        category: "flow",
        description: "SSH 版本交换、KEXINIT 算法协商、userauth 用户名/方法/口令与爆破时间线",
        default: false,
        needs: &[],
        title_en: "SSH analysis",
        description_en: "SSH version exchange, KEXINIT negotiation, userauth usernames/methods/passwords and brute force timeline",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_54",
        title: "日志证据关联",
        handler: "forensics.log_import",
        category: "misc",
        description: "导入 Suricata eve.json / Zeek 日志，归一化为统一事件模型并与流量发现按 IP/端口关联（log_path 或 log_text 参数）",
        default: false,
        needs: &[],
        title_en: "Log evidence correlation",
        description_en: "Import Suricata eve.json / Zeek logs, normalise them into a common event model and correlate with capture findings by IP/port",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_55",
        title: "Meterpreter会话分析",
        handler: "meterpreter.analyze",
        category: "c2",
        description: "Meterpreter/metsvc TCP TLV 会话识别，提取命令 ID、字符串参数与时间线",
        default: false,
        needs: &[],
        title_en: "Meterpreter session analysis",
        description_en: "Identify Meterpreter/metsvc TCP TLV sessions and extract command IDs, string parameters and a timeline",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_56",
        title: "Sliver/meterpreter C2扩展",
        handler: "c2ext.analyze",
        category: "c2",
        description: "Sliver HTTP/DNS/mTLS beacon 识别与 meterpreter staging/加密传输分析；可用 sliver_session_key / meterpreter_symkey 解密会话载荷（sliver_dns_domain 指定已知 DNS beacon 域名）",
        default: false,
        needs: &[],
        title_en: "Sliver/meterpreter C2 extended analysis",
        description_en: "Identify Sliver HTTP/DNS/mTLS beacons and meterpreter staging/encrypted transport; decrypt session payloads with the sliver_session_key / meterpreter_symkey parameters (sliver_dns_domain lists known DNS beacon domains)",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_57",
        title: "SMB加密链路智能串联",
        handler: "smb_intel.analyze",
        category: "flow",
        description: "完整链路自动化：NTLM 账号 → 候选密码注入/离线验证 → SMB3 解密 → 导出文件 → 熵识别疑似加密 → 提示 flag；候选耗尽时自动回退/提示 hashcat",
        default: false,
        needs: &[],
        title_en: "SMB encrypted-chain intelligence",
        description_en: "Automate the full chain: NTLM accounts → candidate password injection/offline verify → SMB3 decrypt → file export → entropy-based encryption detection → flag hint; falls back to hashcat when exhausted",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_58",
        title: "NTLM密码离线验证",
        handler: "ntlm_verify.verify",
        category: "auth",
        description: "无 hashcat 时直接验证/枚举 NetNTLMv2 密码（受控短枚举，默认不强攻）；未命中提示 hashcat -m 5600 / -m 5500",
        default: false,
        needs: &[],
        title_en: "NTLM password offline verify",
        description_en: "Verify/enumerate NetNTLMv2 passwords without hashcat (bounded short enumeration, no brute by default); otherwise hint hashcat -m 5600/5500",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_59",
        title: "OpenSSL加密文件分析",
        handler: "openssl_file.detect_encrypted_files",
        category: "tls",
        description: "识别 openssl enc 加密文件（Salted__/Base64 信封、熵值与特征），支持 EVP_BytesToKey/PBKDF2、-iter/-saltlen、-md sha256、-a/-A Base64、-z、原始 key/IV 解密并自动扫 flag；自动跳过 Fnet 生成的明文/报告工件",
        default: false,
        needs: &[],
        title_en: "OpenSSL encrypted-file analysis",
        description_en: "Detect openssl enc files (Salted__/Base64 envelopes, entropy and signatures); EVP_BytesToKey/PBKDF2, iter/saltlen, sha256, Base64, zlib, raw key/IV decryption with flag scan; skip generated artifacts",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_60",
        title: "SMB密码候选生成",
        handler: "smb_password.analyze",
        category: "auth",
        description: "从账号/域名/共享/文件名及弱口令字典派生密码候选，支持路径字典与受控暴力枚举，供 NTLM 验证与 SMB3 解密复用",
        default: false,
        needs: &[],
        title_en: "SMB password candidate generation",
        description_en: "Derive password candidates from accounts/domains/shares/filenames plus a weak-password dictionary, with path wordlists and bounded brute force",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_61",
        title: "日志概览与时间线",
        handler: "logs.summary",
        category: "log",
        description: "解析 .log/.txt/.jsonl/.csv 文本日志：格式识别、时间范围、级别与来源分布、字段覆盖率、事件时间线与字段统计落盘",
        default: false,
        needs: &[],
        title_en: "Log overview & timeline",
        description_en: "Parse text logs (.log/.txt/.jsonl/.csv): format detection, time range, levels/sources, field coverage and an event timeline",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_62",
        title: "日志字段与实体统计",
        handler: "logs.entities",
        category: "log",
        description: "按客户端/账号/IP/主机等维度统计活动量、失败次数、失败率与活跃时段",
        default: false,
        needs: &[],
        title_en: "Log entity profiles",
        description_en: "Activity, failure count/rate and active window per client/account/IP/host dimension",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_63",
        title: "日志失败与异常检测",
        handler: "logs.anomalies",
        category: "log",
        description: "失败/认证错误关键字、失败率异常实体、事件突增时间桶与低频异常字段值；可用 log_fail_regex / log_fail_threshold / log_fail_ratio 调整",
        default: false,
        needs: &[],
        title_en: "Log failure & anomaly detection",
        description_en: "Failure/auth-error keywords, suspicious entities, activity bursts and rare field values; tune with log_fail_regex / log_fail_threshold / log_fail_ratio",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_64",
        title: "日志IOC与敏感信息",
        handler: "logs.iocs",
        category: "log",
        description: "从日志提取 flag、凭据、哈希、URL、域名、邮箱、密钥标识与公网/内网 IP 清单，命中写入结构化结果",
        default: false,
        needs: &[],
        title_en: "Log IOCs & sensitive data",
        description_en: "Extract flags, credentials, hashes, URLs, domains, emails, key IDs and public/private IP inventory into structured findings",
        shardable: false,
    },
    Feature {
        checkbox: "checkBox_65",
        title: "跨源日志关联与执行溯源",
        handler: "audit.correlate",
        category: "log",
        description: "识别容器/主机高危执行命令（下载执行、管道 shell、base64 解码、反弹 shell、nsenter/容器 socket 逃逸、持久化等），并按时间窗口与 log_extra_paths 指定的其它日志做跨源关联，输出“执行侧实体 IP ↔ 关联侧成功记录实体 IP”的关联对（audit_timeline.csv / audit_correlations.csv）",
        default: false,
        needs: &[],
        title_en: "Cross-source log correlation & exec tracing",
        description_en: "Flag risky container/host commands (download-and-execute, piped shells, base64 decode, reverse shells, nsenter/container-socket escapes, persistence) and correlate them by time window with logs from log_extra_paths, emitting exec-side ↔ matched-side entity IP pairs",
        shardable: false,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preset {
    pub id: &'static str,
    pub title: &'static str,
    pub title_en: &'static str,
    pub description: &'static str,
    pub description_en: &'static str,
    pub features: &'static [&'static str],
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "web",
        title: "Web 攻击排查",
        title_en: "Web attack triage",
        description: "HTTP 提取、下载文件、Shiro/Webshell 与 SQL 盲注排查组合",
        description_en: "HTTP extraction, downloaded files, Shiro/Webshell and blind SQL injection triage",
        features: &[
            "checkBox_10",
            "checkBox_30",
            "checkBox_32",
            "checkBox_42",
            "checkBox_26",
            "checkBox_46",
            "checkBox_34",
            "checkBox_43",
            "checkBox_39",
        ],
    },
    Preset {
        id: "creds",
        title: "凭据与横向移动",
        title_en: "Credentials & lateral movement",
        description: "NTLM、Kerberos、协议凭据与密码候选提取，覆盖 WinRM/SMB 横向移动",
        description_en: "NTLM, Kerberos, protocol credentials and password candidates across WinRM/SMB lateral movement",
        features: &[
            "checkBox_10",
            "checkBox_30",
            "checkBox_39",
            "checkBox_45",
            "checkBox_48",
            "checkBox_49",
            "checkBox_50",
            "checkBox_51",
            "checkBox_52",
            "checkBox_53",
            "checkBox_57",
            "checkBox_58",
            "checkBox_60",
            "checkBox_43",
        ],
    },
    Preset {
        id: "c2",
        title: "C2 与远控",
        title_en: "C2 & remote access",
        description: "Cobalt Strike、Meterpreter/Sliver 远控识别与解密，结合 HTTP/NTLM/WinRM 线索",
        description_en: "Cobalt Strike, Meterpreter/Sliver C2 detection and decryption with HTTP/NTLM/WinRM clues",
        features: &[
            "checkBox_10",
            "checkBox_30",
            "checkBox_15",
            "checkBox_55",
            "checkBox_56",
            "checkBox_39",
            "checkBox_43",
            "checkBox_45",
        ],
    },
    Preset {
        id: "ics",
        title: "工控与物联",
        title_en: "ICS & IoT",
        description: "工控协议（Modbus/S7comm/MMS 等）、USB 外设与无线蓝牙分析组合",
        description_en: "Industrial protocols (Modbus/S7comm/MMS etc.), USB peripherals and wireless/Bluetooth analysis",
        features: &[
            "checkBox_10",
            "checkBox_11",
            "checkBox_12",
            "checkBox_13",
            "checkBox_14",
            "checkBox_22",
            "checkBox_29",
            "checkBox_38",
            "checkBox_67",
            "checkBox_16",
            "checkBox_17",
            "checkBox_21",
            "checkBox_18",
        ],
    },
    Preset {
        id: "logs",
        title: "日志审计",
        title_en: "Log audit",
        description: "日志概览、实体统计、异常检测、IOC 与跨源执行溯源",
        description_en: "Log overview, entity stats, anomaly detection, IOCs and cross-source execution tracing",
        features: &[
            "checkBox_61",
            "checkBox_62",
            "checkBox_63",
            "checkBox_64",
            "checkBox_65",
        ],
    },
    Preset {
        id: "full",
        title: "全量深度分析",
        title_en: "Full deep analysis",
        description: "启用全部 57 个功能，适合不确定输入类型时做全量深度排查",
        description_en: "Enable all 57 features for exhaustive deep triage when the input type is uncertain",
        features: &[
            "checkBox_10",
            "checkBox_30",
            "checkBox_32",
            "checkBox_42",
            "checkBox_26",
            "checkBox_46",
            "checkBox_34",
            "checkBox_15",
            "checkBox_43",
            "checkBox_39",
            "checkBox_45",
            "checkBox_20",
            "checkBox_19",
            "checkBox_27",
            "checkBox_37",
            "checkBox_28",
            "checkBox_23",
            "checkBox_41",
            "checkBox_35",
            "checkBox_33",
            "checkBox_66",
            "checkBox_67",
            "checkBox_44",
            "checkBox_29",
            "checkBox_11",
            "checkBox_12",
            "checkBox_13",
            "checkBox_22",
            "checkBox_14",
            "checkBox_38",
            "checkBox_16",
            "checkBox_17",
            "checkBox_40",
            "checkBox_21",
            "checkBox_18",
            "checkBox_24",
            "checkBox_47",
            "checkBox_36",
            "checkBox_31",
            "checkBox_48",
            "checkBox_49",
            "checkBox_50",
            "checkBox_51",
            "checkBox_52",
            "checkBox_53",
            "checkBox_54",
            "checkBox_55",
            "checkBox_56",
            "checkBox_57",
            "checkBox_58",
            "checkBox_59",
            "checkBox_60",
            "checkBox_61",
            "checkBox_62",
            "checkBox_63",
            "checkBox_64",
            "checkBox_65",
        ],
    },
];

pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|preset| preset.id == id)
}

pub fn preset_features(id: &str) -> Option<&'static [&'static str]> {
    preset(id).map(|preset| preset.features)
}

pub fn preset_dict(preset: &Preset) -> Value {
    json!({
        "id": preset.id,
        "title": preset.title,
        "title_en": preset.title_en,
        "description": preset.description,
        "description_en": preset.description_en,
        "features": preset.features,
        "count": preset.features.len(),
    })
}

pub fn by_checkbox(checkbox: &str) -> Option<&'static Feature> {
    FEATURES.iter().find(|f| f.checkbox == checkbox)
}

pub fn by_handler(handler: &str) -> Option<&'static Feature> {
    FEATURES.iter().find(|f| f.handler == handler)
}

pub fn category(key: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.key == key)
}

pub fn features_in_category(key: &str) -> Vec<&'static Feature> {
    FEATURES.iter().filter(|f| f.category == key).collect()
}

/// Default checkbox selection for an input kind: 2 capture defaults or
/// every feature of the ``log`` category (5 features).
pub fn default_features_for(kind: &str) -> Vec<&'static str> {
    if kind.trim().eq_ignore_ascii_case("log") {
        FEATURES
            .iter()
            .filter(|f| f.category == "log")
            .map(|f| f.checkbox)
            .collect()
    } else {
        FEATURES
            .iter()
            .filter(|f| f.default)
            .map(|f| f.checkbox)
            .collect()
    }
}

pub fn feature_dict(feature: &Feature) -> Value {
    json!({
        "checkbox": feature.checkbox,
        "title": feature.title,
        "title_en": if feature.title_en.is_empty() { feature.title } else { feature.title_en },
        "handler": feature.handler,
        "category": feature.category,
        "description": feature.description,
        "description_en": if feature.description_en.is_empty() { feature.description } else { feature.description_en },
        "default": feature.default,
        "needs": feature.needs,
        "shardable": feature.shardable,
    })
}

pub fn category_dict(category: &Category) -> Value {
    json!({
        "key": category.key,
        "name": category.name,
        "name_en": category.name_en,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_match_python_registry() {
        assert_eq!(FEATURES.len(), 57);
        assert_eq!(CATEGORIES.len(), 14);
        assert_eq!(FEATURES.iter().filter(|f| f.default).count(), 2);
        assert_eq!(default_features_for("log").len(), 5);
        assert_eq!(default_features_for("pcap"), vec!["checkBox_10", "checkBox_30"]);
        assert_eq!(
            default_features_for("log"),
            vec!["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64", "checkBox_65"]
        );
    }

    #[test]
    fn checkboxes_and_handlers_are_unique() {
        let mut boxes: Vec<&str> = FEATURES.iter().map(|f| f.checkbox).collect();
        boxes.sort_unstable();
        boxes.dedup();
        assert_eq!(boxes.len(), FEATURES.len());
        let mut handlers: Vec<&str> = FEATURES.iter().map(|f| f.handler).collect();
        handlers.sort_unstable();
        handlers.dedup();
        assert_eq!(handlers.len(), FEATURES.len());
    }

    #[test]
    fn every_category_is_used_and_known() {
        let keys: Vec<&str> = CATEGORIES.iter().map(|c| c.key).collect();
        for feature in FEATURES {
            assert!(keys.contains(&feature.category), "{}", feature.checkbox);
        }
        for key in &keys {
            assert!(!features_in_category(key).is_empty(), "{}", key);
        }
    }

    #[test]
    fn lookups_work() {
        let feature = by_checkbox("checkBox_10").expect("checkBox_10");
        assert_eq!(feature.handler, "text_scan.keyword_scan");
        assert_eq!(by_handler("http.extract").unwrap().checkbox, "checkBox_30");
        assert!(by_checkbox("nope").is_none());
        assert_eq!(category("log").unwrap().name, "日志分析");
        let dict = feature_dict(feature);
        assert_eq!(dict["title_en"], "Keyword scan");
        assert_eq!(dict["default"], true);
    }

    #[test]
    fn needs_reference_known_tools() {
        let known = ["tshark", "wireshark", "java", "aircrack", "hashcat",
                     "john", "foremost", "binwalk", "pcapfix", "etl2pcapng",
                     "pyrdp_player", "openssl"];
        for feature in FEATURES {
            for need in feature.needs {
                assert!(known.contains(need), "{} needs {}", feature.checkbox, need);
            }
        }
    }

    #[test]
    fn presets_have_unique_ids_and_valid_features() {
        assert_eq!(PRESETS.len(), 6);
        let ids: Vec<&str> = PRESETS.iter().map(|preset| preset.id).collect();
        assert_eq!(ids, vec!["web", "creds", "c2", "ics", "logs", "full"]);
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), PRESETS.len());
        for preset in PRESETS {
            assert!(!preset.title.is_empty(), "{} title", preset.id);
            assert!(!preset.title_en.is_empty(), "{} title_en", preset.id);
            assert!(!preset.description.is_empty(), "{} description", preset.id);
            assert!(!preset.description_en.is_empty(), "{} description_en", preset.id);
            assert!(!preset.features.is_empty(), "{} features", preset.id);
            let mut seen = Vec::new();
            for checkbox in preset.features {
                assert!(
                    by_checkbox(checkbox).is_some(),
                    "preset {} references unknown checkbox {checkbox}",
                    preset.id
                );
                assert!(
                    !seen.contains(checkbox),
                    "preset {} repeats checkbox {checkbox}",
                    preset.id
                );
                seen.push(*checkbox);
            }
        }
        let expected_counts = [("web", 9), ("creds", 14), ("c2", 8), ("ics", 13), ("logs", 5), ("full", 57)];
        for (id, count) in expected_counts {
            assert_eq!(preset_features(id).expect(id).len(), count, "{id}");
        }
        assert!(preset_features("nope").is_none());
        let dict = preset_dict(preset("web").unwrap());
        assert_eq!(dict["id"], "web");
        assert_eq!(dict["title"], "Web 攻击排查");
        assert_eq!(dict["title_en"], "Web attack triage");
        assert_eq!(dict["count"], 9);
        assert_eq!(dict["features"].as_array().unwrap().len(), 9);
    }

    #[test]
    fn full_preset_covers_every_feature_and_counts_stay_stable() {
        assert_eq!(FEATURES.len(), 57);
        assert_eq!(CATEGORIES.len(), 14);
        assert_eq!(FEATURES.iter().filter(|feature| feature.default).count(), 2);
        assert_eq!(default_features_for("log").len(), 5);
        let full = preset_features("full").expect("full preset");
        assert_eq!(full.len(), FEATURES.len());
        let feature_ids: Vec<&str> = FEATURES.iter().map(|feature| feature.checkbox).collect();
        assert_eq!(full, feature_ids.as_slice());
        for feature in FEATURES {
            assert!(full.contains(&feature.checkbox), "{}", feature.checkbox);
        }
    }
}
