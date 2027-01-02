/* Fnet WebUI - vanilla JS, no external dependencies. */
(() => {
  "use strict";

  const TOKEN = window.FNET_TOKEN;
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (value) => String(value ?? "")
    .replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  const state = {
    meta: null,
    pcap: "",
    fileName: "",
    jobId: null,
    jobStatus: "idle",
    jobCurrent: "",
    cursor: 0,
    logs: [],
    logView: null,
    logEmptyKey: "log_empty",
    artifacts: [],
    findings: [],
    findingsVisible: [],
    findingsJob: null,
    findingsKinds: {},
    findingsDerived: false,
    findingsTruncated: false,
    // null = 默认排序（时间倒序、seq 倒序）；表头点击排序后由点击逻辑改写。
    findingsSort: null,
    findingsPage: 1,
    findingsPageSize: 100,
    findingsSelected: new Set(),
    findingsHidden: new Set(),
    findingsVisibleText: "",
    findingsVirtual: null,
    findingsBatchBusy: false,
    history: [],
    historyQuery: "",
    historyFeature: "all",
    historyStatus: "all",
    historySort: "newest",
    historyOptionCache: { feature: "", status: "" },
    features: [],
    presets: [],
    recentFeatures: [],
    reportSections: [],
    pollTimer: null,
    decodeText: "",
    textTool: "base64",
    textToolOp: "encode",
    textToolResult: null,
    textToolError: null,
    textToolBusy: false,
    textToolSeq: 0,
    jwtVerify: null,
    jwtVerifySeq: 0,
    localSeq: 0,
    featureCount: 0,
    selectedCount: 0,
    featureInputs: new Map(),
    featureMap: new Map(),
    kindLabels: {},
    jobMeta: null,
    diagnostics: { timings: {}, statuses: {}, features: [], titles: [] },
    diagnosticsBusy: false,
    fileSize: 0,
    uploading: false,
    inputKind: "",
    batch: { ids: [], jobs: [], timer: null, active: false, summary: null, drag: null },
    viz: { timeline: null, hierarchy: null, talkers: null, topology: null, topologyApi: null, zoom: null, active: null, svg: "", log: false, entityData: null, cancelDrag: null },
    tlsKeyKind: "keylog",
    language: "zh",
    featureSearch: "",
    upload: null,
    paused: false,
    liveTimer: null,
    crack: { timer: null, id: "", password: "" },
    ntlm: { timer: null, id: "", password: "" },
    commandPalette: { query: "", activeIndex: 0, shown: [], recent: [] },
  };

  const TERMINAL = new Set(["done", "error", "cancelled", "paused"]);

  // UI chrome is translated in place; capture logs and reports stay Chinese so
  // the evidence reads the same regardless of the interface language.
  const I18N = {
    zh: {
      tab_log: "分析日志", tab_findings: "分析结果", tab_artifacts: "产出文件",
      tab_batch: "批量队列", tab_viz: "统计图表", tab_history: "任务历史",
      tab_text: "文本工具", tab_about: "关于",
      menu_file: "文件", menu_stats: "统计", menu_settings: "设置",
      menu_tools: "工具", menu_special: "专项功能", menu_help: "帮助",
      search: "搜索功能 / 分类 / handler", select_all: "全选",
      features_title: "自动分析功能",
      drop_title: "拖拽流量包或日志到此处",
      drop_hint: "支持一次拖入多个文件并进入批量队列（pcap / pcapng / cap / dmp / etl，或 log / txt / jsonl / csv）",
      samples_title: "没有样本？试试内置示例",
      samples_hint: "一键加载并运行",
      sample_run_pcap: "运行示例抓包",
      sample_run_log: "运行示例日志",
      sample_running: "正在运行示例：{title}",
      sample_job_label: "示例：{title}",
      sample_unavailable: "示例文件不可用",
      sample_busy: "当前有任务正在运行，请等待完成或取消后再试",
      sample_uploading: "正在上传，请稍候…",
      sample_no_features: "示例未配置分析功能",
      use_path: "使用", start: "开始分析", pause: "暂停", cancel: "取消",
      live: "实时抓包", compare: "对比两个任务",
      compare_base: "基准任务", compare_target: "对比任务",
      compare_added: "新增", compare_removed: "消失", compare_common: "共有",
      compare_summary_counts: "基准 {base} 条，对比 {target} 条；新增 {added} 条，消失 {removed} 条，共有 {common} 条",
      compare_truncated_note: "部分分组条目超过上限，已截断",
      compare_none: "（无）",
      compare_copy: "复制摘要", compare_csv: "下载 CSV", compare_html: "下载 HTML",
      compare_markdown: "下载 Markdown",
      compare_copied: "对比摘要已复制",
      compare_copy_failed: "复制失败，请手动选择文本",
      compare_csv_downloaded: "对比 CSV 已下载",
      compare_html_downloaded: "对比 HTML 已下载",
      compare_markdown_downloaded: "对比 Markdown 已下载",
      compare_download_failed: "下载失败：{error}",
      compare_title: "对比两个任务", compare_result_title: "任务对比",
      compare_swap: "互换基准/目标",
      compare_swap_hint: "请选择两个不同任务",
      compare_filter_label: "结果筛选",
      compare_filter_all: "全部", compare_filter_added: "仅新增",
      compare_filter_removed: "仅消失", compare_filter_common: "共有",
      compare_match_count: "匹配 {shown} 条 / 共 {total} 条",
      compare_empty_all: "没有可显示的对比条目",
      compare_empty_added: "没有新增条目",
      compare_empty_removed: "没有消失条目",
      compare_empty_common: "没有共有条目",
      compare_summary_label: "对比摘要",
      settings_webshell: "Webshell 解密设置", settings_shiro: "Shiro 解密设置",
      settings_winrm: "WinRM 解密设置", settings_sql: "SQL 盲注设置",
      settings_log: "日志关联设置",
      settings_general: "通用分析设置",
      status_idle: "空闲", status_running: "运行中", status_paused: "已暂停",
      status_done: "完成", status_cancelled: "已取消", status_error: "错误",
      ann_status: "标注状态", ann_none: "无标注",
      ann_all: "全部", ann_confirmed: "已确认", ann_false_positive: "误报", ann_starred: "星标",
      ann_note: "备注", ann_save: "保存标注", ann_saved: "标注已保存",
      ann_batch_label: "批量标注", ann_batch_group_label: "批量标注选中结果",
      ann_batch_selected: "已选 {count} 条", ann_batch_none: "未选择",
      ann_batch_confirm: "标为已确认", ann_batch_false_positive: "标为误报",
      ann_batch_starred: "标为星标", ann_batch_clear: "清除标注",
      ann_batch_confirm_title: "将选中的结果标为已确认",
      ann_batch_false_positive_title: "将选中的结果标为误报",
      ann_batch_starred_title: "将选中的结果标为星标",
      ann_batch_clear_title: "清除选中结果的标注",
      ann_batch_saved: "已更新 {count} 条结果的标注",
      ann_batch_cleared: "已清除 {count} 条结果的标注",
      ann_batch_failed: "批量标注失败：{error}",
      ann_batch_no_selection: "请先勾选要标注的结果",
      ann_batch_no_job: "还没有可标注的分析任务",
      decode_panel_title: "检测到疑似编码串", decode_run: "一键解码",
      decode_copy: "复制结果", decode_cyberchef: "在 CyberChef 中打开",
      decode_cyberchef_opened: "已在浏览器中打开 CyberChef",
      decode_running: "解码中…", decode_failed: "解码失败",
      decode_no_result: "没有找到可读的解码结果。",
      decode_copied: "解码结果已复制",
      decode_copy_failed: "复制失败，请手动选择文本",
      decode_chars: "字符",
      replay_button: "生成重放脚本", replay_title: "攻击重放脚本",
      replay_running: "正在生成重放脚本…", replay_copied: "重放脚本已复制到剪贴板",
      replay_close: "关闭",
      crack_button: "用 hashcat 破解", crack_title: "hashcat 破解",
      crack_wordlist: "字典路径", crack_workload: "加速档位 (-w)",
      crack_optimized: "优化内核 -O（更快，密码长度 ≤ 31）",
      crack_force: "强制模式 --force（无 GPU / OpenCL 报错时勾选）",
      crack_timeout: "超时（秒）", crack_extra: "附加参数",
      crack_start: "开始破解", crack_stop: "停止", crack_close: "关闭",
      crack_running: "破解中…", crack_cracked: "已破解",
      crack_exhausted: "字典已跑完，未找到", crack_error: "破解失败",
      crack_cancelled: "已取消",
      crack_no_hashcat: "未找到 hashcat，请先安装或在设置中指定路径",
      crack_password: "密码", crack_copied: "密码已复制",
      ntlmcrack_button: "用 NTLM 离线破解", ntlmcrack_title: "NetNTLMv2 离线破解",
      ntlmcrack_hint: "本地 Rust 计算（hashcat 的离线回退），速度较慢；"
        + "建议填入候选口令列表，或把尝试上限设低。大量候选请改用 hashcat -m 5600。",
      ntlmcrack_candidates: "候选口令（可选，逗号/分号分隔）",
      ntlmcrack_min_len: "最小长度", ntlmcrack_max_len: "最大长度",
      ntlmcrack_alphabet: "字母表（如 ascii_letters+digits 或 abc123）",
      ntlmcrack_max_attempts: "尝试上限（次）", ntlmcrack_timeout: "超时（秒）",
      ntlmcrack_start: "开始破解", ntlmcrack_stop: "停止", ntlmcrack_close: "关闭",
      ntlmcrack_running: "破解中…", ntlmcrack_cracked: "已破解",
      ntlmcrack_exhausted: "候选已验证完毕，未找到", ntlmcrack_error: "破解失败",
      ntlmcrack_cancelled: "已取消", ntlmcrack_attempts: "已尝试",
      ntlmcrack_password: "密码", ntlmcrack_copied: "密码已复制",
      smb_decrypt_button: "解密 SMB3", smb_decrypt_title: "SMB3 解密",
      smb_decrypt_hint: "用 NT 哈希、明文密码或会话密钥还原 SMB3 加密流量。"
        + "NetNTLMv2 哈希需要先破解成密码，或直接填入 NT 哈希（32 位十六进制）。",
      smb_password: "明文密码", smb_nt_hash: "NT 哈希（32 位十六进制）",
      smb_session_key: "会话密钥（可选，十六进制）",
      smb_user: "账号（可选）", smb_domain: "域（可选）",
      smb_stream: "TCP 流（可选，留空自动）", smb_start: "开始解密",
      smb_close: "关闭", smb_running: "解密中…", smb_no_tshark: "未找到 tshark，无法解密",
      smb_need_job: "还没有可解密的分析任务",
      smb_need_secret: "请填写 NT 哈希、密码或会话密钥",
      smb_hints_recheck: "重新检测", smb_hints_prefill: "已自动填入：",
      smb_hints_saved: "线索已更新：",
      smb_hints_none: "未发现可自动填入的线索，可先运行 NTLM 验证 / SMB 密码候选，"
        + "或手工填入。",
      smb_hints_failed: "读取自动填入线索失败",
      smb_hints_from_finding: "本条结果",
      smb_hint_password: "明文密码", smb_hint_nt_hash: "NT 哈希",
      smb_hint_session_key: "会话密钥", smb_hint_user: "账号",
      smb_hint_domain: "域", smb_hint_stream: "TCP 流",
      smb_stream_short: "流", smb_keys: "会话密钥",
      smb_account_pick: "选择账号（填入其凭据与 TCP 流）",
      smb_account_none: "不选择",
      smb_ok: "SMB3 解密完成", smb_failed: "SMB3 解密失败",
      smb_result_title: "SMB3 解密结果", smb_no_result: "没有解密出任何消息",
      smb_detail_title: "SMB 分析详情", smb_detail_extra: "协议字段",
      smb_flags: "flag", smb_files: "还原文件",
      smb_field_protocol: "协议", smb_field_smb: "类型", smb_field_stream: "TCP 流",
      smb_field_client: "客户端", smb_field_server: "服务端",
      smb_field_dialect: "方言", smb_field_session_id: "会话 ID",
      smb_field_nonce: "Nonce", smb_field_transforms: "加密消息",
      smb_field_encrypted_bytes: "加密字节", smb_field_first_frame: "首个帧",
      smb_field_account: "账号", smb_field_user: "用户", smb_field_domain: "域",
      smb_field_workstation: "主机", smb_field_auth: "认证包",
      smb_field_hash: "哈希", smb_field_mode: "hashcat 模式",
      smb_field_share: "共享", smb_field_encrypted: "要求加密",
      smb_field_share_flags: "共享标志", smb_field_path: "路径",
      smb_field_name: "文件名", smb_field_size: "大小", smb_field_md5: "MD5",
      smb_field_pipe: "命名管道", smb_field_algorithm: "压缩算法",
      smb_field_original_size: "原始大小", smb_field_security_mode: "签名策略",
      smb_field_capabilities: "能力标志", smb_field_artifact: "产出文件",
      smb_encrypted_hint: "该结果来自加密流量；填入凭据后可还原明文、文件与 flag。",
      flag_bar_title: "发现 {count} 个 Flag", flag_copy: "复制",
      flag_copied: "Flag 已复制", flag_copy_failed: "复制失败，请手动选择文本",
      flag_banner_title: "Flag", flag_banner_label: "Flag：",
      payload_title: "载荷", payload_download: "下载载荷",
      payload_preview_title: "载荷预览",
      payload_preview_empty: "载荷为二进制，无文本预览",
      payload_copied: "载荷预览已复制",
      payload_copy: "复制预览",
      payload_crack: "破解", payload_crack_hide: "收起",
      payload_password: "口令",
      payload_password_ph: "题目给出的口令（留空则自动尝试常见口令）",
      payload_passwords: "候选口令",
      payload_passwords_ph: "候选口令，每行一个（可选）",
      payload_cipher: "算法", payload_digest: "摘要", payload_salted: "盐",
      payload_auto: "自动",
      payload_salted_auto: "自动",
      payload_salted_yes: "有盐（Salted__）",
      payload_salted_no: "无盐（-nosalt）",
      payload_base64: "载荷是 Base64 文本",
      payload_run: "开始破解", payload_running: "破解中…",
      payload_hit: "解密成功", payload_password_hit: "口令",
      payload_recipe: "配方", payload_saved: "已保存",
      payload_copy_plain: "复制明文",
      payload_plain_copied: "明文已复制",
      payload_download_decoded: "下载解密文件",
      payload_plaintext: "明文预览",
      payload_miss: "已尝试 {count} 种配方，未找到可读明文",
      payload_failed: "破解失败",
      payload_need_job: "还没有可破解的分析任务",
      topo_hint: "点击节点可按该端点过滤分析结果；连线按协议着色。",
      skip_to_main: "跳到主要内容",
      sidebar_toggle: "收起/展开侧栏", sidebar_title: "功能与参数",
      close_sidebar: "关闭侧栏", main_menu: "主菜单", tabs_label: "功能面板",
      search_features: "搜索分析功能", settings_title: "参数设置",
      recent_label: "最近使用", select_none: "全不选",
      presets_label: "场景预设",
      presets_applied: "已应用场景预设：{name}（{count} 项）",
      feature_empty: "没有匹配的功能",
      path_placeholder: "服务器本地路径，例如 /tmp/capture.pcapng 或 /var/log/auth.log",
      path_label: "服务器本地路径",
      drop_aria: "拖拽或选择流量包/日志文件",
      file_name_empty: "未选择输入文件",
      file_meta_empty: "选择或上传一个抓包或日志文件开始",
      tshark_ready: "tshark 就绪", tshark_missing: "tshark 缺失",
      shortcut_run: "开始分析", shortcut_search: "搜索",
      status_selected: "{count} 项已选",
      select_finding: "选择结果 {seq}", select_page: "选择本页",
      view_packet: "查看数据包 {frame}",
      sort_hint: "点击排序",
      pager_first: "首页", pager_prev: "上一页", pager_next: "下一页", pager_last: "末页",
      pager_info: "第 {page} / {pages} 页 · 本页 {count} 条",
      pager_label: "分页",
      findings_empty_title: "暂无分析结果",
      findings_empty_hint: "任务结束后，凭据、哈希、flag、导出文件等会汇总在这里。",
      findings_empty_job_title: "当前任务没有结构化结果",
      findings_empty_job_hint: "启用 HTTP 提取、NTLM、关键字或 Webshell 等功能后会显示在这里。",
      findings_no_match_title: "没有匹配的结果",
      findings_no_match_hint: "试试调整关键字或筛选条件。",
      findings_loading: "正在加载分析结果…",
      col_kind: "类别", col_level: "级别", col_frame: "帧", col_time: "时间",
      col_feature: "功能", col_summary: "摘要", col_detail: "详情",
      level_debug: "调试", level_info: "信息", level_good: "成功",
      level_warn: "警告", level_error: "错误",
      refresh: "刷新", copy_page: "复制本页", copy_selected: "复制选中",
      columns: "列显示", export_csv: "导出 CSV", export_json: "下载 JSON",
      findings_json_downloaded: "分析结果 JSON 已下载",
      findings_json_failed: "下载 JSON 失败：{error}",
      findings_search_ph: "搜索摘要 / 详情 / 帧 / 功能",
      findings_search_label: "搜索分析结果",
      all_kinds: "全部类别", all_levels: "全部级别",
      findings_kind_label: "结果类别", findings_level_label: "结果级别",
      findings_annotation_label: "标注状态", findings_annotation_title: "按标注状态筛选",
      page_size_label: "每页条数", page_size_50: "50 条/页", page_size_100: "100 条/页",
      page_size_200: "200 条/页", page_size_500: "500 条/页",
      frame_placeholder: "帧号", frame_jump_label: "跳转帧号", jump_frame: "跳转帧",
      log_search_ph: "搜索日志（支持正则）", log_search_label: "搜索日志",
      log_only_match: "仅显示匹配",
      log_level_label: "日志级别", log_level_all: "全部级别", log_level_good: "成功",
      log_level_info: "信息", log_level_warn: "警告", log_level_error: "错误",
      log_level_debug: "调试", log_auto_scroll: "自动滚动",
      clear_log: "清空", download_log: "下载日志",
      log_frame_hint: "帧号可点击定位",
      log_empty: "暂无日志。选择一个输入文件和功能后点击“开始分析”。",
      diagnostics_title: "运行诊断", diagnostics_hint: "按耗时降序排列",
      diagnostics_list_label: "功能耗时列表",
      diagnostics_summary: "{count} 个功能 · 总耗时 {total}",
      diagnostics_total: "总耗时 {total}",
      diagnostics_ms_unit: "ms",
      diagnostics_copy: "复制诊断",
      diagnostics_download_json: "下载 JSON",
      diagnostics_download_csv: "下载 CSV",
      diagnostics_copy_aria: "复制诊断摘要",
      diagnostics_json_aria: "下载诊断 JSON",
      diagnostics_csv_aria: "下载诊断 CSV",
      diagnostics_status_summary_label: "状态汇总",
      diagnostics_status_done: "完成",
      diagnostics_status_error: "失败",
      diagnostics_status_skipped: "跳过",
      diagnostics_status_other: "其他",
      diagnostics_slowest: "最慢",
      diagnostics_slowest_title: "耗时最长的功能",
      diagnostics_copied: "诊断摘要已复制",
      diagnostics_copy_failed: "复制失败，请手动选择文本",
      diagnostics_json_downloaded: "诊断 JSON 已下载",
      diagnostics_csv_downloaded: "诊断 CSV 已下载",
      diagnostics_export_failed: "导出诊断失败：{error}",
      diagnostics_empty: "当前任务没有诊断数据",
      diagnostics_copy_job_id: "任务 ID",
      diagnostics_copy_job_name: "任务名称",
      diagnostics_copy_total: "总耗时",
      diagnostics_copy_features: "功能数",
      diagnostics_copy_status: "状态汇总",
      diagnostics_copy_breakdown: "功能耗时（按耗时降序）",
      log_cleared: "日志已清空。",
      log_load_earlier: "加载更早",
      log_jump_latest: "回到最新",
      log_jump_latest_count: "回到最新（+{count} 行）",
      log_new_lines: "有 {count} 条新日志",
      log_count_window: "显示第 {start}–{end} 行 · 匹配 {matched} / 共 {total} 行",
      log_count_window_paged: "显示第 {start}–{end} 行 · 匹配 {matched} / 共 {total} 行 · 每页最多 {limit} 行",
      log_count_nomatch: "匹配 0 / 共 {total} 行",
      log_window_hint: "为保持流畅，日志区每页最多渲染 {limit} 行；搜索过滤、复制和下载仍处理全部日志。",
      copy_log: "复制日志",
      log_copied: "日志已复制",
      log_copy_failed: "复制失败，请手动选择文本",
      artifacts_empty_title: "暂无产出文件",
      artifacts_empty_hint: "当前任务还没有产出文件。",
      artifact_download: "下载", download_all: "打包下载全部",
      batch_empty_title: "还没有批量任务",
      batch_empty_hint: "把多个抓包或日志拖入左侧区域即可排队分析。",
      batch_col_status: "状态", batch_col_file: "文件", batch_col_progress: "进度",
      batch_col_actions: "操作",
      batch_log: "日志", batch_report: "报告", batch_cancel: "取消",
      batch_concurrency: "并发", batch_pause_queue: "暂停队列", batch_resume_queue: "继续队列",
      batch_merge: "合并报告", batch_clear: "清空已完成",
      batch_hint: "把多个抓包或日志拖入左侧区域即可排队分析；排队中的任务可拖拽调整顺序，运行中的任务可取消。合并报告会把选中或全部任务汇总为一个 Markdown/HTML 文档。",
      batch_summary: "共 {total} 个 · 运行 {running} · 排队 {queued} · 完成 {done} · 失败 {error} · 并发 {concurrency}",
      batch_paused_suffix: " · 已暂停",
      history_empty_title: "还没有历史任务",
      history_empty_hint: "完成一次分析后会自动记录。",
      history_view: "查看报告", history_rerun: "重跑", history_delete: "删除",
      history_report_title: "任务报告",
      report_copy: "复制报告",
      report_copied: "报告已复制",
      report_copy_failed: "复制失败，请手动选择文本",
      report_copy_empty: "没有可复制的报告内容",
      report_download_html: "下载 HTML",
      report_download_markdown: "下载 Markdown",
      report_html_downloaded: "HTML 报告已下载",
      report_markdown_downloaded: "Markdown 报告已下载",
      report_download_failed: "报告下载失败：{error}",
      history_search_ph: "搜索任务名 / ID / 功能 / 参数",
      history_search_label: "搜索历史任务",
      history_search_clear: "清除搜索",
      history_toolbar_label: "搜索与筛选历史任务",
      history_filter_feature_label: "按功能过滤",
      history_filter_feature_all: "全部功能",
      history_filter_status_label: "按状态过滤",
      history_filter_status_all: "全部状态",
      history_sort_label: "排序方式",
      history_sort_newest: "最新优先",
      history_sort_oldest: "最早优先",
      history_sort_name: "按名称",
      history_sort_findings: "按结果数",
      history_count: "显示 {shown} / {total} 条",
      history_no_match_title: "没有匹配的历史任务",
      history_no_match_hint: "调整搜索关键字或筛选条件，或清除筛选查看全部。",
      history_clear_filters: "清除筛选",
      viz_loading: "正在统计…",
      viz_metric_label: "统计维度", viz_metric_bytes: "按字节", viz_metric_frames: "按帧数",
      viz_buckets_label: "时间桶数量", viz_buckets_30: "30 桶", viz_buckets_60: "60 桶",
      viz_buckets_120: "120 桶",
      viz_refresh: "刷新图表", viz_zoom_reset: "重置缩放",
      viz_export_svg: "导出 SVG", viz_export_png: "导出 PNG",
      viz_export_csv: "导出 CSV",
      viz_export_csv_title: "导出当前时间线为 CSV",
      viz_export_csv_downloaded: "时间线 CSV 已导出",
      viz_export_csv_failed: "时间线 CSV 导出失败：{error}",
      viz_export_csv_empty: "当前没有可导出的时间线数据",
      drill_copy: "复制",
      drill_copy_aria: "复制弹窗文本",
      drill_copied: "内容已复制",
      drill_copy_failed: "复制失败，请手动选择文本",
      drill_copy_empty: "没有可复制的内容",
      drill_csv: "下载 CSV",
      drill_csv_aria: "下载为 CSV 文件",
      drill_csv_downloaded: "CSV 已下载",
      drill_json: "下载 JSON",
      drill_json_aria: "下载为 JSON 文件",
      drill_json_downloaded: "JSON 已下载",
      drill_export_failed: "导出失败：{error}",
      drill_export_empty: "没有可导出的数据",
      viz_hint: "时间线支持滚轮缩放与拖拽框选；键盘可用左右方向键选择时间桶，Enter/空格打开该桶数据包（缩放后方向键平移、Shift+方向键选择，+/- 缩放、0/Home 重置、Esc 取消缩放）。点击协议条可下钻到对应数据包。",
      viz_timeline: "流量时间线", viz_topology: "会话拓扑", viz_protocols: "协议分层",
      viz_talkers: "Top 会话", viz_talkers_log: "Top 实体",
      viz_timeline_zoom: "当前显示 {shown}/{total} 个时间桶（滚轮缩放，拖拽框选，双击重置）",
      viz_timeline_keyboard: "方向键选择时间桶，Enter/空格下钻数据包；缩放后方向键平移，Shift+方向键选择；+/- 缩放，0/Home 重置，Esc 取消缩放",
      viz_timeline_bucket: "第 {index}/{total} 个时间桶：{time}s，{frames} {unit}，{bytes}",
      viz_timeline_bucket_hint: "按 Enter 或空格打开该时间桶的数据包",
      viz_timeline_live: "{bucket}。{hint}",
      viz_timeline_empty: "选择一个流量包后点击“刷新图表”。",
      viz_topology_empty: "刷新图表后显示 IP 会话拓扑。",
      viz_no_data: "尚无数据", viz_no_timeline: "没有时间线数据",
      viz_no_topology: "没有可用的会话拓扑",
      viz_entity_title: "实体统计", viz_entity_dim_title: "实体维度（来自当前日志的可用字段）",
      viz_entity_refresh: "刷新", viz_entity_empty: "没有实体统计数据",
      text_title: "文本 / 编码工具",
      decode_input_ph: "粘贴 Base64 / Hex / URL 编码 / 密文…",
      decode_input_label: "待解码文本",
      decode_output_empty: "解码结果会显示在这里",
      text_utility_title: "编码 / 哈希工具",
      text_utility_label: "编码与哈希工具",
      text_tool_tabs_label: "选择文本工具",
      text_tool_ops_label: "操作模式",
      text_tool_base64: "Base64", text_tool_url: "URL", text_tool_hex: "Hex",
      text_tool_rot13: "ROT13", text_tool_json: "JSON",
      text_tool_sha1: "SHA-1", text_tool_sha256: "SHA-256",
      text_tool_jwt: "JWT", text_tool_jwt_aria: "JWT 解码工具",
      text_tool_op_encode: "编码", text_tool_op_decode: "解码",
      text_tool_op_format: "格式化", text_tool_op_minify: "压缩",
      text_tool_action_encode: "编码", text_tool_action_decode: "解码",
      text_tool_action_format: "格式化", text_tool_action_minify: "压缩",
      text_tool_action_rot13: "ROT13 转换", text_tool_action_hash: "计算哈希",
      text_tool_action_jwt: "解码 JWT",
      text_tool_running: "计算中…",
      text_tool_input_label: "输入文本",
      text_tool_input_ph: "输入要编码、解码或格式化的文本…",
      text_tool_output_label: "输出结果",
      text_tool_output_ph: "结果会显示在这里",
      text_tool_copy: "复制结果", text_tool_swap: "交换输入/输出", text_tool_clear: "清空",
      text_tool_load: "载入文件",
      text_tool_load_aria: "载入文件（最大 2 MiB）",
      text_tool_download: "下载结果",
      text_tool_download_aria: "下载结果（UTF-8 文本文件）",
      text_tool_downloaded: "结果已下载",
      text_tool_download_empty: "还没有可下载的结果",
      text_tool_file_loading: "正在读取文件…",
      text_tool_file_loaded: "已载入文件：{name}",
      text_tool_err_file_too_large: "文件过大：{size}（{bytes} 字节），最大支持 {limit}",
      text_tool_err_file_utf8: "文件不是有效的 UTF-8 文本",
      text_tool_err_file_read: "读取文件失败：{error}",
      text_tool_copied: "结果已复制",
      text_tool_copy_failed: "复制失败，请手动选择文本",
      text_tool_copy_empty: "还没有可复制的结果",
      text_tool_done: "转换完成",
      text_tool_hint_base64: "按 UTF-8 处理 Unicode；解码忽略空白并容忍缺失的 = 填充。",
      text_tool_hint_url: "编码使用 encodeURIComponent（空格编码为 %20）；解码遇到非法百分号会报错，+ 不会转为空格。",
      text_tool_hint_hex: "编码输出连续小写十六进制；解码忽略空白、逗号、冒号与 0x 前缀。",
      text_tool_hint_rot13: "ROT13 为对称替换，仅处理 ASCII 字母 A–Z / a–z，其他字符原样保留。",
      text_tool_hint_json: "格式化使用 2 空格缩进；压缩移除多余空白；非法 JSON 会提示位置与原因。",
      text_tool_hint_sha1: "按 UTF-8 编码输入文本，使用 Web Crypto 输出小写十六进制 SHA-1 摘要。",
      text_tool_hint_sha256: "按 UTF-8 编码输入文本，使用 Web Crypto 输出小写十六进制 SHA-256 摘要。",
      text_tool_hint_jwt: "输入标准三段 JWT（header.payload.signature），忽略空白；允许空签名（如 alg=none，需保留末尾点号），拒绝两段或五段 JWE；按 base64url（有无 = 填充均可）解码并校验 UTF-8 JSON 对象；exp/iat/nbf 按浏览器本地时区与 UTC 显示并判断状态。",
      text_tool_err_empty: "请先输入要处理的文本",
      text_tool_err_generic: "处理失败：{error}",
      text_tool_err_base64_chars: "Base64 解码失败：包含非法字符（仅允许 A–Z、a–z、0–9、+、/、= 与空白）",
      text_tool_err_base64_padding: "Base64 解码失败：填充符 = 的位置或数量不合法",
      text_tool_err_base64_length: "Base64 解码失败：数据长度不合法",
      text_tool_err_base64_utf8: "Base64 解码失败：结果不是有效的 UTF-8 文本",
      text_tool_err_url_percent: "URL 解码失败：第 {index} 个字符处的百分号编码无效",
      text_tool_err_url_utf8: "URL 解码失败：百分号编码不是有效的 UTF-8 文本",
      text_tool_err_url_encode: "URL 编码失败：输入包含无法编码的字符",
      text_tool_err_hex_empty: "Hex 解码失败：没有可解码的十六进制数据",
      text_tool_err_hex_chars: "Hex 解码失败：第 {index} 个字符“{char}”不是合法的十六进制字符",
      text_tool_err_hex_odd: "Hex 解码失败：十六进制字符数量必须为偶数",
      text_tool_err_hex_utf8: "Hex 解码失败：结果不是有效的 UTF-8 文本",
      text_tool_err_json: "JSON 解析失败：{reason}（第 {line} 行第 {column} 列，位置 {index}）",
      text_tool_json_err_end: "JSON 意外结束",
      text_tool_json_err_unexpected: "意外的字符“{char}”",
      text_tool_json_err_prop_name: "属性名必须使用双引号",
      text_tool_json_err_colon: "属性名后缺少冒号",
      text_tool_json_err_comma_obj: "属性值后缺少逗号或 }",
      text_tool_json_err_comma_arr: "数组元素后缺少逗号或 ]",
      text_tool_json_err_string: "字符串未闭合",
      text_tool_json_err_escape: "字符串转义序列无效",
      text_tool_json_err_control: "字符串中包含未转义的控制字符",
      text_tool_json_err_number: "数字格式无效",
      text_tool_json_err_trailing: "JSON 值后存在多余内容",
      text_tool_json_err_generic: "语法错误",
      text_tool_err_hash_unavailable: "当前环境不支持 Web Crypto，无法计算哈希（需在 HTTPS 或 localhost 下使用）",
      text_tool_err_hash_failed: "哈希计算失败：{error}",
      text_tool_err_jwt_segments: "JWT 格式错误：需要 3 段（header.payload.signature），实际为 {count} 段",
      text_tool_err_jwt_empty_segment: "JWT 解码失败：{segment} 段为空",
      text_tool_err_jwt_base64_chars: "JWT 解码失败：{segment} 段包含非法 base64url 字符“{char}”（位置 {index}）",
      text_tool_err_jwt_base64_padding: "JWT 解码失败：{segment} 段的 = 填充位置或数量不合法",
      text_tool_err_jwt_base64_length: "JWT 解码失败：{segment} 段 base64url 数据长度不合法",
      text_tool_err_jwt_base64_invalid: "JWT 解码失败：{segment} 段 base64url 数据无效",
      text_tool_err_jwt_utf8: "JWT 解码失败：{segment} 段解码后不是有效的 UTF-8 文本",
      text_tool_err_jwt_json: "JWT 解码失败：{segment} 段不是有效的 JSON：{reason}（第 {line} 行第 {column} 列，位置 {index}）",
      text_tool_err_jwt_header_object: "JWT 解码失败：Header 段必须是 JSON 对象",
      text_tool_err_jwt_payload_object: "JWT 解码失败：Payload 段必须是 JSON 对象",
      text_tool_swap_jwt_disabled: "JWT 解码结果为分节报告，不支持交换回输入",
      text_tool_jwt_section_time: "时间声明",
      text_tool_jwt_label_local: "本地时间",
      text_tool_jwt_label_utc: "UTC 时间",
      text_tool_jwt_label_status: "状态",
      text_tool_jwt_time_note: "说明：本地时间使用浏览器时区 {zone}（每条标注 UTC 偏移），并同时给出 UTC 时间。",
      text_tool_jwt_status_exp_expired: "已过期（当前时间已达到或超过 exp）",
      text_tool_jwt_status_exp_valid: "未过期（当前时间早于 exp）",
      text_tool_jwt_status_nbf_pending: "尚未生效（当前时间早于 nbf）",
      text_tool_jwt_status_nbf_active: "已生效（当前时间不早于 nbf）",
      text_tool_jwt_status_iat_issued: "已签发（当前时间不早于 iat）",
      text_tool_jwt_status_iat_future: "签发时间晚于当前时间",
      text_tool_jwt_time_not_number: "不是有限数字，无法解析为时间",
      text_tool_jwt_time_out_of_range: "超出可表示的时间范围",
      text_tool_jwt_sig_raw: "原始签名",
      text_tool_jwt_sig_bytes: "签名字节数",
      text_tool_jwt_sig_hex: "签名十六进制",
      text_tool_jwt_sig_empty: "（空签名：未签名令牌，常见于 alg=none）",
      text_tool_jwt_verify_title: "签名校验（可选）",
      text_tool_jwt_verify_alg_idle: "算法：解码后自动识别",
      text_tool_jwt_verify_alg: "算法：{alg}",
      text_tool_jwt_verify_alg_unknown: "未知",
      text_tool_jwt_verify_secret_label: "HMAC 密钥（HS256/HS384/HS512，按 UTF-8 字节）",
      text_tool_jwt_verify_secret_ph: "输入 HMAC 密钥文本…",
      text_tool_jwt_verify_pubkey_label: "RSA 公钥 PEM（RS256/RS384/RS512，SPKI / PKCS#1）",
      text_tool_jwt_verify_pubkey_ph: "粘贴 PEM 公钥（-----BEGIN PUBLIC KEY-----）",
      text_tool_jwt_verify_button: "校验签名",
      text_tool_jwt_verify_hint: "签名校验为可选功能：解码时若已填写对应密钥/公钥会自动校验，也可单独点击“校验签名”。结果只显示在此区域，不会写入输出、复制或下载内容；密钥/公钥仅保存在当前页面内存中，不写入本地存储。HMAC 支持 HS256/HS384/HS512；RSA 支持 RS256/RS384/RS512，公钥为 SPKI（BEGIN PUBLIC KEY）或 PKCS#1（BEGIN RSA PUBLIC KEY）PEM。",
      text_tool_jwt_verify_ok: "签名校验通过（算法：{alg}）",
      text_tool_jwt_verify_mismatch: "签名不匹配：签名与令牌内容或密钥不一致（算法：{alg}）",
      text_tool_jwt_verify_unsigned: "alg=none 未签名令牌：不校验签名，也不视为通过",
      text_tool_jwt_verify_missing_key: "缺少密钥：请填写 HMAC 密钥或 RSA 公钥（算法：{alg}）",
      text_tool_jwt_verify_unsupported: "不支持的签名算法：{alg}（仅支持 HS256/HS384/HS512 与 RS256/RS384/RS512）",
      text_tool_jwt_verify_pem_reason_missing: "缺少 PEM 头尾标记",
      text_tool_jwt_verify_pem_reason_type: "不支持的 PEM 类型 {type}",
      text_tool_jwt_verify_pem_reason_empty: "PEM 内容为空",
      text_tool_jwt_verify_pem_reason_base64: "PEM Base64 内容无效",
      text_tool_jwt_verify_bad_pubkey_pem: "公钥解析失败：{reason}（请提供以 -----BEGIN PUBLIC KEY----- 或 -----BEGIN RSA PUBLIC KEY----- 开头的 PEM 公钥）",
      text_tool_jwt_verify_bad_pubkey_import: "公钥解析失败：{error}（请确认是有效的 RSA SPKI 或 PKCS#1 PEM 公钥）",
      text_tool_jwt_verify_unavailable: "当前环境不支持 Web Crypto，无法校验签名（需在 HTTPS 或 localhost 下使用）",
      text_tool_jwt_verify_token_error: "无法校验：{error}",
      text_tool_jwt_verify_failed: "签名校验失败：{error}",
      about_tagline: "面向 CTF 与流量取证的开源工具箱",
      about_p1: "Fnet 是一个面向 CTF 与流量取证的开源工具箱，把协议解析、凭据提取、文件还原、隐写/隐蔽信道检测与解密流程集中到一个本地 WebUI 和对应的命令行里。输入既可以是 pcap / pcapng 抓包，也可以是 <code>.log</code> / <code>.txt</code> / <code>.jsonl</code> / <code>.csv</code> 文本日志；抓包解析交给 tshark，日志由内置解析器处理。Fnet 使用 Rust 实现，运行时不需要任何第三方依赖。",
      about_p2: "分析全部在本机完成，不上传任何文件，也不执行抓包或日志中的代码。",
      about_what: "能做什么", about_license: "开源与许可",
      about_runtime: "运行时信息", about_tools: "外部工具",
      about_li1: "HTTP / DNS / ICMP / TCP / UDP 等常规流量与会话梳理",
      about_li2: "Redis / MongoDB / PostgreSQL / LDAP / SMB2 / WebSocket / HTTP2 深层解析",
      about_li3: "凭据与哈希提取（NTLM / Kerberos / Basic / 明文口令）",
      about_li4: "文件还原，以及 Webshell / Shiro / TLS / RDP 解密",
      about_li5: "端口扫描与主机行为画像、隐写与隐蔽信道检测",
      about_li6: "日志时间线、实体失败率、异常突增与跨源关联",
      about_license_p1: "本项目以 Apache-2.0 许可发布。你可以自由修改、分发，但请保留来源说明与许可证文本。",
      about_docs_online: "在线教程与功能介绍",
      about_docs: "使用文档（CLI / 功能 / WebUI）",
      about_note: "提示：Fnet 仅用于合法的教学、竞赛与授权测试。分析未知抓包或日志时请勿执行其中的恶意代码。",
      about_runtime_version: "版本", about_runtime_features: "功能",
      about_runtime_user: "用户目录", about_runtime_logs: "日志目录",
      about_runtime_cache: "缓存目录", about_runtime_wordlist: "内置字典",
      about_tools_available: "可用", about_tools_missing: "未安装",
      packet_title: "数据包", packet_clip: "导出 pcap 片段",
      packet_wireshark: "在 Wireshark 中打开",
      packet_col_frame: "帧", packet_col_time: "时间", packet_col_protocol: "协议",
      packet_col_summary: "摘要", packet_col_length: "长度",
      packet_no_neighbors: "没有上下文帧", packet_no_detail: "（没有详细解码输出）",
      packet_stream: "跟随流", packet_stream_title: "跟随流",
      packet_stream_loading: "正在读取流内容…",
      packet_stream_failed: "读取流失败", packet_stream_retry: "重试",
      packet_stream_ascii: "ASCII 文本", packet_stream_raw: "Raw（十六进制）",
      packet_stream_format_label: "流格式",
      packet_stream_number: "流编号", packet_stream_bytes: "共 {bytes} 字节",
      packet_stream_truncated: "流内容过长，已截断（仅显示前 {limit}）。",
      packet_stream_empty: "流中没有数据。",
      packet_stream_copy: "复制", packet_stream_download: "下载 .txt",
      packet_stream_copied: "流内容已复制到剪贴板",
      packet_stream_copy_failed: "复制失败，请手动选择文本",
      packet_stream_downloaded: "流内容已下载",
      packet_stream_content_label: "流内容",
      live_title: "实时抓包", live_interface: "网卡",
      live_filter: "抓包过滤器（BPF，可留空）", live_filter_ph: "例如 tcp port 80",
      live_name: "文件名标签（可选）",
      live_analyze: "停止后立即分析", live_start: "开始", live_stop: "停止",
      live_not_started: "尚未开始",
      modal_title: "设置", modal_cancel: "取消", modal_ok: "确定", close: "关闭",
      shortcuts_title: "键盘快捷键",
      shortcuts_body: "Ctrl / Cmd + K\t聚焦功能搜索\n/\t聚焦功能搜索\nCtrl / Cmd + Shift + P\t打开命令面板\nCtrl / Cmd + Enter\t开始分析\n?\t显示快捷键\nEsc\t关闭弹窗 / 菜单 / 侧栏\n时间线：滚轮缩放，拖拽框选，双击重置；方向键选择时间桶，Enter/空格下钻，+/- 缩放，0/Home 重置，Esc 取消缩放",
      shortcuts_group_global: "全局",
      shortcuts_group_findings: "分析结果",
      shortcuts_group_timeline: "时间线",
      shortcuts_group_text: "文本工具",
      shortcuts_group_nav: "菜单与列表",
      shortcuts_global_search: "聚焦功能搜索",
      shortcuts_global_search_slash: "在输入框外聚焦功能搜索",
      shortcuts_global_run: "开始分析",
      shortcuts_global_help: "打开快捷键帮助",
      shortcuts_global_escape: "关闭弹窗 / 菜单 / 侧栏，取消上传或拖拽",
      shortcuts_findings_sort: "在可排序表头上切换升序 / 降序 / 默认排序",
      shortcuts_findings_open: "在结果行上打开结果详情",
      shortcuts_findings_frame: "在帧号输入框中跳转到指定帧",
      shortcuts_timeline_select: "选择相邻时间桶；缩放后方向键平移",
      shortcuts_timeline_shift: "缩放后仍按时间桶选择",
      shortcuts_timeline_drill: "下钻查看当前时间桶的数据包",
      shortcuts_timeline_zoom: "放大 / 缩小时间线",
      shortcuts_timeline_reset: "重置缩放",
      shortcuts_timeline_cancel: "取消缩放或正在进行的框选拖拽",
      shortcuts_timeline_mouse: "滚轮缩放、拖拽框选、双击重置",
      shortcuts_key_mouse: "滚轮 / 拖拽 / 双击",
      shortcuts_text_run: "在文本工具输入框中执行当前工具（不触发全局开始分析）",
      shortcuts_text_buttons: "复制结果、交换输入/输出、清空输入与输出",
      shortcuts_key_text_buttons: "复制 / 交换 / 清空",
      shortcuts_nav_menu: "在打开的菜单中移动焦点",
      shortcuts_nav_tabs: "在功能面板标签间切换",
      shortcuts_nav_batch: "聚焦批量队列拖动手柄时调整排队顺序",
      shortcuts_nav_clear_search: "在功能搜索或历史搜索框中清除搜索",
      shortcuts_nav_drop: "在文件拖放区打开文件选择",
      shortcuts_nav_path: "在服务器本地路径输入框中应用路径",
      ws_type: "解密类型", ws_off: "关闭 Webshell 解密", ws_auto: "自动识别类型及密钥",
      ws_godzilla: "哥斯拉 Godzilla", ws_behinder: "冰蝎 Behinder",
      ws_antsword: "蚁剑 AntSword", ws_caidao: "菜刀 Caidao", ws_tianxie: "天蝎 Tianxie",
      ws_password: "连接密码 / 密钥", ws_password_ph: "例如 pass / e45e329feb5d925b",
      ws_filter: "显示过滤器", ws_filter_ph: "例如 http，留空扫描全部 HTTP",
      ws_run: "立即运行 Webshell 解密",
      shiro_mode_label: "识别方式", shiro_auto: "自动识别类型及密钥",
      shiro_diy: "手动设置类型及密钥", shiro_cookie: "Cookie 关键字",
      shiro_key_label: "密钥（Base64）", shiro_enctype_label: "加密方式",
      winrm_auth_label: "认证方式", winrm_hash: "使用 NTLM HASH 解密",
      winrm_password_opt: "使用 password 解密", winrm_ntlm_label: "NTLM HASH",
      winrm_ntlm_ph: "32 位十六进制 NT hash",
      sql_regex_label: "SQL 正则", sql_success_label: "响应数据中",
      sql_success_ph: "例如 success / 欢迎",
      sql_compare_label: "成功条件", sql_contains: "包含", sql_not_contains: "不包含",
      sql_time_label: "时间盲注阈值（秒）", sql_char_label: "查询值为字符",
      sql_reverse_label: "颠倒索引", sql_post_only_label: "仅 POST 请求",
      sql_post_only_title: "SQL 盲注/二分注入仅分析 POST 请求，跳过 GET 等其他方法",
      sql_log_label: "盲注日志路径",
      log_extra_label: "关联日志路径（逗号分隔）", log_window_label: "关联时间窗口（秒）",
      log_gap_label: "活动簇间隔（秒）", log_risk_label: "命令风险阈值（1–100）",
      keywords_label: "自定义关键字（分号分隔）", wordlist_label: "字典路径",
      auto_regex_label: "自动识别正则", post_only_label: "仅 POST 请求",
      post_only_title: "关键字检测仅扫描 POST 请求，跳过其他方法",
      decode_aux_label: "编码辅助扫描",
      brand_tagline: "CTF 流量分析工具箱",
      app_title: "Fnet - CTF 流量分析工具箱",
      loading: "加载中…",
      log_no_match: "没有匹配的日志。",
      tshark_status: "tshark 状态",
      language_label: "界面语言",
      theme_label: "切换主题",
      start_title: "开始分析（Ctrl+Enter）",
      live_title_hint: "用 tshark 实时抓包",
      progress_label: "分析进度",
      winrm_password_label: "密码",
      winrm_port_label: "端口",
      theme_dark: "暖夜", theme_light: "暖昼", theme_pink0: "浅樱",
      theme_pink1: "暮玫", theme_pink2blue: "莓紫",
      kind_flag: "Flag", kind_credential: "凭据", kind_hash: "哈希",
      kind_http: "HTTP", kind_webshell: "Webshell", kind_sql: "SQL 注入",
      kind_dns: "DNS", kind_file: "文件", kind_protocol: "协议",
      kind_tls_fingerprint: "TLS 指纹", kind_rule: "自定义规则",
      kind_log: "日志", kind_other: "其他",
      menu_open_file: "打开文件…",
      menu_view_report: "查看 HTML 报告",
      menu_export_report: "导出分析报告…",
      menu_download_report: "下载纯文本报告",
      menu_export_objects: "一键导出所有文件",
      menu_carve: "一键分离所有文件",
      menu_repair: "一键修复流量包",
      menu_etl: "一键 ETL 转 PCAPNG",
      menu_shutdown: "停止 WebUI 服务",
      menu_stats_ports: "开放端口扫描统计",
      menu_stats_http_uri: "HTTP URI 统计",
      menu_stats_ip: "IP 会话信息",
      menu_stats_hierarchy: "协议分层统计",
      menu_set_tls_keylog: "设置 TLS keylog 路径",
      menu_set_cobaltstrike: "设置 CS keys / minidump",
      menu_set_passwddir: "设置暴力破解字典",
      menu_set_javapath: "设置 Java 路径",
      menu_set_rdp: "设置 RDP 私钥 / keylog",
      menu_set_antsword: "设置 AntSword RSA 公钥",
      menu_set_tshark: "设置 tshark 路径",
      menu_rules_settings: "自定义规则…",
      menu_upload_rules: "导入规则文件…",
      menu_upload_tls_keylog: "上传 TLS keylog…",
      menu_upload_tls_key: "上传 TLS 私钥…",
      menu_save_config: "保存自定义配置",
      menu_reload_config: "重新加载配置",
      menu_open_log: "打开日志目录",
      menu_maintenance: "存储与清理…",
      menu_export_config: "导出配置…",
      menu_export_config_title: "导出配置（可能包含敏感信息）",
      menu_import_config: "导入配置…",
      menu_import_config_title: "导入配置并覆盖当前配置",
      menu_tool_cyberchef: "CyberChef",
      menu_tool_wireshark: "用 Wireshark 打开",
      menu_tool_foremost: "Foremost 文件分离",
      menu_tool_pcapfix: "PcapFix 修复",
      menu_tool_hashcat: "Hashcat",
      menu_tool_john: "John the Ripper",
      menu_plugin_add: "添加工具…",
      menu_plugin_manage: "管理自定义工具",
      menu_special_http_login: "识别 HTTP 登录成功的账号密码",
      menu_special_webshell: "Webshell 流量解密",
      menu_special_credentials: "协议凭据提取（Redis/MongoDB/PostgreSQL/LDAP/WebSocket/HTTP2）",
      menu_special_smb2: "SMB2 文件访问与 NTLM 认证",
      menu_special_detect: "协议自动识别（非默认端口）",
      menu_special_flag_deep: "深度 flag 扫描（流重组/解码/文件）",
      menu_special_correlate: "跨协议凭据关联（去重/白名单）",
      menu_special_timeline: "认证与横向移动时间线",
      menu_help_shortcuts: "快捷键",
      menu_help_shortcuts_title: "快捷键（?）",
      menu_help_oss: "开源说明",
      menu_help_repo: "项目仓库",
      menu_help_update: "检查更新",
      menu_help_about: "关于 Fnet",
      config_export_title: "导出配置",
      config_export_confirm: "导出",
      config_export_busy: "正在导出…",
      config_export_warning: "配置可能包含口令、密钥、路径等敏感信息，请妥善保管导出的 JSON 文件，不要上传到公共位置或分享给他人。",
      config_export_sections_aria: "将导出的配置节",
      config_export_done: "配置已导出（可能包含口令/密钥/路径等敏感信息，请妥善保管）",
      config_export_failed: "导出配置失败：{error}",
      config_import_title: "导入配置",
      config_import_confirm: "导入并覆盖",
      config_import_busy: "正在导入…",
      config_import_choose_file: "选择要导入的配置文件",
      config_import_warning: "导入将覆盖现有配置，且配置文件可能包含口令、密钥、路径等敏感字段；请确认文件来源可信。",
      config_import_preview_aria: "导入配置预览",
      config_import_sections_aria: "待导入的配置节",
      config_import_file: "文件：{file}",
      config_import_keys: "{count} 项",
      config_import_total: "共 {sections} 个配置节，{keys} 项配置",
      config_import_too_large: "配置文件过大（最大 1 MiB）",
      config_import_read_failed: "读取配置文件失败：{error}",
      config_import_invalid_json: "配置文件不是有效的 JSON：{error}",
      config_import_err_not_object: "配置文件顶层必须是 JSON 对象",
      config_import_err_unknown_section: "不支持的配置节：{section}（仅支持 config / paths / plugins）",
      config_import_err_section_object: "配置节 {section} 必须是 JSON 对象",
      config_import_err_empty_key: "配置节 {section} 中存在空键名",
      config_import_err_value: "配置项 {key} 的值必须是字符串、数字或布尔值",
      config_import_err_no_sections: "配置文件缺少可导入的配置节（config / paths / plugins）",
      config_import_err_no_keys: "配置文件中没有可导入的配置项",
      config_import_err_invalid: "配置文件格式无效",
      config_import_failed: "导入配置失败：{error}",
      config_import_done: "配置已导入（{sections} 个配置节，{keys} 项）",
      config_import_partial: "部分导入失败：已成功保存 {ok}/{total} 个配置节；{detail}",
      config_import_failure_item: "{section}：{error}",
      config_import_failure_sep: "；",
      config_refresh_failed: "配置已保存，但刷新界面失败：{error}",
      command_palette_title: "命令面板",
      command_palette_button: "命令面板 (Ctrl+Shift+P)",
      command_palette_hint: "输入关键词筛选命令，使用上下方向键或 Home/End、PageUp/PageDown 选择，Enter 执行，Esc 关闭",
      command_placeholder: "搜索命令、标签页、场景预设或功能…",
      command_input_label: "搜索命令",
      command_close: "关闭命令面板",
      command_list_label: "命令列表",
      command_empty_title: "没有匹配的命令",
      command_empty_hint: "试试其他关键词，或按 Esc 关闭",
      command_foot_navigate: "选择",
      command_foot_page: "翻页",
      command_foot_run: "执行",
      command_foot_close: "关闭",
      command_group_recent: "最近使用",
      command_group_actions: "操作",
      command_group_nav: "导航",
      command_group_presets: "场景预设",
      command_group_features: "功能",
      command_current: "当前",
      command_theme_item: "切换主题：{name}",
      command_lang_item: "切换语言：{name}",
      command_lang_zh: "中文",
      command_lang_en: "English",
      command_nav_item: "切换到「{name}」",
      command_preset_item: "应用预设：{title}",
      command_resume: "继续",
      command_feature_checked: "已勾选",
      command_result_count: "共 {count} 条结果",
      command_overflow: "还有 {count} 项未显示，请输入关键词缩小范围",
      command_start_unavailable: "请先选择文件并至少勾选一个功能",
      command_no_active_job: "当前没有正在运行的任务",
      menu_help_command_palette: "命令面板…",
      shortcuts_global_command_palette: "打开命令面板",
      maintenance_title: "存储与清理",
      maintenance_total: "总占用",
      maintenance_loading: "正在统计存储占用…",
      maintenance_retry: "重试",
      maintenance_tshark_cache: "tshark 缓存",
      maintenance_jobs: "已完成任务",
      maintenance_uploads: "上传临时文件",
      maintenance_uploads_meta: "共 {count} 个文件 · 可清理 {deletable} 个（{size}）",
      maintenance_uploads_empty: "没有可清理的未引用上传文件。",
      maintenance_uploads_grace_minutes: "最近 {minutes} 分钟内修改的文件会保留。",
      maintenance_uploads_grace_seconds: "最近 {seconds} 秒内修改的文件会保留。",
      maintenance_uploads_grace_off: "上传清理宽限期已关闭，所有未引用上传都可被清理。",
      maintenance_uploads_recent: "其中 {count} 个最近修改的文件（{size}）受宽限期保护。",
      maintenance_uploads_only_recent: "当前仅有 {count} 个最近修改的文件（{size}）受宽限期保护，稍后可清理。",
      maintenance_copy_path: "复制路径",
      maintenance_copy_path_tshark: "复制 tshark 缓存路径",
      maintenance_copy_path_jobs: "复制已完成任务路径",
      maintenance_copy_path_uploads: "复制上传临时文件路径",
      maintenance_path_copied: "路径已复制",
      maintenance_path_copy_failed: "复制路径失败，请手动选择文本",
      maintenance_path_empty: "没有可复制的路径",
      maintenance_path: "路径：{path}",
      maintenance_files: "{count} 个文件",
      maintenance_jobs_meta: "共 {count} 个任务 · 可清理 {deletable} 个 · 活跃 {active} 个",
      maintenance_clean_tshark: "清理 tshark 缓存",
      maintenance_clean_jobs: "清理已完成任务",
      maintenance_clean_uploads: "清理未引用上传",
      maintenance_confirm_tshark: "确认清理 tshark 缓存？将删除缓存目录中的全部文件，不会影响 keys、规则、上传文件和任务。",
      maintenance_confirm_jobs: "确认清理已完成任务？将永久删除已完成、失败和已取消任务的目录及其产物与标注，暂停和活跃任务会保留。",
      maintenance_confirm_uploads: "确认清理未引用上传？将删除 uploads 目录中未被任何任务引用的文件；上传中的 .part 文件、被任务引用的文件、最近修改且在宽限期内的文件以及 keys、规则、tshark 缓存和任务目录都会保留。",
      maintenance_confirm: "确认清理",
      maintenance_cancel: "取消",
      maintenance_busy: "清理中…",
      maintenance_active_block: "有活跃任务正在排队或运行，暂不能清理 tshark 缓存。",
      maintenance_cleaned: "清理完成，已释放 {size}",
      maintenance_cleaned_jobs: "清理完成：删除 {count} 个任务，已释放 {size}",
      maintenance_cleaned_uploads: "清理完成：删除 {count} 个未引用上传文件，已释放 {size}",
      maintenance_cleaned_uploads_kept: "清理完成：删除 {count} 个未引用上传文件，保留 {kept} 个宽限期内的最近文件，已释放 {size}",
      maintenance_failed: "清理失败：{error}",
      maintenance_load_failed: "读取存储占用失败：{error}",
    },
    en: {
      tab_log: "Log", tab_findings: "Findings", tab_artifacts: "Artifacts",
      tab_batch: "Batch queue", tab_viz: "Charts", tab_history: "History",
      tab_text: "Text tools", tab_about: "About",
      menu_file: "File", menu_stats: "Statistics", menu_settings: "Settings",
      menu_tools: "Tools", menu_special: "One-click", menu_help: "Help",
      search: "Search features / categories / handlers", select_all: "Select all",
      features_title: "Analysis features",
      drop_title: "Drop a capture or log here",
      drop_hint: "Multiple files are queued for a batch run (pcap / pcapng / cap / dmp / etl, or log / txt / jsonl / csv)",
      samples_title: "No sample file? Try a built-in sample",
      samples_hint: "Load and run in one click",
      sample_run_pcap: "Run sample capture",
      sample_run_log: "Run sample log",
      sample_running: "Running sample: {title}",
      sample_job_label: "Sample: {title}",
      sample_unavailable: "Sample file is unavailable",
      sample_busy: "A job is running; wait for it to finish or cancel it first",
      sample_uploading: "Upload in progress, please wait…",
      sample_no_features: "Sample has no analysis features configured",
      use_path: "Use", start: "Start", pause: "Pause", cancel: "Cancel",
      live: "Live capture", compare: "Compare jobs",
      compare_base: "Baseline", compare_target: "Target",
      compare_added: "Added", compare_removed: "Removed", compare_common: "Common",
      compare_summary_counts: "Baseline {base}, target {target}; added {added}, removed {removed}, common {common}",
      compare_truncated_note: "Some groups exceeded the limit and were truncated",
      compare_none: "(none)",
      compare_copy: "Copy summary", compare_csv: "Download CSV", compare_html: "Download HTML",
      compare_markdown: "Download Markdown",
      compare_copied: "Comparison summary copied",
      compare_copy_failed: "Copy failed; select the text manually",
      compare_csv_downloaded: "Comparison CSV downloaded",
      compare_html_downloaded: "Comparison HTML downloaded",
      compare_markdown_downloaded: "Comparison Markdown downloaded",
      compare_download_failed: "Download failed: {error}",
      compare_title: "Compare jobs", compare_result_title: "Comparison",
      compare_swap: "Swap baseline/target",
      compare_swap_hint: "Pick two different jobs",
      compare_filter_label: "Filter results",
      compare_filter_all: "All", compare_filter_added: "Added only",
      compare_filter_removed: "Removed only", compare_filter_common: "Common",
      compare_match_count: "Matching {shown} of {total}",
      compare_empty_all: "No comparison entries to display",
      compare_empty_added: "No added entries",
      compare_empty_removed: "No removed entries",
      compare_empty_common: "No common entries",
      compare_summary_label: "Comparison summary",
      settings_webshell: "Webshell decryption", settings_shiro: "Shiro decryption",
      settings_winrm: "WinRM decryption", settings_sql: "Blind SQL injection",
      settings_log: "Log correlation",
      settings_general: "General analysis",
      status_idle: "Idle", status_running: "Running", status_paused: "Paused",
      status_done: "Done", status_cancelled: "Cancelled", status_error: "Error",
      ann_status: "Annotation", ann_none: "None",
      ann_all: "All", ann_confirmed: "Confirmed", ann_false_positive: "False positive",
      ann_starred: "Starred",
      ann_note: "Note", ann_save: "Save annotation", ann_saved: "Annotation saved",
      ann_batch_label: "Batch annotate", ann_batch_group_label: "Batch annotate selected findings",
      ann_batch_selected: "{count} selected", ann_batch_none: "None selected",
      ann_batch_confirm: "Mark confirmed", ann_batch_false_positive: "Mark false positive",
      ann_batch_starred: "Mark starred", ann_batch_clear: "Clear annotation",
      ann_batch_confirm_title: "Mark selected findings as confirmed",
      ann_batch_false_positive_title: "Mark selected findings as false positives",
      ann_batch_starred_title: "Mark selected findings as starred",
      ann_batch_clear_title: "Clear annotations on selected findings",
      ann_batch_saved: "Updated annotations for {count} finding(s)",
      ann_batch_cleared: "Cleared annotations for {count} finding(s)",
      ann_batch_failed: "Batch annotation failed: {error}",
      ann_batch_no_selection: "Select findings to annotate first",
      ann_batch_no_job: "No analysis job available",
      decode_panel_title: "Suspected encoded strings", decode_run: "Decode",
      decode_copy: "Copy result", decode_cyberchef: "Open in CyberChef",
      decode_cyberchef_opened: "CyberChef opened in the browser",
      decode_running: "Decoding…", decode_failed: "Decode failed",
      decode_no_result: "No readable decoded result.",
      decode_copied: "Decoded result copied",
      decode_copy_failed: "Copy failed; select the text manually",
      decode_chars: "chars",
      replay_button: "Replay script", replay_title: "Replay script",
      replay_running: "Generating replay script…",
      replay_copied: "Replay script copied to clipboard",
      replay_close: "Close",
      crack_button: "Crack with hashcat", crack_title: "hashcat cracking",
      crack_wordlist: "Wordlist path", crack_workload: "Workload profile (-w)",
      crack_optimized: "Optimized kernels -O (faster, passwords ≤ 31)",
      crack_force: "Force --force (for GPU / OpenCL warnings)",
      crack_timeout: "Timeout (seconds)", crack_extra: "Extra arguments",
      crack_start: "Start cracking", crack_stop: "Stop", crack_close: "Close",
      crack_running: "Cracking…", crack_cracked: "Cracked",
      crack_exhausted: "Wordlist exhausted, not found", crack_error: "Cracking failed",
      crack_cancelled: "Cancelled",
      crack_no_hashcat: "hashcat not found; install it or set its path in Settings",
      crack_password: "Password", crack_copied: "Password copied",
      ntlmcrack_button: "Crack NTLM locally",
      ntlmcrack_title: "NetNTLMv2 offline cracking",
      ntlmcrack_hint: "Local Rust computation (hashcat fallback) is slow; "
        + "prefer a candidate list or keep the attempt cap low. Use hashcat "
        + "-m 5600 for large runs.",
      ntlmcrack_candidates: "Candidates (optional, comma/semicolon separated)",
      ntlmcrack_min_len: "Min length", ntlmcrack_max_len: "Max length",
      ntlmcrack_alphabet: "Alphabet (e.g. ascii_letters+digits or abc123)",
      ntlmcrack_max_attempts: "Attempt cap", ntlmcrack_timeout: "Timeout (seconds)",
      ntlmcrack_start: "Start cracking", ntlmcrack_stop: "Stop",
      ntlmcrack_close: "Close",
      ntlmcrack_running: "Cracking…", ntlmcrack_cracked: "Cracked",
      ntlmcrack_exhausted: "Candidates exhausted, not found",
      ntlmcrack_error: "Cracking failed", ntlmcrack_cancelled: "Cancelled",
      ntlmcrack_attempts: "Attempted", ntlmcrack_password: "Password",
      ntlmcrack_copied: "Password copied",
      smb_decrypt_button: "Decrypt SMB3", smb_decrypt_title: "SMB3 decryption",
      smb_decrypt_hint: "Recover SMB3 encrypted traffic with an NT hash, plaintext "
        + "password or session key. NetNTLMv2 hashes must be cracked first, or "
        + "paste the NT hash (32 hex digits) directly.",
      smb_password: "Plaintext password", smb_nt_hash: "NT hash (32 hex digits)",
      smb_session_key: "Session key (optional, hex)",
      smb_user: "Account (optional)", smb_domain: "Domain (optional)",
      smb_stream: "TCP stream (optional, auto)", smb_start: "Decrypt",
      smb_close: "Close", smb_running: "Decrypting…", smb_no_tshark: "tshark not found; cannot decrypt",
      smb_need_job: "No analysis job available",
      smb_need_secret: "Enter an NT hash, password or session key",
      smb_hints_recheck: "Re-check hints", smb_hints_prefill: "Auto-filled: ",
      smb_hints_saved: "Hints updated: ",
      smb_hints_none: "Nothing could be auto-filled; run the NTLM verification or "
        + "the SMB password candidates first, or type the credentials in.",
      smb_hints_failed: "Could not read the auto-fill hints",
      smb_hints_from_finding: "this finding",
      smb_hint_password: "password", smb_hint_nt_hash: "NT hash",
      smb_hint_session_key: "session key", smb_hint_user: "account",
      smb_hint_domain: "domain", smb_hint_stream: "TCP stream",
      smb_stream_short: "stream", smb_keys: "Session keys",
      smb_account_pick: "Pick an account (fills its credentials and stream)",
      smb_account_none: "Don't pick one",
      smb_ok: "SMB3 decrypted", smb_failed: "SMB3 decryption failed",
      smb_result_title: "SMB3 decryption result", smb_no_result: "Nothing was decrypted",
      smb_detail_title: "SMB analysis detail", smb_detail_extra: "Protocol fields",
      smb_flags: "Flags", smb_files: "Recovered files",
      smb_field_protocol: "Protocol", smb_field_smb: "Type", smb_field_stream: "TCP stream",
      smb_field_client: "Client", smb_field_server: "Server",
      smb_field_dialect: "Dialect", smb_field_session_id: "Session ID",
      smb_field_nonce: "Nonce", smb_field_transforms: "Encrypted messages",
      smb_field_encrypted_bytes: "Encrypted bytes", smb_field_first_frame: "First frame",
      smb_field_account: "Account", smb_field_user: "User", smb_field_domain: "Domain",
      smb_field_workstation: "Workstation", smb_field_auth: "Auth package",
      smb_field_hash: "Hash", smb_field_mode: "hashcat mode",
      smb_field_share: "Share", smb_field_encrypted: "Encryption required",
      smb_field_share_flags: "Share flags", smb_field_path: "Path",
      smb_field_name: "File name", smb_field_size: "Size", smb_field_md5: "MD5",
      smb_field_pipe: "Named pipe", smb_field_algorithm: "Compression",
      smb_field_original_size: "Original size", smb_field_security_mode: "Signing policy",
      smb_field_capabilities: "Capabilities", smb_field_artifact: "Artifact",
      smb_encrypted_hint: "This finding comes from encrypted traffic; supply credentials to recover plaintext, files and flags.",
      flag_bar_title: "Found {count} flag(s)", flag_copy: "Copy",
      flag_copied: "Flag copied", flag_copy_failed: "Copy failed; select the text manually",
      flag_banner_title: "Flag", flag_banner_label: "Flag: ",
      payload_title: "Payload", payload_download: "Download payload",
      payload_preview_title: "Payload preview",
      payload_preview_empty: "Binary payload; no text preview",
      payload_copied: "Payload preview copied",
      payload_copy: "Copy preview",
      payload_crack: "Crack", payload_crack_hide: "Hide",
      payload_password: "Password",
      payload_password_ph: "Password from the challenge (leave empty to try common ones)",
      payload_passwords: "Candidate passwords",
      payload_passwords_ph: "Candidate passwords, one per line (optional)",
      payload_cipher: "Cipher", payload_digest: "Digest", payload_salted: "Salt",
      payload_auto: "Auto",
      payload_salted_auto: "Auto",
      payload_salted_yes: "Salted (Salted__)",
      payload_salted_no: "Unsalted (-nosalt)",
      payload_base64: "Payload is Base64 text",
      payload_run: "Start cracking", payload_running: "Cracking…",
      payload_hit: "Decrypted", payload_password_hit: "Password",
      payload_recipe: "Recipe", payload_saved: "Saved",
      payload_copy_plain: "Copy plaintext",
      payload_plain_copied: "Plaintext copied",
      payload_download_decoded: "Download decrypted file",
      payload_plaintext: "Plaintext preview",
      payload_miss: "Tried {count} recipe(s), no readable plaintext found",
      payload_failed: "Crack failed",
      payload_need_job: "No analysis job available",
      topo_hint: "Click a node to filter findings by that endpoint; links are colored by protocol.",
      skip_to_main: "Skip to main content",
      sidebar_toggle: "Collapse / expand sidebar", sidebar_title: "Features & parameters",
      close_sidebar: "Close sidebar", main_menu: "Main menu", tabs_label: "Panels",
      search_features: "Search analysis features", settings_title: "Parameters",
      recent_label: "Recent", select_none: "Clear all",
      presets_label: "Scene presets",
      presets_applied: "Applied scene preset: {name} ({count} items)",
      feature_empty: "No matching features",
      path_placeholder: "Server-local path, e.g. /tmp/capture.pcapng or /var/log/auth.log",
      path_label: "Server-local path",
      drop_aria: "Drop or choose a capture or log file",
      file_name_empty: "No input file selected",
      file_meta_empty: "Choose or upload a capture or log to begin",
      tshark_ready: "tshark ready", tshark_missing: "tshark missing",
      shortcut_run: "Start analysis", shortcut_search: "Search",
      status_selected: "{count} selected",
      select_finding: "Select finding {seq}", select_page: "Select page",
      view_packet: "View packet {frame}",
      sort_hint: "Click to sort",
      pager_first: "First", pager_prev: "Prev", pager_next: "Next", pager_last: "Last",
      pager_info: "Page {page} / {pages} · {count} rows",
      pager_label: "Pagination",
      findings_empty_title: "No findings yet",
      findings_empty_hint: "Credentials, hashes, flags and exported files will be collected here after a run.",
      findings_empty_job_title: "No structured findings for this job",
      findings_empty_job_hint: "Enable HTTP extraction, NTLM, keywords or Webshell features to populate this view.",
      findings_no_match_title: "No matching findings",
      findings_no_match_hint: "Try adjusting the keyword or filters.",
      findings_loading: "Loading findings…",
      col_kind: "Kind", col_level: "Level", col_frame: "Frame", col_time: "Time",
      col_feature: "Feature", col_summary: "Summary", col_detail: "Detail",
      level_debug: "Debug", level_info: "Info", level_good: "Success",
      level_warn: "Warning", level_error: "Error",
      refresh: "Refresh", copy_page: "Copy page", copy_selected: "Copy selected",
      columns: "Columns", export_csv: "Export CSV", export_json: "Download JSON",
      findings_json_downloaded: "Findings JSON downloaded",
      findings_json_failed: "JSON download failed: {error}",
      findings_search_ph: "Search summary / detail / frame / feature",
      findings_search_label: "Search findings",
      all_kinds: "All kinds", all_levels: "All levels",
      findings_kind_label: "Finding kind", findings_level_label: "Finding level",
      findings_annotation_label: "Annotation status",
      findings_annotation_title: "Filter by annotation status",
      page_size_label: "Rows per page", page_size_50: "50 / page", page_size_100: "100 / page",
      page_size_200: "200 / page", page_size_500: "500 / page",
      frame_placeholder: "Frame", frame_jump_label: "Jump to frame", jump_frame: "Jump",
      log_search_ph: "Search logs (regex supported)", log_search_label: "Search logs",
      log_only_match: "Matches only",
      log_level_label: "Log level", log_level_all: "All levels", log_level_good: "Success",
      log_level_info: "Info", log_level_warn: "Warning", log_level_error: "Error",
      log_level_debug: "Debug", log_auto_scroll: "Auto-scroll",
      clear_log: "Clear", download_log: "Download",
      log_frame_hint: "Frame numbers are clickable",
      log_empty: "No logs yet. Choose an input file and features, then click Start.",
      diagnostics_title: "Run diagnostics", diagnostics_hint: "Sorted by duration, longest first",
      diagnostics_list_label: "Feature timing list",
      diagnostics_summary: "{count} feature(s) · total {total}",
      diagnostics_total: "Total {total}",
      diagnostics_ms_unit: "ms",
      diagnostics_copy: "Copy diagnostics",
      diagnostics_download_json: "Download JSON",
      diagnostics_download_csv: "Download CSV",
      diagnostics_copy_aria: "Copy diagnostics summary",
      diagnostics_json_aria: "Download diagnostics JSON",
      diagnostics_csv_aria: "Download diagnostics CSV",
      diagnostics_status_summary_label: "Status summary",
      diagnostics_status_done: "Done",
      diagnostics_status_error: "Failed",
      diagnostics_status_skipped: "Skipped",
      diagnostics_status_other: "Other",
      diagnostics_slowest: "Slowest",
      diagnostics_slowest_title: "Longest-running feature",
      diagnostics_copied: "Diagnostics summary copied",
      diagnostics_copy_failed: "Copy failed; select the text manually",
      diagnostics_json_downloaded: "Diagnostics JSON downloaded",
      diagnostics_csv_downloaded: "Diagnostics CSV downloaded",
      diagnostics_export_failed: "Failed to export diagnostics: {error}",
      diagnostics_empty: "No diagnostics data for this job",
      diagnostics_copy_job_id: "Job ID",
      diagnostics_copy_job_name: "Job name",
      diagnostics_copy_total: "Total duration",
      diagnostics_copy_features: "Features",
      diagnostics_copy_status: "Status summary",
      diagnostics_copy_breakdown: "Feature timings (slowest first)",
      log_cleared: "Log cleared.",
      log_load_earlier: "Load earlier",
      log_jump_latest: "Jump to latest",
      log_jump_latest_count: "Jump to latest (+{count})",
      log_new_lines: "{count} new log line(s)",
      log_count_window: "Showing {start}–{end} · {matched} matched / {total} total",
      log_count_window_paged: "Showing {start}–{end} · {matched} matched / {total} total · max {limit} lines/page",
      log_count_nomatch: "0 matched / {total} total",
      log_window_hint: "For responsiveness the log view renders at most {limit} lines per page; search, copy and download still cover all logs.",
      copy_log: "Copy logs",
      log_copied: "Logs copied",
      log_copy_failed: "Copy failed; select the text manually",
      artifacts_empty_title: "No artifacts yet",
      artifacts_empty_hint: "This job has not produced any files yet.",
      artifact_download: "Download", download_all: "Download all (.zip)",
      batch_empty_title: "No batch jobs yet",
      batch_empty_hint: "Drop multiple captures or logs into the sidebar to queue them.",
      batch_col_status: "Status", batch_col_file: "File", batch_col_progress: "Progress",
      batch_col_actions: "Actions",
      batch_log: "Log", batch_report: "Report", batch_cancel: "Cancel",
      batch_concurrency: "Concurrency", batch_pause_queue: "Pause queue",
      batch_resume_queue: "Resume queue", batch_merge: "Merge report",
      batch_clear: "Clear finished",
      batch_hint: "Drop multiple captures or logs into the sidebar to queue them. Drag queued jobs to reorder, cancel running ones, or merge completed jobs into a Markdown/HTML report.",
      batch_summary: "Total {total} · running {running} · queued {queued} · done {done} · failed {error} · concurrency {concurrency}",
      batch_paused_suffix: " · paused",
      history_empty_title: "No history yet",
      history_empty_hint: "Completed runs are recorded automatically.",
      history_view: "View report", history_rerun: "Re-run", history_delete: "Delete",
      history_report_title: "Job report",
      report_copy: "Copy report",
      report_copied: "Report copied",
      report_copy_failed: "Copy failed; select the text manually",
      report_copy_empty: "No report text to copy",
      report_download_html: "Download HTML",
      report_download_markdown: "Download Markdown",
      report_html_downloaded: "HTML report downloaded",
      report_markdown_downloaded: "Markdown report downloaded",
      report_download_failed: "Report download failed: {error}",
      history_search_ph: "Search job name / ID / feature / params",
      history_search_label: "Search history jobs",
      history_search_clear: "Clear search",
      history_toolbar_label: "Search and filter history jobs",
      history_filter_feature_label: "Filter by feature",
      history_filter_feature_all: "All features",
      history_filter_status_label: "Filter by status",
      history_filter_status_all: "All statuses",
      history_sort_label: "Sort order",
      history_sort_newest: "Newest first",
      history_sort_oldest: "Oldest first",
      history_sort_name: "Name (A–Z)",
      history_sort_findings: "Result count",
      history_count: "Showing {shown} / {total}",
      history_no_match_title: "No matching history jobs",
      history_no_match_hint: "Adjust the search or filters, or clear them to see all jobs.",
      history_clear_filters: "Clear filters",
      viz_loading: "Computing…",
      viz_metric_label: "Metric", viz_metric_bytes: "By bytes", viz_metric_frames: "By frames",
      viz_buckets_label: "Time buckets", viz_buckets_30: "30 buckets", viz_buckets_60: "60 buckets",
      viz_buckets_120: "120 buckets",
      viz_refresh: "Refresh charts", viz_zoom_reset: "Reset zoom",
      viz_export_svg: "Export SVG", viz_export_png: "Export PNG",
      viz_export_csv: "Export CSV",
      viz_export_csv_title: "Export current timeline as CSV",
      viz_export_csv_downloaded: "Timeline CSV exported",
      viz_export_csv_failed: "Timeline CSV export failed: {error}",
      viz_export_csv_empty: "No timeline data to export",
      drill_copy: "Copy",
      drill_copy_aria: "Copy dialog text",
      drill_copied: "Content copied",
      drill_copy_failed: "Copy failed; select the text manually",
      drill_copy_empty: "Nothing to copy",
      drill_csv: "Download CSV",
      drill_csv_aria: "Download as CSV file",
      drill_csv_downloaded: "CSV downloaded",
      drill_json: "Download JSON",
      drill_json_aria: "Download as JSON file",
      drill_json_downloaded: "JSON downloaded",
      drill_export_failed: "Export failed: {error}",
      drill_export_empty: "No data to export",
      viz_hint: "Timeline supports scroll zoom and drag-to-select; with the keyboard use Left/Right to pick a bucket and Enter/Space to open its packets (when zoomed, arrows pan and Shift+Arrows select; +/- zoom, 0/Home reset, Esc clears zoom). Click a protocol bar to drill into its packets.",
      viz_timeline: "Traffic timeline", viz_topology: "Conversation topology",
      viz_protocols: "Protocol hierarchy",
      viz_talkers: "Top conversations", viz_talkers_log: "Top entities",
      viz_timeline_zoom: "Showing {shown}/{total} buckets (scroll to zoom, drag to select, double-click to reset)",
      viz_timeline_keyboard: "Arrows select a bucket, Enter/Space opens its packets; when zoomed arrows pan and Shift+Arrows select; +/- zoom, 0/Home reset, Esc clears zoom",
      viz_timeline_bucket: "Bucket {index}/{total}: {time}s, {frames} {unit}, {bytes}",
      viz_timeline_bucket_hint: "Press Enter or Space to open packets in this bucket",
      viz_timeline_live: "{bucket}. {hint}",
      viz_timeline_empty: "Select a capture and click Refresh charts.",
      viz_topology_empty: "Refresh charts to show the IP conversation topology.",
      viz_no_data: "No data", viz_no_timeline: "No timeline data",
      viz_no_topology: "No conversation topology available",
      viz_entity_title: "Entity statistics",
      viz_entity_dim_title: "Entity dimension (fields available in this log)",
      viz_entity_refresh: "Refresh", viz_entity_empty: "No entity statistics",
      text_title: "Text / encoding tools",
      decode_input_ph: "Paste Base64 / Hex / URL-encoded text / ciphertext…",
      decode_input_label: "Text to decode",
      decode_output_empty: "Decoded output appears here",
      text_utility_title: "Encoding & hashing tools",
      text_utility_label: "Encoding and hashing tools",
      text_tool_tabs_label: "Choose a text tool",
      text_tool_ops_label: "Operation mode",
      text_tool_base64: "Base64", text_tool_url: "URL", text_tool_hex: "Hex",
      text_tool_rot13: "ROT13", text_tool_json: "JSON",
      text_tool_sha1: "SHA-1", text_tool_sha256: "SHA-256",
      text_tool_jwt: "JWT", text_tool_jwt_aria: "JWT decoder",
      text_tool_op_encode: "Encode", text_tool_op_decode: "Decode",
      text_tool_op_format: "Format", text_tool_op_minify: "Minify",
      text_tool_action_encode: "Encode", text_tool_action_decode: "Decode",
      text_tool_action_format: "Format", text_tool_action_minify: "Minify",
      text_tool_action_rot13: "Apply ROT13", text_tool_action_hash: "Compute hash",
      text_tool_action_jwt: "Decode JWT",
      text_tool_running: "Computing…",
      text_tool_input_label: "Input text",
      text_tool_input_ph: "Enter text to encode, decode or format…",
      text_tool_output_label: "Output",
      text_tool_output_ph: "Result appears here",
      text_tool_copy: "Copy result", text_tool_swap: "Swap input/output", text_tool_clear: "Clear",
      text_tool_load: "Load file",
      text_tool_load_aria: "Load file (max 2 MiB)",
      text_tool_download: "Download result",
      text_tool_download_aria: "Download result (UTF-8 text file)",
      text_tool_downloaded: "Result downloaded",
      text_tool_download_empty: "Nothing to download yet",
      text_tool_file_loading: "Reading file…",
      text_tool_file_loaded: "Loaded file: {name}",
      text_tool_err_file_too_large: "File is too large: {size} ({bytes} bytes); maximum is {limit}",
      text_tool_err_file_utf8: "File is not valid UTF-8 text",
      text_tool_err_file_read: "Failed to read file: {error}",
      text_tool_copied: "Result copied",
      text_tool_copy_failed: "Copy failed; select the text manually",
      text_tool_copy_empty: "Nothing to copy yet",
      text_tool_done: "Done",
      text_tool_hint_base64: "Handles Unicode as UTF-8; decoding ignores whitespace and tolerates missing = padding.",
      text_tool_hint_url: "Encoding uses encodeURIComponent (spaces become %20); decoding rejects invalid percent escapes and leaves + as-is.",
      text_tool_hint_hex: "Encoding emits contiguous lowercase hex; decoding ignores whitespace, commas, colons and 0x prefixes.",
      text_tool_hint_rot13: "ROT13 is symmetric and only shifts ASCII letters A–Z / a–z; other characters are left unchanged.",
      text_tool_hint_json: "Formatting uses 2-space indentation; minifying removes extra whitespace; invalid JSON reports position and reason.",
      text_tool_hint_sha1: "Hashes UTF-8 input with Web Crypto and outputs a lowercase hex SHA-1 digest.",
      text_tool_hint_sha256: "Hashes UTF-8 input with Web Crypto and outputs a lowercase hex SHA-256 digest.",
      text_tool_hint_jwt: "Enter a standard three-segment JWT (header.payload.signature); whitespace is ignored. An empty signature (e.g. alg=none, keep the trailing dot) is allowed; two-segment tokens and five-segment JWE are rejected. Segments are decoded as base64url (padded or unpadded) and must be UTF-8 JSON objects; exp/iat/nbf are shown in the browser's local time zone and UTC with status.",
      text_tool_err_empty: "Enter some text first",
      text_tool_err_generic: "Processing failed: {error}",
      text_tool_err_base64_chars: "Base64 decode failed: invalid character (only A–Z, a–z, 0–9, +, /, = and whitespace are allowed)",
      text_tool_err_base64_padding: "Base64 decode failed: misplaced or excessive = padding",
      text_tool_err_base64_length: "Base64 decode failed: invalid data length",
      text_tool_err_base64_utf8: "Base64 decode failed: result is not valid UTF-8 text",
      text_tool_err_url_percent: "URL decode failed: invalid percent-encoding at character {index}",
      text_tool_err_url_utf8: "URL decode failed: percent-encoded bytes are not valid UTF-8",
      text_tool_err_url_encode: "URL encode failed: input contains characters that cannot be encoded",
      text_tool_err_hex_empty: "Hex decode failed: no hex data to decode",
      text_tool_err_hex_chars: "Hex decode failed: “{char}” at position {index} is not a valid hex digit",
      text_tool_err_hex_odd: "Hex decode failed: hex digit count must be even",
      text_tool_err_hex_utf8: "Hex decode failed: result is not valid UTF-8 text",
      text_tool_err_json: "JSON parse failed: {reason} (line {line}, column {column}, position {index})",
      text_tool_json_err_end: "unexpected end of JSON",
      text_tool_json_err_unexpected: "unexpected character “{char}”",
      text_tool_json_err_prop_name: "property name must be double-quoted",
      text_tool_json_err_colon: "missing colon after property name",
      text_tool_json_err_comma_obj: "missing comma or } after property value",
      text_tool_json_err_comma_arr: "missing comma or ] after array element",
      text_tool_json_err_string: "unterminated string",
      text_tool_json_err_escape: "invalid string escape",
      text_tool_json_err_control: "unescaped control character in string",
      text_tool_json_err_number: "invalid number",
      text_tool_json_err_trailing: "unexpected content after JSON value",
      text_tool_json_err_generic: "syntax error",
      text_tool_err_hash_unavailable: "Web Crypto is unavailable, so hashing cannot run (requires HTTPS or localhost)",
      text_tool_err_hash_failed: "Hashing failed: {error}",
      text_tool_err_jwt_segments: "JWT format error: expected 3 segments (header.payload.signature), got {count}",
      text_tool_err_jwt_empty_segment: "JWT decode failed: {segment} segment is empty",
      text_tool_err_jwt_base64_chars: "JWT decode failed: {segment} segment contains invalid base64url character “{char}” (position {index})",
      text_tool_err_jwt_base64_padding: "JWT decode failed: {segment} segment has misplaced or excessive = padding",
      text_tool_err_jwt_base64_length: "JWT decode failed: {segment} segment has an invalid base64url length",
      text_tool_err_jwt_base64_invalid: "JWT decode failed: {segment} segment is not valid base64url data",
      text_tool_err_jwt_utf8: "JWT decode failed: {segment} segment is not valid UTF-8 text",
      text_tool_err_jwt_json: "JWT decode failed: {segment} segment is not valid JSON: {reason} (line {line}, column {column}, position {index})",
      text_tool_err_jwt_header_object: "JWT decode failed: Header segment must be a JSON object",
      text_tool_err_jwt_payload_object: "JWT decode failed: Payload segment must be a JSON object",
      text_tool_swap_jwt_disabled: "JWT output is a sectioned report and cannot be swapped back as input",
      text_tool_jwt_section_time: "Time Claims",
      text_tool_jwt_label_local: "Local time",
      text_tool_jwt_label_utc: "UTC time",
      text_tool_jwt_label_status: "Status",
      text_tool_jwt_time_note: "Note: local times use the browser time zone {zone} (UTC offset shown per value); UTC times are also provided.",
      text_tool_jwt_status_exp_expired: "Expired (current time is at or after exp)",
      text_tool_jwt_status_exp_valid: "Not expired (current time is before exp)",
      text_tool_jwt_status_nbf_pending: "Not yet valid (current time is before nbf)",
      text_tool_jwt_status_nbf_active: "Active (current time is at or after nbf)",
      text_tool_jwt_status_iat_issued: "Issued (current time is at or after iat)",
      text_tool_jwt_status_iat_future: "Issued in the future",
      text_tool_jwt_time_not_number: "not a finite number; cannot be interpreted as a time",
      text_tool_jwt_time_out_of_range: "outside the representable time range",
      text_tool_jwt_sig_raw: "Raw",
      text_tool_jwt_sig_bytes: "Bytes",
      text_tool_jwt_sig_hex: "Hex",
      text_tool_jwt_sig_empty: "(empty signature: unsigned token, usually alg=none)",
      text_tool_jwt_verify_title: "Signature verification (optional)",
      text_tool_jwt_verify_alg_idle: "Algorithm: detected after decoding",
      text_tool_jwt_verify_alg: "Algorithm: {alg}",
      text_tool_jwt_verify_alg_unknown: "unknown",
      text_tool_jwt_verify_secret_label: "HMAC secret (HS256/HS384/HS512, UTF-8 bytes)",
      text_tool_jwt_verify_secret_ph: "Enter the HMAC secret text…",
      text_tool_jwt_verify_pubkey_label: "RSA public key PEM (RS256/RS384/RS512, SPKI / PKCS#1)",
      text_tool_jwt_verify_pubkey_ph: "Paste a PEM public key (-----BEGIN PUBLIC KEY-----)",
      text_tool_jwt_verify_button: "Verify signature",
      text_tool_jwt_verify_hint: "Signature verification is optional: decoding verifies automatically when the matching secret/public key is filled in, or click “Verify signature”. Results appear only in this area and are never added to the output, copied or downloaded; secrets/public keys stay in page memory and are not written to local storage. HMAC supports HS256/HS384/HS512; RSA supports RS256/RS384/RS512 with an SPKI (BEGIN PUBLIC KEY) or PKCS#1 (BEGIN RSA PUBLIC KEY) PEM public key.",
      text_tool_jwt_verify_ok: "Signature verified (algorithm: {alg})",
      text_tool_jwt_verify_mismatch: "Signature mismatch: the signature does not match the token or key (algorithm: {alg})",
      text_tool_jwt_verify_unsigned: "alg=none unsigned token: no signature to verify, not treated as verified",
      text_tool_jwt_verify_missing_key: "Missing key: enter an HMAC secret or RSA public key (algorithm: {alg})",
      text_tool_jwt_verify_unsupported: "Unsupported signature algorithm: {alg} (only HS256/HS384/HS512 and RS256/RS384/RS512 are supported)",
      text_tool_jwt_verify_pem_reason_missing: "missing PEM header/footer",
      text_tool_jwt_verify_pem_reason_type: "unsupported PEM type {type}",
      text_tool_jwt_verify_pem_reason_empty: "PEM body is empty",
      text_tool_jwt_verify_pem_reason_base64: "invalid PEM Base64 content",
      text_tool_jwt_verify_bad_pubkey_pem: "Public key parse failed: {reason} (provide a PEM public key starting with -----BEGIN PUBLIC KEY----- or -----BEGIN RSA PUBLIC KEY-----)",
      text_tool_jwt_verify_bad_pubkey_import: "Public key parse failed: {error} (make sure it is a valid RSA SPKI or PKCS#1 PEM public key)",
      text_tool_jwt_verify_unavailable: "Web Crypto is unavailable, so signature verification cannot run (requires HTTPS or localhost)",
      text_tool_jwt_verify_token_error: "Cannot verify: {error}",
      text_tool_jwt_verify_failed: "Signature verification failed: {error}",
      about_tagline: "Open-source toolkit for CTF and traffic forensics",
      about_p1: "Fnet is an open-source toolkit for CTF and traffic forensics. It brings protocol parsing, credential extraction, file recovery, steganography/covert-channel detection and decryption into one local WebUI and matching CLI. Inputs can be pcap / pcapng captures or <code>.log</code> / <code>.txt</code> / <code>.jsonl</code> / <code>.csv</code> text logs; captures are parsed with tshark and logs by the built-in parser. Fnet is written in Rust and needs no third-party runtime dependencies.",
      about_p2: "All analysis runs locally. No files are uploaded and no code from captures or logs is executed.",
      about_what: "What it does", about_license: "Open source & license",
      about_runtime: "Runtime information", about_tools: "External tools",
      about_li1: "HTTP / DNS / ICMP / TCP / UDP traffic and conversation overview",
      about_li2: "Deep parsing for Redis / MongoDB / PostgreSQL / LDAP / SMB2 / WebSocket / HTTP2",
      about_li3: "Credential and hash extraction (NTLM / Kerberos / Basic / plaintext)",
      about_li4: "File recovery plus Webshell / Shiro / TLS / RDP decryption",
      about_li5: "Port scanning and host profiling, steganography and covert channels",
      about_li6: "Log timelines, entity failure rates, anomaly spikes and cross-source correlation",
      about_license_p1: "Released under the Apache-2.0 license. You may modify and redistribute it freely; please keep attribution and the license text.",
      about_docs_online: "Online tutorial and feature overview",
      about_docs: "Documentation (CLI / features / WebUI)",
      about_note: "Note: Fnet is intended for lawful education, competitions and authorized testing only. Never execute malicious code from unknown captures or logs.",
      about_runtime_version: "Version", about_runtime_features: "Features",
      about_runtime_user: "User directory", about_runtime_logs: "Log directory",
      about_runtime_cache: "Cache directory", about_runtime_wordlist: "Built-in wordlist",
      about_tools_available: "Available", about_tools_missing: "Not installed",
      packet_title: "Packet", packet_clip: "Export pcap slice",
      packet_wireshark: "Open in Wireshark",
      packet_col_frame: "Frame", packet_col_time: "Time", packet_col_protocol: "Protocol",
      packet_col_summary: "Summary", packet_col_length: "Length",
      packet_no_neighbors: "No context frames", packet_no_detail: "(no detailed decode output)",
      packet_stream: "Follow stream", packet_stream_title: "Follow stream",
      packet_stream_loading: "Loading stream content…",
      packet_stream_failed: "Failed to read stream", packet_stream_retry: "Retry",
      packet_stream_ascii: "ASCII text", packet_stream_raw: "Raw (hex)",
      packet_stream_format_label: "Stream format",
      packet_stream_number: "Stream", packet_stream_bytes: "{bytes} bytes",
      packet_stream_truncated: "Stream content is too long and was truncated (showing the first {limit}).",
      packet_stream_empty: "The stream contains no data.",
      packet_stream_copy: "Copy", packet_stream_download: "Download .txt",
      packet_stream_copied: "Stream content copied to clipboard",
      packet_stream_copy_failed: "Copy failed; select the text manually",
      packet_stream_downloaded: "Stream content downloaded",
      packet_stream_content_label: "Stream content",
      live_title: "Live capture", live_interface: "Interface",
      live_filter: "Capture filter (BPF, optional)", live_filter_ph: "e.g. tcp port 80",
      live_name: "File name tag (optional)",
      live_analyze: "Analyze after stopping", live_start: "Start", live_stop: "Stop",
      live_not_started: "Not started",
      modal_title: "Settings", modal_cancel: "Cancel", modal_ok: "OK", close: "Close",
      shortcuts_title: "Keyboard shortcuts",
      shortcuts_body: "Ctrl / Cmd + K\tFocus feature search\n/\tFocus feature search\nCtrl / Cmd + Shift + P\tOpen command palette\nCtrl / Cmd + Enter\tStart analysis\n?\tShow shortcuts\nEsc\tClose dialogs / menus / sidebar\nTimeline: scroll to zoom, drag to select, double-click to reset; arrows select a bucket, Enter/Space drills down, +/- zoom, 0/Home reset, Esc clears zoom",
      shortcuts_group_global: "Global",
      shortcuts_group_findings: "Findings",
      shortcuts_group_timeline: "Timeline",
      shortcuts_group_text: "Text tools",
      shortcuts_group_nav: "Menus & lists",
      shortcuts_global_search: "Focus feature search",
      shortcuts_global_search_slash: "Focus feature search outside inputs",
      shortcuts_global_run: "Start analysis",
      shortcuts_global_help: "Open keyboard shortcuts help",
      shortcuts_global_escape: "Close dialogs / menus / sidebar; cancel upload or drag",
      shortcuts_findings_sort: "Toggle ascending / descending / default sort on a sortable header",
      shortcuts_findings_open: "Open finding details from a result row",
      shortcuts_findings_frame: "Jump to a frame from the frame input",
      shortcuts_timeline_select: "Select adjacent buckets; arrows pan when zoomed",
      shortcuts_timeline_shift: "Keep selecting buckets while zoomed",
      shortcuts_timeline_drill: "Drill down into packets of the current bucket",
      shortcuts_timeline_zoom: "Zoom in / out of the timeline",
      shortcuts_timeline_reset: "Reset zoom",
      shortcuts_timeline_cancel: "Clear zoom or cancel an in-progress drag selection",
      shortcuts_timeline_mouse: "Scroll to zoom, drag to select, double-click to reset",
      shortcuts_key_mouse: "Wheel / Drag / Double-click",
      shortcuts_text_run: "Run the current text tool from its input (does not trigger global Start)",
      shortcuts_text_buttons: "Copy the result, swap input/output, clear input and output",
      shortcuts_key_text_buttons: "Copy / Swap / Clear",
      shortcuts_nav_menu: "Move focus within an open menu",
      shortcuts_nav_tabs: "Switch between panel tabs",
      shortcuts_nav_batch: "Reorder queued jobs when the batch grip is focused",
      shortcuts_nav_clear_search: "Clear the feature search or history search input",
      shortcuts_nav_drop: "Open the file picker from the drop zone",
      shortcuts_nav_path: "Apply the server-local path input",
      ws_type: "Decryption type", ws_off: "Disable Webshell decryption", ws_auto: "Auto-detect type and key",
      ws_godzilla: "Godzilla", ws_behinder: "Behinder",
      ws_antsword: "AntSword", ws_caidao: "Caidao", ws_tianxie: "Tianxie",
      ws_password: "Connection password / key", ws_password_ph: "e.g. pass / e45e329feb5d925b",
      ws_filter: "Display filter", ws_filter_ph: "e.g. http; leave empty to scan all HTTP",
      ws_run: "Run Webshell decryption",
      shiro_mode_label: "Detection mode", shiro_auto: "Auto-detect type and key",
      shiro_diy: "Manual type and key", shiro_cookie: "Cookie keyword",
      shiro_key_label: "Key (Base64)", shiro_enctype_label: "Encryption",
      winrm_auth_label: "Authentication", winrm_hash: "Use NTLM HASH",
      winrm_password_opt: "Use password", winrm_ntlm_label: "NTLM HASH",
      winrm_ntlm_ph: "32-hex-digit NT hash",
      sql_regex_label: "SQL regex", sql_success_label: "Response contains",
      sql_success_ph: "e.g. success / welcome",
      sql_compare_label: "Success condition", sql_contains: "Contains",
      sql_not_contains: "Does not contain",
      sql_time_label: "Time-based threshold (s)", sql_char_label: "Query value is a character",
      sql_reverse_label: "Reverse index", sql_post_only_label: "POST requests only",
      sql_post_only_title: "Only analyze SQL blind/binary injection in POST requests; skip GET and other methods",
      sql_log_label: "Blind SQL log path",
      log_extra_label: "Extra log paths (comma separated)",
      log_window_label: "Correlation window (s)",
      log_gap_label: "Activity cluster gap (s)", log_risk_label: "Command risk threshold (1–100)",
      keywords_label: "Custom keywords (semicolon separated)", wordlist_label: "Wordlist path",
      auto_regex_label: "Auto-detect regex", post_only_label: "POST requests only",
      post_only_title: "Keyword scan only checks POST requests; skip other methods",
      decode_aux_label: "Encoding assist scan",
      brand_tagline: "CTF traffic analysis toolkit",
      app_title: "Fnet - CTF Traffic Analysis Toolkit",
      loading: "Loading…",
      log_no_match: "No matching log lines.",
      tshark_status: "tshark status",
      language_label: "Interface language",
      theme_label: "Theme",
      start_title: "Start analysis (Ctrl+Enter)",
      live_title_hint: "Capture live traffic with tshark",
      progress_label: "Analysis progress",
      winrm_password_label: "Password",
      winrm_port_label: "Port",
      theme_dark: "Graphite", theme_light: "Daylight", theme_pink0: "Blossom",
      theme_pink1: "Dusk Rose", theme_pink2blue: "Berry",
      kind_flag: "Flag", kind_credential: "Credential", kind_hash: "Hash",
      kind_http: "HTTP", kind_webshell: "Webshell", kind_sql: "SQL injection",
      kind_dns: "DNS", kind_file: "File", kind_protocol: "Protocol",
      kind_tls_fingerprint: "TLS fingerprint", kind_rule: "Custom rule",
      kind_log: "Log", kind_other: "Other",
      menu_open_file: "Open file…",
      menu_view_report: "View HTML report",
      menu_export_report: "Export analysis report…",
      menu_download_report: "Download plain-text report",
      menu_export_objects: "Export all files",
      menu_carve: "Carve all files",
      menu_repair: "Repair capture",
      menu_etl: "Convert ETL to PCAPNG",
      menu_shutdown: "Stop WebUI server",
      menu_stats_ports: "Open port scan statistics",
      menu_stats_http_uri: "HTTP URI statistics",
      menu_stats_ip: "IP conversations",
      menu_stats_hierarchy: "Protocol hierarchy",
      menu_set_tls_keylog: "Set TLS keylog path",
      menu_set_cobaltstrike: "Set CS keys / minidump",
      menu_set_passwddir: "Set cracking wordlist",
      menu_set_javapath: "Set Java path",
      menu_set_rdp: "Set RDP private key / keylog",
      menu_set_antsword: "Set AntSword RSA public key",
      menu_set_tshark: "Set tshark path",
      menu_rules_settings: "Custom rules…",
      menu_upload_rules: "Import rules file…",
      menu_upload_tls_keylog: "Upload TLS keylog…",
      menu_upload_tls_key: "Upload TLS private key…",
      menu_save_config: "Save custom config",
      menu_reload_config: "Reload config",
      menu_open_log: "Open log directory",
      menu_maintenance: "Storage & cleanup…",
      menu_export_config: "Export config…",
      menu_export_config_title: "Export configuration (may contain sensitive data)",
      menu_import_config: "Import config…",
      menu_import_config_title: "Import configuration and overwrite the current config",
      menu_tool_cyberchef: "CyberChef",
      menu_tool_wireshark: "Open in Wireshark",
      menu_tool_foremost: "Foremost file carving",
      menu_tool_pcapfix: "PcapFix repair",
      menu_tool_hashcat: "Hashcat",
      menu_tool_john: "John the Ripper",
      menu_plugin_add: "Add tool…",
      menu_plugin_manage: "Manage custom tools",
      menu_special_http_login: "Detect successful HTTP logins",
      menu_special_webshell: "Decrypt Webshell traffic",
      menu_special_credentials: "Protocol credentials (Redis/MongoDB/PostgreSQL/LDAP/WebSocket/HTTP2)",
      menu_special_smb2: "SMB2 file access & NTLM auth",
      menu_special_detect: "Protocol auto-detection (non-default ports)",
      menu_special_flag_deep: "Deep flag scan (reassembly/decoding/files)",
      menu_special_correlate: "Cross-protocol credential correlation",
      menu_special_timeline: "Auth & lateral movement timeline",
      menu_help_shortcuts: "Keyboard shortcuts",
      menu_help_shortcuts_title: "Keyboard shortcuts (?)",
      menu_help_oss: "Open-source notice",
      menu_help_repo: "Repository",
      menu_help_update: "Check for updates",
      menu_help_about: "About Fnet",
      config_export_title: "Export configuration",
      config_export_confirm: "Export",
      config_export_busy: "Exporting…",
      config_export_warning: "Configuration may contain sensitive information such as passwords, keys and paths. Keep the exported JSON file safe; do not upload it publicly or share it with others.",
      config_export_sections_aria: "Configuration sections to export",
      config_export_done: "Configuration exported (may contain passwords, keys, paths and other sensitive data; keep it safe)",
      config_export_failed: "Failed to export configuration: {error}",
      config_import_title: "Import configuration",
      config_import_confirm: "Import and overwrite",
      config_import_busy: "Importing…",
      config_import_choose_file: "Choose a configuration file to import",
      config_import_warning: "Importing will overwrite the current configuration, and the file may contain sensitive fields such as passwords, keys and paths. Make sure the file comes from a trusted source.",
      config_import_preview_aria: "Import configuration preview",
      config_import_sections_aria: "Configuration sections to import",
      config_import_file: "File: {file}",
      config_import_keys: "{count} key(s)",
      config_import_total: "{sections} section(s), {keys} key(s) total",
      config_import_too_large: "Configuration file is too large (maximum 1 MiB)",
      config_import_read_failed: "Failed to read configuration file: {error}",
      config_import_invalid_json: "Configuration file is not valid JSON: {error}",
      config_import_err_not_object: "The configuration file must contain a JSON object at the top level",
      config_import_err_unknown_section: "Unsupported configuration section: {section} (only config / paths / plugins are supported)",
      config_import_err_section_object: "Configuration section {section} must be a JSON object",
      config_import_err_empty_key: "Configuration section {section} contains an empty key",
      config_import_err_value: "The value of {key} must be a string, number or boolean",
      config_import_err_no_sections: "The configuration file has no importable sections (config / paths / plugins)",
      config_import_err_no_keys: "The configuration file has no importable keys",
      config_import_err_invalid: "Invalid configuration file format",
      config_import_failed: "Failed to import configuration: {error}",
      config_import_done: "Configuration imported ({sections} section(s), {keys} key(s))",
      config_import_partial: "Partial import failure: saved {ok}/{total} sections; {detail}",
      config_import_failure_item: "{section}: {error}",
      config_import_failure_sep: "; ",
      config_refresh_failed: "Configuration saved, but refreshing the UI failed: {error}",
      command_palette_title: "Command palette",
      command_palette_button: "Command palette (Ctrl+Shift+P)",
      command_palette_hint: "Type to filter commands, use the arrow keys, Home/End or PageUp/PageDown to select, Enter to run, Esc to close",
      command_placeholder: "Search commands, tabs, scene presets or features…",
      command_input_label: "Search commands",
      command_close: "Close command palette",
      command_list_label: "Command list",
      command_empty_title: "No matching commands",
      command_empty_hint: "Try another keyword, or press Esc to close",
      command_foot_navigate: "Select",
      command_foot_page: "Page",
      command_foot_run: "Run",
      command_foot_close: "Close",
      command_group_recent: "Recently used",
      command_group_actions: "Actions",
      command_group_nav: "Navigation",
      command_group_presets: "Scene presets",
      command_group_features: "Features",
      command_current: "Current",
      command_theme_item: "Switch theme: {name}",
      command_lang_item: "Switch language: {name}",
      command_lang_zh: "Chinese",
      command_lang_en: "English",
      command_nav_item: "Switch to {name}",
      command_preset_item: "Apply preset: {title}",
      command_resume: "Resume",
      command_feature_checked: "Selected",
      command_result_count: "{count} results",
      command_overflow: "{count} more results — type to narrow the list",
      command_start_unavailable: "Choose a file and select at least one feature first",
      command_no_active_job: "No active job is running",
      menu_help_command_palette: "Command palette…",
      shortcuts_global_command_palette: "Open the command palette",
      maintenance_title: "Storage & cleanup",
      maintenance_total: "Total usage",
      maintenance_loading: "Calculating storage usage…",
      maintenance_retry: "Retry",
      maintenance_tshark_cache: "tshark cache",
      maintenance_jobs: "Completed jobs",
      maintenance_uploads: "Uploaded temporary files",
      maintenance_uploads_meta: "{count} file(s) · {deletable} cleanable ({size})",
      maintenance_uploads_empty: "No unreferenced uploads to clean.",
      maintenance_uploads_grace_minutes: "Files modified within the last {minutes} minute(s) are kept.",
      maintenance_uploads_grace_seconds: "Files modified within the last {seconds} second(s) are kept.",
      maintenance_uploads_grace_off: "The upload cleanup grace period is disabled; all unreferenced uploads can be cleaned.",
      maintenance_uploads_recent: "{count} recently modified file(s) ({size}) are protected by the grace period.",
      maintenance_uploads_only_recent: "Only {count} recently modified file(s) ({size}) are protected by the grace period; they can be cleaned later.",
      maintenance_copy_path: "Copy path",
      maintenance_copy_path_tshark: "Copy tshark cache path",
      maintenance_copy_path_jobs: "Copy completed jobs path",
      maintenance_copy_path_uploads: "Copy uploaded temporary files path",
      maintenance_path_copied: "Path copied",
      maintenance_path_copy_failed: "Failed to copy path; select it manually",
      maintenance_path_empty: "No path to copy",
      maintenance_path: "Path: {path}",
      maintenance_files: "{count} file(s)",
      maintenance_jobs_meta: "{count} job(s) · {deletable} deletable · {active} active",
      maintenance_clean_tshark: "Clean tshark cache",
      maintenance_clean_jobs: "Clean completed jobs",
      maintenance_clean_uploads: "Clean unreferenced uploads",
      maintenance_confirm_tshark: "Confirm cleaning the tshark cache? All files in the cache directory will be deleted; keys, rules, uploads and jobs are untouched.",
      maintenance_confirm_jobs: "Confirm cleaning completed jobs? Directories, artifacts and annotations of done, failed and cancelled jobs will be permanently deleted; paused and active jobs are kept.",
      maintenance_confirm_uploads: "Confirm cleaning unreferenced uploads? Files in the uploads directory that no job references will be deleted; in-progress .part files, referenced files, recently modified files within the grace period, keys, rules, tshark cache and job directories are kept.",
      maintenance_confirm: "Confirm cleanup",
      maintenance_cancel: "Cancel",
      maintenance_busy: "Cleaning…",
      maintenance_active_block: "Active jobs are queued or running; the tshark cache cannot be cleaned right now.",
      maintenance_cleaned: "Cleanup complete, freed {size}",
      maintenance_cleaned_jobs: "Cleanup complete: removed {count} job(s), freed {size}",
      maintenance_cleaned_uploads: "Cleanup complete: removed {count} unreferenced upload file(s), freed {size}",
      maintenance_cleaned_uploads_kept: "Cleanup complete: removed {count} unreferenced upload file(s), kept {kept} recent file(s) within the grace period, freed {size}",
      maintenance_failed: "Cleanup failed: {error}",
      maintenance_load_failed: "Failed to load storage usage: {error}",
    },
  };

  function t(key, fallback = "") {
    const dict = I18N[state.language] || I18N.zh;
    return dict[key] || (I18N.zh[key] ?? fallback ?? key);
  }

  function msg(zh, en) {
    return state.language === "en" ? en : zh;
  }

  function applyLanguage(lang, persist = false) {
    state.language = lang === "en" ? "en" : "zh";
    document.documentElement.lang = state.language === "en" ? "en" : "zh-CN";
    document.title = t("app_title");
    $$("[data-i18n]").forEach((node) => {
      const value = t(node.dataset.i18n);
      if (value) node.textContent = value;
    });
    $$("[data-i18n-html]").forEach((node) => {
      const value = t(node.dataset.i18nHtml);
      if (value) node.innerHTML = value;
    });
    $$("[data-i18n-placeholder]").forEach((node) => {
      const value = t(node.dataset.i18nPlaceholder);
      if (value) node.placeholder = value;
    });
    $$("[data-i18n-title]").forEach((node) => {
      const value = t(node.dataset.i18nTitle);
      if (value) node.title = value;
    });
    $$("[data-i18n-aria-label]").forEach((node) => {
      const value = t(node.dataset.i18nAriaLabel);
      if (value) node.setAttribute("aria-label", value);
    });
    const selector = $("#lang-select");
    if (selector) selector.value = state.language;
    if (state.meta) {
      refreshKindLabels();
      renderThemeOptions();
      renderFeatures();
      renderSamples();
      refreshLanguageDependentUI();
    }
    refreshCompareLanguage();
    if (persist) {
      saveConfig("config", { language: state.language }).catch(() => {});
      localStorage.setItem("fnet.lang", state.language);
    }
  }

  function refreshLanguageDependentUI() {
    updateTsharkBadge();
    renderFindingsKindOptions();
    renderPresets();
    renderRecentFeatures();
    refreshSelected();
    refreshJobStateBadge();
    setPauseButton();
    updateFileMeta();
    renderHistory();
    renderBatch();
    renderFindings();
    renderDiagnostics();
    if (state.jobId) renderArtifacts({ id: state.jobId }, state.artifacts);
    else renderArtifacts(null, []);
    renderTools((state.meta && state.meta.tools) || {});
    renderRuntime();
    if (!state.pcap) {
      setText("#file-name", t("file_name_empty"));
      setText("#file-meta", t("file_meta_empty"));
    }
    const modal = $("#modal");
    if (modal && modal.classList.contains("hidden")) {
      setText("#modal-title", t("modal_title"));
    }
    const cancel = $("#modal-cancel");
    if (cancel) cancel.textContent = t("modal_cancel");
    const ok = $("#modal-ok");
    if (ok && !ok.dataset.customLabel) ok.textContent = t("modal_ok");
    refreshLogLanguage();
    updateLogMeta();
    const decodeOut = $("#decode-output");
    if (decodeOut && decodeOut.classList.contains("muted")) {
      decodeOut.innerHTML = decodeOut.querySelector(".empty-state")
        ? emptyState(t("decode_no_result"), "", "search")
        : `<span data-i18n="decode_output_empty">${esc(t("decode_output_empty"))}</span>`;
    }
    syncTextToolUI();
    if (state.viz.timeline || state.viz.topology) {
      renderViz();
      const talkersTitle = document.querySelector("#viz-talkers")
        ?.closest(".viz-card")?.querySelector("h4");
      if (talkersTitle) {
        talkersTitle.textContent = state.viz.log
          ? t("viz_talkers_log") : t("viz_talkers");
      }
      if (state.viz.entityData && $("#viz-entities-card")) {
        renderEntityStats(state.viz.entityData);
      }
    }
    if (packetState.stream) renderPacketStream();
    refreshMaintenanceLanguage();
    updateStatusBar();
  }

  function refreshJobStateBadge() {
    const badge = $("#job-state");
    if (!badge) return;
    const status = state.jobStatus || "idle";
    if (status === "idle") {
      badge.textContent = t("status_idle");
      badge.className = "badge muted";
      return;
    }
    const base = statusLabel(status);
    badge.textContent = status === "running" && state.jobCurrent
      ? `${base} · ${state.jobCurrent}` : base;
  }

  /* ------------------------------------------------------------ helpers */
  function isEditableTarget(target) {
    if (!target) return false;
    if (typeof target.closest === "function") {
      if (target.closest("input, textarea, select")) return true;
      const editable = target.closest("[contenteditable]");
      if (editable && editable.getAttribute("contenteditable") !== "false") return true;
    }
    return !!target.isContentEditable;
  }

  async function api(path, options = {}) {
    const opts = { ...options };
    const headers = { "X-Fnet-Token": TOKEN, ...(opts.headers || {}) };
    if (opts.body && typeof opts.body !== "string" &&
        !(opts.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const response = await fetch(path, { ...opts, headers });
    let data = null;
    const type = response.headers.get("content-type") || "";
    if (type.includes("application/json")) {
      data = await response.json();
    } else {
      const text = await response.text();
      data = { ok: response.ok, text };
    }
    if (!response.ok || data.ok === false) {
      throw new Error(data.error || data.text || `HTTP ${response.status}`);
    }
    return data;
  }

  function toast(message, kind = "info", timeout = 4200) {
    const node = $("#toast");
    const iconName = kind === "error" ? "alert"
      : kind === "good" ? "check" : kind === "warn" ? "warn" : "info";
    node.innerHTML = `<span class="toast-icon" aria-hidden="true">${icon(iconName)}</span>`
      + '<span class="toast-msg"></span>';
    $(".toast-msg", node).textContent = message;
    node.className = `toast ${kind}`;
    node.setAttribute("role", kind === "error" ? "alert" : "status");
    node.setAttribute("aria-live", kind === "error" ? "assertive" : "polite");
    clearTimeout(node._timer);
    node._timer = setTimeout(() => node.classList.add("hidden"), timeout);
  }

  function val(id) { const el = $("#" + id); return el ? el.value.trim() : ""; }
  function checked(id) { const el = $("#" + id); return !!(el && el.checked); }
  function setVal(id, value) { const el = $("#" + id); if (el) el.value = value ?? ""; }
  function setChecked(id, value) { const el = $("#" + id); if (el) el.checked = !!value; }
  function setText(sel, value) { const el = $(sel); if (el) el.textContent = value ?? ""; }
  function setLinkDisabled(link, disabled) {
    if (!link) return;
    link.classList.toggle("disabled", disabled);
    if (disabled) {
      link.setAttribute("aria-disabled", "true");
      link.removeAttribute("href");
    } else {
      link.removeAttribute("aria-disabled");
    }
  }

  function exportFileTag(jobId) {
    const job = String(jobId || "").trim();
    if (job) return job.slice(0, 8);
    const source = String(state.fileName || state.pcap || "").split(/[\\/]/).pop() || "";
    const base = source.replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return base || "capture";
  }

  function fmtSize(bytes) {
    if (!bytes && bytes !== 0) return "";
    const units = ["B", "KB", "MB", "GB"];
    let value = bytes, unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
    return `${value.toFixed(unit ? 1 : 0)} ${units[unit]}`;
  }

  // Line icons keep the sidebar readable without loading an icon font.
  const CATEGORY_ICONS = {
    text: '<path d="M4 6h16M4 12h16M4 18h10"/>',
    http: '<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c2.2 2.3 3.3 5 3.3 8S14.2 17.7 12 20M12 4c-2.2 2.3-3.3 5-3.3 8S9.8 17.7 12 20"/>',
    webshell: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 6l-3 12"/>',
    sql: '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"/>',
    c2: '<path d="M12 3v6M12 15v6M3 12h6M15 12h6"/><circle cx="12" cy="12" r="3"/>',
    auth: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v2"/>',
    flow: '<path d="M4 7h11l-3-3M20 17H9l3 3"/>',
    ics: '<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M8 9h8M8 13h8M8 17h4"/>',
    usb: '<path d="M12 21V5m0 0 3 3m-3-3L9 8"/><path d="M8 13h8M8 13l-2-2m2 2v3M16 13l2-2m-2 2v3"/>',
    wireless: '<path d="M4 9a12 12 0 0 1 16 0M7 12.5a8 8 0 0 1 10 0M10 16a4 4 0 0 1 4 0"/><circle cx="12" cy="19" r="1"/>',
    tls: '<path d="M12 3.5 19 6v5c0 4-3 7-7 9-4-2-7-5-7-9V6z"/><path d="M9.5 11.5 11 13l3.5-3.5"/>',
    misc: '<path d="M12 3.5 14 9l5.5 2-5.5 2-2 5.5-2-5.5L4.5 11 10 9z"/>',
    rdp: '<rect x="3.5" y="5" width="17" height="11" rx="2"/><path d="M8 20h8M12 16v4"/>',
  };

  // Shared 24px line icons for dynamically rendered buttons and states.
  const UI_ICONS = {
    refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
    download: '<path d="M12 4v11m0 0 4-4m-4 4-4-4"/><path d="M5 19h14"/>',
    chevronLeft: '<path d="m14 6-6 6 6 6"/>',
    chevronRight: '<path d="m10 6 6 6-6 6"/>',
    chevronsLeft: '<path d="m11 6-6 6 6 6M18 6l-6 6 6 6"/>',
    chevronsRight: '<path d="m6 6 6 6-6 6M13 6l6 6-6 6"/>',
    file: '<path d="M6 3.5h7l4.5 4.5V20a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1z"/><path d="M13 3.5V8h4.5"/>',
    check: '<path d="m5 12.5 4.5 4.5L19 7"/>',
    close: '<path d="m6 6 12 12M18 6 6 18"/>',
    star: '<path d="m12 3.5 2.6 5.4 5.9.8-4.3 4.1 1 5.9-5.2-2.8-5.2 2.8 1-5.9L3.5 9.7l5.9-.8z"/>',
    note: '<path d="M5 4.5h14v15H5z"/><path d="M8.5 9h7M8.5 13h7M8.5 17h4"/>',
    alert: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5v5M12 16h.01"/>',
    warn: '<path d="M12 4 21 19H3z"/><path d="M12 9v4M12 16.5h.01"/>',
    info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5M12 7.5h.01"/>',
    inbox: '<path d="M4 13.5 6.5 5h11L20 13.5V19H4z"/><path d="M4 13.5h4l1.5 2.5h5l1.5-2.5h4"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4 4"/>',
    history: '<circle cx="12" cy="12" r="8"/><path d="M12 8v5l3 2"/>',
    folder: '<path d="M3.5 7A1.5 1.5 0 0 1 5 5.5h4l2 2h8A1.5 1.5 0 0 1 20.5 9v8A1.5 1.5 0 0 1 19 18.5H5A1.5 1.5 0 0 1 3.5 17z"/>',
    upload: '<path d="M12 16V4m0 0L7 9m5-5 5 5"/><path d="M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15"/>',
    play: '<path d="m8 5 11 7-11 7z"/>',
    pause: '<path d="M9 5v14M15 5v14"/>',
    stop: '<rect x="6.5" y="6.5" width="11" height="11" rx="2"/>',
    theme: '<path d="M12 3.5a8.5 8.5 0 1 0 0 17c1.4 0 2.2-.8 2.2-1.8 0-.7-.3-1.2-.3-1.9 0-1 .8-1.8 1.9-1.8h1.7a2.5 2.5 0 0 0 2.5-2.5c0-4.9-3.7-9-8-9z"/><circle cx="8" cy="10" r="1"/><circle cx="12" cy="7.5" r="1"/><circle cx="16" cy="10" r="1"/>',
    language: '<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c2.2 2.3 3.3 5 3.3 8S14.2 17.7 12 20M12 4c-2.2 2.3-3.3 5-3.3 8S9.8 17.7 12 20"/>',
    chart: '<path d="M4 19V9M10 19V4.5M16 19v-6.5M22 19H2"/>',
    code: '<path d="m9 8.5-4 3.5 4 3.5M15 8.5l4 3.5-4 3.5"/>',
    keyboard: '<rect x="3.5" y="6" width="17" height="12" rx="2"/><path d="M7 10h.01M10.5 10h.01M14 10h.01M17.5 10h.01M7.5 14h9"/>',
    broadcast: '<circle cx="12" cy="12" r="2"/><path d="M7.8 7.8a6 6 0 0 0 0 8.4M16.2 7.8a6 6 0 0 1 0 8.4M4.8 4.8a10 10 0 0 0 0 14.4M19.2 4.8a10 10 0 0 1 0 14.4"/>',
    trash: '<path d="M4 7h16"/><path d="M9 7V4.5h6V7"/><path d="M6.5 7l1 13h9l1-13"/><path d="M10 11v5M14 11v5"/>',
  };

  function icon(name, cls = "") {
    const body = UI_ICONS[name] || UI_ICONS.info;
    return `<svg${cls ? ` class="${cls}"` : ""} viewBox="0 0 24 24" fill="none" `
      + `stroke="currentColor" stroke-width="1.8" stroke-linecap="round" `
      + `stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
  }

  function emptyState(title, hint, iconName = "inbox") {
    return `<div class="empty-state">
      <span class="empty-icon" aria-hidden="true">${icon(iconName)}</span>
      <div class="empty-title">${esc(title)}</div>
      ${hint ? `<div class="empty-hint">${esc(hint)}</div>` : ""}
    </div>`;
  }

  function nowTime() {
    return new Date().toLocaleTimeString("zh-CN", { hour12: false });
  }

  /* --------------------------------------------------------------- init */
  async function init() {
    state.meta = await api("/api/meta");
    const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || "");
    setText("#search-kbd", isMac ? "⌘ K" : "Ctrl K");
    restoreRecentFeatures();
    restoreRecentCommands();
    restoreReportSections();
    applyMeta(state.meta);
    applyLanguage(state.meta.language
      || localStorage.getItem("fnet.lang") || "zh");
    bindEvents();
    switchTab("log");
    syncSidebarAccessibility();
    restoreLocalSettings();
    restoreFindingsColumns();
    applyTheme(state.meta.theme || localStorage.getItem("fnet.theme") || "dark");
    applyInitial(state.meta.initial);
    refreshSelected();
    setText("#version", state.meta.version);
    setText("#about-version", state.meta.version);
    setText("#status-version", state.meta.version);
    setText("#user-dir", state.meta.paths.user);
    renderTools(state.meta.tools);
    renderRuntime();
    updateStatusBar();
    loadHistory().catch(() => {});
    if (!state.meta.tools.tshark?.available && state.inputKind !== "log") {
      toast(msg("未找到 tshark，依赖 tshark 的分析功能不可用。\nDebian/Ubuntu: sudo apt install tshark",
        "tshark was not found; features that depend on it are unavailable.\nDebian/Ubuntu: sudo apt install tshark"),
      "warn", 9000);
    }
  }

  function applyMeta(meta) {
    // Theme selector
    renderThemeOptions();
    const select = $("#theme-select");
    if (select) select.value = meta.theme || "dark";

    // Structured finding kinds for the result table filter.
    state.findingsKinds = Object.fromEntries(
      ((meta.findings && meta.findings.kinds) || [])
        .map((kind) => [kind.key, kind.name]));
    refreshKindLabels();
    renderFindingsKindOptions();
    renderFindingsAnnotationOptions();

    // Feature list grouped by category.
    state.features = meta.features || [];
    state.presets = meta.presets || [];
    renderFeatures();
    renderSamples();
    renderPresets();

    // Config derived defaults.
    const cfg = (meta.config && meta.config.config) || {};
    setVal("wordlist", cfg.passwddir || meta.paths.wordlist);
    setVal("sql_success", cfg.sql_success || "");
    setVal("sql_time_threshold", cfg.sql_time_threshold || "1.0");
    setVal("webshell_password", cfg.webshell_password || "");
    setVal("shiro_key", cfg.shiro_key || "");
    setVal("winrm_port", cfg.winrm_port || "5985");

    updateTsharkBadge();
  }

  function refreshKindLabels() {
    const kinds = ((state.meta && state.meta.findings && state.meta.findings.kinds) || []);
    const labels = {};
    kinds.forEach((kind) => {
      labels[kind.key] = state.language === "en"
        ? t(`kind_${kind.key}`, kind.name) : kind.name;
    });
    state.kindLabels = labels;
  }

  function kindLabel(key) {
    if (state.kindLabels[key]) return state.kindLabels[key];
    return state.language === "en" ? t(`kind_${key}`, key) : (key || "");
  }

  function featureTitle(item) {
    if (!item) return "";
    if (state.language === "en" && item.checkbox) {
      const feature = state.featureMap.get(item.checkbox);
      if (feature && feature.title_en) return feature.title_en;
    }
    return item.feature || "";
  }

  function historyFeatureTitles(job) {
    if (state.language === "en" && Array.isArray(job.features) && job.features.length) {
      const titles = job.features.map((id) => {
        const feature = state.featureMap.get(id);
        return feature ? (feature.title_en || feature.title) : "";
      }).filter(Boolean);
      if (titles.length) return titles;
    }
    return job.feature_titles || [];
  }

  function renderFindingsKindOptions() {
    const select = $("#findings-kind");
    if (!select) return;
    const current = select.value || "all";
    const kinds = ((state.meta && state.meta.findings && state.meta.findings.kinds) || []);
    select.innerHTML = `<option value="all">${esc(t("all_kinds"))}</option>` +
      kinds.map((kind) =>
        `<option value="${esc(kind.key)}">${esc(kindLabel(kind.key))}</option>`).join("");
    select.value = current;
  }

  function updateTsharkBadge() {
    const badge = $("#tshark-badge");
    if (!badge || !state.meta) return;
    const tool = (state.meta.tools || {}).tshark;
    const ok = !!(tool && tool.available);
    badge.textContent = ok ? t("tshark_ready") : t("tshark_missing");
    badge.className = `badge ${ok ? "ok" : "bad"}`;
    badge.title = tool && tool.path
      ? `${t("tshark_status")}: ${tool.path}` : t("tshark_missing");
  }

  function updateStatusBar() {
    const status = state.jobStatus || "idle";
    const dot = $("#status-dot");
    if (dot) dot.className = `status-dot ${status}`;
    const track = $("#progress-bar");
    if (track && track.parentElement) {
      track.parentElement.classList.toggle("running", status === "running");
    }
    const job = $("#status-job");
    if (job) {
      const label = status === "idle" ? t("status_idle") : statusLabel(status);
      const current = status === "running" && state.jobCurrent
        ? ` · ${state.jobCurrent}` : "";
      job.textContent = state.jobId && status !== "idle"
        ? `${label}${current} · ${String(state.jobId).slice(0, 8)}`
        : label;
    }
    const selected = $("#status-selected");
    if (selected) {
      selected.textContent = t("status_selected")
        .replace("{count}", String(state.selectedCount));
    }
  }

  function renderFeatures() {
    const meta = state.meta || {};
    const english = (state.language || "zh") === "en";
    const previous = new Set($$("#features input[type=checkbox]:checked")
      .map((box) => box.value));
    const hadList = $$("#features input[type=checkbox]").length > 0;
    const container = $("#features");
    if (!container) return;
    container.innerHTML = "";
    state.featureMap = new Map((meta.features || [])
      .map((feature) => [feature.checkbox, feature]));
    state.featureInputs = new Map();
    (meta.categories || []).forEach((category) => {
      const features = (meta.features || [])
        .filter((f) => f.category === category.key);
      if (!features.length) return;
      const label = english
        ? (category.name_en || category.name) : category.name;
      const details = document.createElement("details");
      details.className = "feature-group";
      details.dataset.category = category.key;
      details.open = ["text", "http", "webshell", "sql", "c2", "auth"]
        .includes(category.key) || (state.featureSearch
          ? features.some((f) => matchesSearch(f, category))
          : false);
      const count = features.filter((f) => f.default).length;
      const icon = CATEGORY_ICONS[category.key] || CATEGORY_ICONS.misc;
      details.innerHTML = `<summary>
        <span class="group-icon" aria-hidden="true"><svg viewBox="0 0 24 24"
          fill="none" stroke="currentColor" stroke-width="1.8"
          stroke-linecap="round" stroke-linejoin="round">${icon}</svg></span>
        <span class="group-name">${esc(label)}</span>
        <span class="muted small">${features.length} ${
          english ? "items" : "项"}${count
            ? (english ? ` · ${count} default` : ` · 默认 ${count}`) : ""}</span>
      </summary>`;
      const list = document.createElement("div");
      list.className = "feature-list";
      features.forEach((feature) => {
        const title = english && feature.title_en
          ? feature.title_en : feature.title;
        const description = english && feature.description_en
          ? feature.description_en : (feature.description || feature.title);
        const item = document.createElement("label");
        item.className = "feature-item";
        item.title = description;
        item.dataset.search = [feature.title, feature.title_en || "",
          feature.description || "", feature.description_en || "",
          feature.handler, category.name, label, feature.checkbox]
          .join(" ").toLowerCase();
        const input = document.createElement("input");
        input.type = "checkbox";
        input.value = feature.checkbox;
        input.dataset.handler = feature.handler;
        input.checked = hadList ? previous.has(feature.checkbox)
          : !!feature.default;
        state.featureInputs.set(feature.checkbox, input);
        item.classList.toggle("checked", input.checked);
        input.addEventListener("change", () => {
          item.classList.toggle("checked", input.checked);
          refreshSelected();
          renderRecentFeatures();
        });
        const span = document.createElement("span");
        span.innerHTML = `<span class="ftitle">${esc(title)}</span>` +
          (feature.needs && feature.needs.length
            ? ` <span class="muted small">[${feature.needs.join(", ")}]</span>`
            : "");
        item.appendChild(input);
        item.appendChild(span);
        list.appendChild(item);
      });
      details.appendChild(list);
      container.appendChild(details);
    });
    state.featureCount = (meta.features || []).length;
    setText("#feature-total", english
      ? `${state.featureCount} features`
      : `${state.featureCount} 个功能`);
    filterFeatures();
  }

  function matchesSearch(feature, category) {
    const query = (state.featureSearch || "").toLowerCase();
    if (!query) return true;
    return [feature.title, feature.title_en || "",
      feature.description || "", feature.description_en || "",
      feature.handler, category.name, category.name_en || "",
      feature.checkbox].join(" ").toLowerCase().includes(query);
  }


  function renderPlugins(plugins) {
    state.plugins = plugins || [];
    const about = $("#about-tools");
    if (!about) return;
    // User tools are also shown in the tools menu via the manage dialog.
  }

  function renderTools(tools) {
    const box = $("#about-tools");
    if (!box) return;
    const names = {
      tshark: "tshark", wireshark: "Wireshark", java: "Java",
      aircrack: "aircrack-ng", hashcat: "hashcat", john: "John",
      foremost: "foremost", binwalk: "binwalk", pcapfix: "pcapfix",
      etl2pcapng: "etl2pcapng", pyrdp_player: "pyrdp-player",
      openssl: "openssl",
    };
    box.innerHTML = Object.entries(tools).map(([key, info]) => `
      <div class="tool-item" title="${esc(info.path || t("about_tools_missing"))}">
        <span class="dot ${info.available ? "ok" : ""}" aria-hidden="true"></span>
        <span>${esc(names[key] || key)}</span>
        <span class="muted small">${info.available
          ? esc(t("about_tools_available")) : esc(t("about_tools_missing"))}</span>
      </div>`).join("");
  }

  function renderRuntime() {
    const box = $("#about-runtime");
    if (!box) return;
    const p = state.meta.paths;
    const features = (state.meta.features || []).length;
    const categories = (state.meta.categories || []).length;
    const separator = state.language === "en" ? " · " : " 项 · ";
    const suffix = state.language === "en" ? " categories" : " 类";
    box.innerHTML = `
      <dt>${esc(t("about_runtime_version"))}</dt><dd>${esc(state.meta.version)}</dd>
      <dt>${esc(t("about_runtime_features"))}</dt><dd>${features}${esc(separator)}${categories}${esc(suffix)}</dd>
      <dt>${esc(t("about_runtime_user"))}</dt><dd>${esc(p.user)}</dd>
      <dt>${esc(t("about_runtime_logs"))}</dt><dd>${esc(p.logs)}</dd>
      <dt>${esc(t("about_runtime_cache"))}</dt><dd>${esc(p.cache)}</dd>
      <dt>${esc(t("about_runtime_wordlist"))}</dt><dd>${esc(p.wordlist)}</dd>`;
  }

  /* -------------------------------------------------------------- theme */
  // Curated modern palettes keyed by the backend theme keys.  Unknown keys
  // fall back to the colours returned by /api/meta.
  const THEME_PALETTES = {
    dark: {
      bg: "#0a0b0f", panel: "#111318", panel2: "#171a21",
      text: "#f3f5f9", muted: "#9ba4b4", border: "#272c37",
      accent: "#6ea8ff", accent2: "#3ddc97", danger: "#ff7b85",
      warn: "#f6c453", input: "#0c0e13", log: "#08090c",
      "on-accent": "#081326",
    },
    light: {
      bg: "#f5f6f8", panel: "#ffffff", panel2: "#eef0f4",
      text: "#0d1117", muted: "#57606f", border: "#d4dae3",
      accent: "#1b47cc", accent2: "#0f766e", danger: "#c81e1e",
      warn: "#92400e", input: "#ffffff", log: "#f8f9fb",
      "on-accent": "#ffffff",
    },
    pink0: {
      bg: "#fbf5f8", panel: "#ffffff", panel2: "#f8ecf2",
      text: "#23141c", muted: "#6e5363", border: "#e9cfdc",
      accent: "#9d174d", accent2: "#0f766e", danger: "#b91c1c",
      warn: "#92400e", input: "#ffffff", log: "#fdf9fb",
      "on-accent": "#ffffff",
    },
    pink1: {
      bg: "#0d0a10", panel: "#151018", panel2: "#1d1622",
      text: "#f6eff4", muted: "#b6a3b5", border: "#362b3d",
      accent: "#f472b6", accent2: "#5eead4", danger: "#fb7185",
      warn: "#fcd34d", input: "#100c14", log: "#0a070c",
      "on-accent": "#2a0a1a",
    },
    pink2blue: {
      bg: "#0a0b16", panel: "#111221", panel2: "#181a2e",
      text: "#efeffe", muted: "#a6a4ca", border: "#2e2d55",
      accent: "#a78bfa", accent2: "#5eead4", danger: "#fb7185",
      warn: "#fbbf24", input: "#0c0d19", log: "#080812",
      "on-accent": "#150f2a",
    },
  };
  const LIGHT_THEME_KEYS = new Set(["light", "pink0"]);
  const THEME_NAMES_EN = {
    dark: "Graphite", light: "Daylight", pink0: "Blossom",
    pink1: "Dusk Rose", pink2blue: "Berry",
  };

  function themeLabel(theme) {
    if (!theme) return "";
    return state.language === "en"
      ? (THEME_NAMES_EN[theme.key] || theme.name) : theme.name;
  }

  function renderThemeOptions() {
    const select = $("#theme-select");
    if (!select || !state.meta) return;
    const current = select.value || document.documentElement.dataset.theme
      || state.meta.theme || "dark";
    select.innerHTML = "";
    (state.meta.themes || []).forEach((theme) => {
      const option = document.createElement("option");
      option.value = theme.key;
      option.textContent = themeLabel(theme);
      select.appendChild(option);
    });
    select.value = current;
  }

  function applyTheme(key, persist = false) {
    const themes = state.meta.themes || [];
    const theme = themes.find((item) => item.key === key) || themes[0];
    if (!theme) return;
    const palette = THEME_PALETTES[theme.key] || theme.colors || {};
    Object.entries(palette).forEach(([name, value]) => {
      document.documentElement.style.setProperty(`--${name}`, value);
    });
    document.documentElement.dataset.theme = theme.key;
    document.documentElement.dataset.mode =
      LIGHT_THEME_KEYS.has(theme.key) ? "light" : "dark";
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor) themeColor.setAttribute("content", palette.bg || "#0a0b0f");
    const select = $("#theme-select");
    if (select) select.value = theme.key;
    if (persist) {
      document.documentElement.classList.add("theme-anim");
      setTimeout(() => document.documentElement.classList.remove("theme-anim"), 320);
      saveConfig("config", { theme: theme.key }).catch(() => {});
      localStorage.setItem("fnet.theme", theme.key);
    }
    if (state.viz.timeline || state.viz.topology) renderViz();
  }

  /* ------------------------------------------------------------ logging */
  // The log area renders a bounded window of the filtered log list so large
  // captures stay responsive; filtering, highlighting, copy and download still
  // operate on every record in state.logs.
  const LOG_MAX_RECORDS = 30000;
  const LOG_PAGE_SIZE = 1000;
  const LOG_RENDER_CHUNK = 250;
  const LOG_APPEND_SYNC_MAX = 200;
  const LOG_FOLLOW_THRESHOLD = 24;

  // Compile the search query and level filter once per render/poll batch
  // instead of re-reading inputs and recompiling RegExp for every log line.
  function compileLogFilter() {
    const level = val("log-level") || "all";
    const query = val("log-search");
    const onlyMatch = checked("log-filter");
    let regex = null;
    if (query) {
      try { regex = new RegExp(query, "i"); } catch (error) { regex = null; }
    }
    const literal = query.toLowerCase();
    const matches = (record) => {
      if (level !== "all" && record.level !== level) return false;
      if (!query) return true;
      const text = String(record.text ?? "");
      const line = String(record.line ?? "");
      const hit = regex
        ? (regex.test(text) || regex.test(line))
        : (text.toLowerCase().includes(literal) || line.toLowerCase().includes(literal));
      return onlyMatch ? hit : true;
    };
    const highlighter = makeHighlighter(query, regex);
    return { matches, highlighter };
  }

  function makeHighlighter(query, regex) {
    if (!query) return (text) => esc(text);
    if (!regex) {
      const literal = query.toLowerCase();
      const length = query.length;
      return (text) => {
        const source = String(text ?? "");
        const lower = source.toLowerCase();
        let out = "";
        let pos = 0;
        let index = lower.indexOf(literal, pos);
        if (length === 0) return esc(source);
        while (index !== -1) {
          out += esc(source.slice(pos, index)) +
            `<mark>${esc(source.slice(index, index + length))}</mark>`;
          pos = index + length;
          index = lower.indexOf(literal, pos);
        }
        return out + esc(source.slice(pos));
      };
    }
    const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
    return (text) => {
      const source = String(text ?? "");
      const rx = new RegExp(regex.source, flags);
      let out = "";
      let pos = 0;
      let guard = 0;
      let match = rx.exec(source);
      while (match !== null) {
        if (match[0] === "") {
          rx.lastIndex += 1;
          if (rx.lastIndex > source.length) break;
        } else {
          out += esc(source.slice(pos, match.index)) + `<mark>${esc(match[0])}</mark>`;
          pos = match.index + match[0].length;
          if (++guard > 5000) break;
        }
        match = rx.exec(source);
      }
      return out + esc(source.slice(pos));
    };
  }

  function frameLinks(html) {
    // Log lines use "帧 123" or a leading "[123]"; make the number clickable.
    return String(html).replace(
      /^\[(?:<mark>)?(\d+)(?:<\/mark>)?\]|帧(\s*)(?:<mark>)?(\d+)(?:<\/mark>)?/g,
      (match, bracket, space, frame) => {
        const number = bracket || frame;
        const title = esc(t("view_packet").replace("{frame}", String(number)));
        const label = msg("帧", "Frame");
        return `<button type="button" class="frame-link" data-frame="${number}" ` +
          `title="${title}">${label}${space || " "}${number}</button>`;
      });
  }

  function logLineHtml(record, highlighter) {
    return `<span class="log-time">${esc(record.time || nowTime())}</span> ` +
      `<span class="log-tag">${esc(record.tag || "[*]")}</span> ` +
      `<span class="log-text">${frameLinks(highlighter(record.text || ""))}</span>`;
  }

  function createLogLine(record, highlighter) {
    const line = document.createElement("div");
    line.className = `log-line ${record.level || "info"}`;
    line.innerHTML = logLineHtml(record, highlighter);
    return line;
  }

  function logLinesFragment(records, start, end, highlighter) {
    const fragment = document.createDocumentFragment();
    for (let index = start; index < end; index += 1) {
      fragment.appendChild(createLogLine(records[index], highlighter));
    }
    return fragment;
  }

  function showLogEmpty(key) {
    const log = $("#log");
    if (!log) return;
    state.logEmptyKey = key;
    log.innerHTML = `<div class="log-empty">${esc(t(key))}</div>`;
  }

  function logWindowRange(view) {
    if (!view) return { start: 0, end: 0 };
    const total = view.visible.length;
    const end = view.pagedEnd == null ? total : Math.min(view.pagedEnd, total);
    return { start: Math.max(0, end - LOG_PAGE_SIZE), end };
  }

  function isLogNearBottom(log) {
    if (!log) return true;
    return log.scrollHeight - log.scrollTop - log.clientHeight <= LOG_FOLLOW_THRESHOLD;
  }

  function scheduleLogChunk(callback) {
    return { timeout: setTimeout(callback, 0) };
  }

  function cancelLogChunk(handle) {
    if (!handle) return;
    if (handle.timeout != null) clearTimeout(handle.timeout);
  }

  function cancelLogRender(view) {
    if (!view) return;
    view.token += 1;
    cancelLogChunk(view.timer);
    view.timer = null;
    view.rendering = false;
    view.renderTarget = null;
  }

  function resetLogView() {
    cancelLogRender(state.logView);
    state.logView = null;
  }

  function newLogView(filter) {
    return {
      filter,
      visible: state.logs.filter(filter.matches),
      pagedEnd: null,
      domStart: 0,
      domEnd: 0,
      renderTarget: null,
      rendering: false,
      scrollMode: "keep",
      autoFollow: true,
      token: 0,
      timer: null,
    };
  }

  function captureLogAnchor(log, view) {
    if (!log || !view || view.domEnd <= view.domStart) return null;
    const lines = log.children;
    const count = Math.min(lines.length, view.domEnd - view.domStart);
    if (count <= 0) return null;
    const logTop = log.getBoundingClientRect().top;
    let lo = 0;
    let hi = count - 1;
    let found = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (lines[mid].getBoundingClientRect().bottom > logTop + 0.5) {
        found = mid;
        hi = mid - 1;
      } else {
        lo = mid + 1;
      }
    }
    if (found < 0) found = count - 1;
    const el = lines[found];
    return {
      index: view.domStart + found,
      offset: el.getBoundingClientRect().top - logTop,
    };
  }

  function restoreLogAnchor(log, view, anchor) {
    if (!log || !view || !anchor) return;
    const childIndex = anchor.index - view.domStart;
    if (childIndex < 0 || childIndex >= log.children.length) return;
    const el = log.children[childIndex];
    if (!el.classList.contains("log-line")) return;
    const offset = el.getBoundingClientRect().top - log.getBoundingClientRect().top;
    log.scrollTop += offset - anchor.offset;
  }

  function trimLogVisible(view, trimmed) {
    if (!view || !trimmed || !trimmed.length) return 0;
    const visible = view.visible;
    let dropped = 0;
    for (let index = 0; index < trimmed.length && dropped < visible.length; index += 1) {
      if (visible[dropped] === trimmed[index]) dropped += 1;
    }
    if (!dropped) return 0;
    visible.splice(0, dropped);
    const log = $("#log");
    const oldStart = view.domStart;
    const oldEnd = view.domEnd;
    if (log) {
      const overlap = Math.max(0, Math.min(oldEnd, dropped) - oldStart);
      for (let index = 0; index < overlap; index += 1) {
        if (log.firstElementChild) log.removeChild(log.firstElementChild);
      }
    }
    view.domStart = Math.max(0, oldStart - dropped);
    view.domEnd = Math.max(0, oldEnd - dropped);
    if (view.renderTarget != null) view.renderTarget = Math.max(0, view.renderTarget - dropped);
    if (view.pagedEnd != null) view.pagedEnd = Math.max(0, view.pagedEnd - dropped);
    return dropped;
  }

  function toggleLogControl(button, show) {
    if (!button) return;
    if (show) {
      button.classList.remove("hidden");
      return;
    }
    if (button.classList.contains("hidden")) return;
    const active = document.activeElement;
    button.classList.add("hidden");
    if (active === button) {
      const log = $("#log");
      if (log) log.focus({ preventScroll: true });
    }
  }

  function updateLogMeta() {
    const meta = $("#log-meta");
    const count = $("#log-count");
    if (!meta || !count) return;
    const view = state.logView;
    const total = state.logs.length;
    const matched = view ? view.visible.length : 0;
    const range = view && !view.rendering && view.domEnd > view.domStart
      ? { start: view.domStart, end: view.domEnd } : logWindowRange(view);
    meta.classList.toggle("hidden", total === 0);
    if (!total) {
      count.textContent = "";
    } else if (!matched) {
      count.textContent = t("log_count_nomatch").replace("{total}", String(total));
    } else {
      const key = matched > LOG_PAGE_SIZE ? "log_count_window_paged" : "log_count_window";
      count.textContent = t(key)
        .replace("{start}", String(range.start + 1))
        .replace("{end}", String(range.end))
        .replace("{matched}", String(matched))
        .replace("{total}", String(total))
        .replace("{limit}", String(LOG_PAGE_SIZE));
    }
    count.title = t("log_window_hint").replace("{limit}", String(LOG_PAGE_SIZE));
    const earlier = $("#log-load-earlier");
    const latest = $("#log-latest");
    const newLogs = $("#log-new-logs");
    const pagedBack = !!view && view.pagedEnd != null && view.pagedEnd < view.visible.length;
    const newer = pagedBack ? Math.max(0, view.visible.length - view.pagedEnd) : 0;
    const buffered = view && !pagedBack && !view.rendering
      ? Math.max(0, view.visible.length - view.domEnd) : 0;
    toggleLogControl(earlier, !!view && view.domStart > 0);
    if (earlier) earlier.textContent = t("log_load_earlier");
    toggleLogControl(latest, pagedBack);
    if (latest) {
      latest.textContent = newer > 0
        ? t("log_jump_latest_count").replace("{count}", String(newer))
        : t("log_jump_latest");
    }
    toggleLogControl(newLogs, buffered > 0);
    if (newLogs) {
      newLogs.textContent = buffered > 0
        ? t("log_new_lines").replace("{count}", String(buffered)) : "";
    }
  }

  function appendLogTail(view, options = {}) {
    const log = $("#log");
    if (!log || !view || view.rendering) return;
    const visible = view.visible;
    const from = view.domEnd;
    const to = visible.length;
    if (to <= from) return;
    const follow = !!options.follow;
    const anchor = follow ? null
      : (options.anchor !== undefined ? options.anchor : captureLogAnchor(log, view));
    const empty = log.querySelector(".log-empty");
    if (empty) empty.remove();
    log.appendChild(logLinesFragment(visible, from, to, view.filter.highlighter));
    view.domEnd = to;
    let removed = 0;
    const overflow = view.domEnd - view.domStart - LOG_PAGE_SIZE;
    if (overflow > 0) {
      const count = Math.min(overflow, log.children.length);
      for (let index = 0; index < count; index += 1) log.removeChild(log.firstElementChild);
      view.domStart += count;
      removed = count;
    }
    state.logEmptyKey = "";
    if (follow) log.scrollTop = log.scrollHeight;
    else if (removed > 0) restoreLogAnchor(log, view, anchor);
  }

  function finishLogRender(view, scrollMode) {
    const log = $("#log");
    if (!log || state.logView !== view) return;
    let follow = false;
    if (view.pagedEnd == null && view.visible.length > view.domEnd) {
      const autoScroll = checked("auto-scroll");
      const pinned = scrollMode === "bottom" && view.autoFollow;
      follow = pinned || (autoScroll && isLogNearBottom(log));
      if (follow || !autoScroll) {
        const pending = view.visible.length - view.domEnd;
        if (pending > LOG_APPEND_SYNC_MAX) {
          renderLogWindow({ scroll: follow ? "bottom" : "keep" });
          return;
        }
        appendLogTail(view, { follow });
      }
    }
    updateLogMeta();
    // Showing the meta bar changes the log viewport height on first use, so
    // pin the scroll position again after the layout update.
    if ((scrollMode === "bottom" && view.autoFollow) || follow) {
      log.scrollTop = log.scrollHeight;
    }
  }

  function renderLogWindow(options = {}) {
    const log = $("#log");
    const view = state.logView;
    if (!log || !view) return;
    const scrollMode = options.scroll || "keep";
    const anchor = scrollMode === "keep"
      ? (options.anchor !== undefined ? options.anchor : captureLogAnchor(log, view))
      : null;
    cancelLogRender(view);
    const token = view.token;
    const range = logWindowRange(view);
    view.domStart = range.start;
    view.domEnd = range.start;
    view.renderTarget = range.end;
    view.rendering = true;
    view.scrollMode = scrollMode;
    view.autoFollow = true;
    log.replaceChildren();
    if (range.end <= range.start) {
      view.rendering = false;
      view.renderTarget = null;
      showLogEmpty(state.logs.length ? "log_no_match" : "log_empty");
      updateLogMeta();
      return;
    }
    state.logEmptyKey = "";
    const highlighter = view.filter.highlighter;
    let firstChunk = true;
    const applyScroll = () => {
      if (scrollMode === "bottom") {
        if (view.autoFollow) log.scrollTop = log.scrollHeight;
      } else if (scrollMode === "top") {
        if (firstChunk) log.scrollTop = 0;
      } else if (firstChunk && anchor) {
        restoreLogAnchor(log, view, anchor);
      }
    };
    const step = () => {
      if (state.logView !== view || view.token !== token) return;
      const end = Math.min(view.renderTarget, view.domEnd + LOG_RENDER_CHUNK, view.visible.length);
      if (end > view.domEnd) {
        log.appendChild(logLinesFragment(view.visible, view.domEnd, end, highlighter));
        view.domEnd = end;
        applyScroll();
        firstChunk = false;
      }
      if (view.domEnd < view.renderTarget && view.domEnd < view.visible.length) {
        view.timer = scheduleLogChunk(step);
        return;
      }
      view.timer = null;
      view.rendering = false;
      view.renderTarget = null;
      finishLogRender(view, scrollMode);
    };
    step();
  }

  function flushPendingLogs() {
    const log = $("#log");
    const view = state.logView;
    if (!log || !view || view.rendering) return;
    if (view.pagedEnd != null) {
      view.pagedEnd = null;
      renderLogWindow({ scroll: "bottom" });
      updateLogMeta();
      return;
    }
    const pending = view.visible.length - view.domEnd;
    if (pending <= 0) return;
    if (pending > LOG_APPEND_SYNC_MAX) {
      renderLogWindow({ scroll: "bottom" });
      return;
    }
    appendLogTail(view, { follow: true });
    updateLogMeta();
  }

  function reRenderLog() {
    const log = $("#log");
    if (!log) return;
    resetLogView();
    const filter = compileLogFilter();
    state.logView = newLogView(filter);
    renderLogWindow({ scroll: checked("auto-scroll") ? "bottom" : "top" });
    updateLogMeta();
  }

  function refreshLogLanguage() {
    const log = $("#log");
    if (!log) return;
    if (!state.logs.length) {
      showLogEmpty(state.logEmptyKey || "log_empty");
      return;
    }
    const keepTop = log.scrollTop;
    const auto = checked("auto-scroll");
    reRenderLog();
    if (!auto) log.scrollTop = keepTop;
  }

  function ingestLogRecords(records) {
    const log = $("#log");
    if (!log || !records || !records.length) return;
    for (let index = 0; index < records.length; index += 1) state.logs.push(records[index]);
    const trimmed = state.logs.length > LOG_MAX_RECORDS
      ? state.logs.splice(0, state.logs.length - LOG_MAX_RECORDS) : [];
    let view = state.logView;
    if (!view) {
      view = newLogView(compileLogFilter());
      state.logView = view;
      renderLogWindow({ scroll: checked("auto-scroll") ? "bottom" : "top" });
      return;
    }
    const autoScroll = checked("auto-scroll");
    const nearBottom = isLogNearBottom(log);
    const atLatest = view.pagedEnd == null;
    const follow = atLatest && autoScroll && nearBottom;
    const liveAppend = atLatest && (follow || !autoScroll);
    let anchor = (!follow && view.domEnd > view.domStart)
      ? captureLogAnchor(log, view) : null;
    const dropped = trimLogVisible(view, trimmed);
    if (anchor && dropped) {
      anchor.index -= dropped;
      if (anchor.index < view.domStart) anchor = null;
    }
    for (let index = 0; index < records.length; index += 1) {
      if (view.filter.matches(records[index])) view.visible.push(records[index]);
    }
    if (!view.visible.length) {
      resetLogView();
      showLogEmpty(state.logs.length ? "log_no_match" : "log_empty");
      updateLogMeta();
      return;
    }
    if (!atLatest) {
      if (view.pagedEnd != null && view.pagedEnd <= 0) {
        view.pagedEnd = null;
        renderLogWindow({ scroll: autoScroll ? "bottom" : "top" });
        return;
      }
      if (dropped) restoreLogAnchor(log, view, anchor);
      updateLogMeta();
      return;
    }
    if (view.rendering) {
      updateLogMeta();
      return;
    }
    if (liveAppend) {
      const pending = view.visible.length - view.domEnd;
      if (pending > 0) {
        if (pending > LOG_APPEND_SYNC_MAX || pending > LOG_PAGE_SIZE) {
          renderLogWindow({ scroll: follow ? "bottom" : "keep", anchor: anchor || undefined });
          return;
        }
        appendLogTail(view, { follow, anchor: anchor || undefined });
      } else if (dropped) {
        restoreLogAnchor(log, view, anchor);
      }
    } else if (dropped) {
      restoreLogAnchor(log, view, anchor);
    }
    updateLogMeta();
  }

  function appendLogs(records) {
    ingestLogRecords(records || []);
  }

  function appendSystem(text, level = "info") {
    const records = [];
    String(text || "").split("\n").forEach((line) => {
      if (!line.trim()) return;
      records.push({
        seq: `local-${++state.localSeq}`, time: nowTime(),
        level, tag: level === "error" ? "[-]" : level === "warn" ? "[!]" :
          level === "good" ? "[+]" : "[*]", text: line,
      });
    });
    if (records.length) ingestLogRecords(records);
  }

  function logExportText() {
    return state.logs.map((record) =>
      `${record.time || ""} ${record.tag || ""} ${record.text}`).join("\n");
  }

  /* --------------------------------------------------------------- jobs */
  function collectParams() {
    return {
      keywords: val("keywords"),
      auto_regex: checked("auto_regex"),
      post_only: checked("post_only"),
      decode: checked("decode_aux"),
      webshell_mode: val("webshell_mode") || "off",
      webshell_password: val("webshell_password"),
      webshell_filter: val("webshell_filter"),
      shiro_mode: val("shiro_mode"),
      shiro_remember: val("shiro_remember") || "rememberMe",
      shiro_key: val("shiro_key"),
      shiro_enctype: val("shiro_enctype"),
      winrm_auth: val("winrm_auth"),
      winrm_ntlm: val("winrm_ntlm"),
      winrm_password: val("winrm_password"),
      winrm_port: val("winrm_port"),
      sql_regex: val("sql_regex"),
      sql_success: val("sql_success"),
      sql_compare: val("sql_compare"),
      sql_time_threshold: val("sql_time_threshold"),
      sql_char: checked("sql_char"),
      sql_reverse: checked("sql_reverse"),
      sql_post_only: checked("sql_post_only"),
      sql_log: val("sql_log"),
      log_extra_paths: val("log_extra_paths"),
      log_correlate_window: val("log_correlate_window"),
      log_cluster_gap: val("log_cluster_gap"),
      log_risk_threshold: val("log_risk_threshold"),
      wordlist: val("wordlist"),
    };
  }

  function presetTitle(preset) {
    const english = (state.language || "zh") === "en";
    return english ? (preset.title_en || preset.title) : preset.title;
  }

  function presetDescription(preset) {
    const english = (state.language || "zh") === "en";
    return (english ? (preset.description_en || preset.description)
      : preset.description) || preset.title;
  }

  function presetFeatures(preset) {
    return Array.isArray(preset && preset.features) ? preset.features : [];
  }

  function matchingPreset() {
    const selected = selectedFeatures();
    if (!selected.length) return null;
    const selectedSet = new Set(selected);
    const presets = Array.isArray(state.presets) ? state.presets
      : ((state.meta && state.meta.presets) || []);
    return presets.find((preset) => {
      const wanted = new Set(presetFeatures(preset));
      return wanted.size === selectedSet.size
        && Array.from(wanted).every((id) => selectedSet.has(id));
    }) || null;
  }

  function refreshPresetState() {
    const active = matchingPreset();
    $$("#feature-presets .preset-chip").forEach((chip) => {
      const pressed = Boolean(active && chip.dataset.presetId === active.id);
      chip.classList.toggle("active", pressed);
      chip.setAttribute("aria-pressed", String(pressed));
    });
  }

  function renderPresets() {
    const box = $("#feature-presets");
    if (!box) return;
    const presets = Array.isArray(state.presets) ? state.presets
      : ((state.meta && state.meta.presets) || []);
    const active = matchingPreset();
    box.innerHTML = "";
    box.classList.toggle("hidden", !presets.length);
    if (!presets.length) return;
    const label = document.createElement("span");
    label.className = "preset-label";
    label.textContent = t("presets_label");
    box.appendChild(label);
    presets.forEach((preset) => {
      const title = presetTitle(preset);
      const description = presetDescription(preset);
      const count = presetFeatures(preset).length;
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = `preset-chip${active && active.id === preset.id ? " active" : ""}`;
      chip.setAttribute("data-preset-id", preset.id);
      chip.title = description;
      chip.setAttribute("aria-pressed",
        String(Boolean(active && active.id === preset.id)));
      chip.setAttribute("aria-label", `${title}: ${description}`);
      const name = document.createElement("span");
      name.className = "preset-name";
      name.textContent = title;
      const badge = document.createElement("span");
      badge.className = "preset-count";
      badge.textContent = String(count);
      chip.appendChild(name);
      chip.appendChild(badge);
      chip.addEventListener("click", () => applyPreset(preset.id));
      box.appendChild(chip);
    });
  }

  function expandPresetCategories(features) {
    const wanted = new Set(features || []);
    if (!wanted.size) return;
    $$("#features .feature-group").forEach((group) => {
      const hasPresetFeature = $$("input[type=checkbox]", group)
        .some((box) => wanted.has(box.value));
      if (hasPresetFeature) group.open = true;
    });
  }

  function applyPreset(id) {
    const presets = Array.isArray(state.presets) ? state.presets
      : ((state.meta && state.meta.presets) || []);
    const preset = presets.find((item) => item.id === id);
    if (!preset) return;
    const features = presetFeatures(preset);
    const wanted = new Set(features);
    $$("#features input[type=checkbox]").forEach((box) => {
      box.checked = wanted.has(box.value);
    });
    expandPresetCategories(features);
    refreshSelected();
    rememberFeatures(features);
    refreshPresetState();
    const title = presetTitle(preset);
    toast(t("presets_applied")
      .replace("{name}", title)
      .replace("{count}", String(features.length)), "good");
  }

  function selectedFeatures() {
    return $$("#features input[type=checkbox]:checked").map((el) => el.value);
  }

  function refreshSelected() {
    const count = selectedFeatures().length;
    state.selectedCount = count;
    const english = state.language === "en";
    setText("#selected-count", `${count} / ${state.featureCount} ${english ? "selected" : "项"}`);
    const start = $("#start-btn");
    if (start) start.disabled = !state.pcap || count === 0;
    const toggle = $("#toggle-all");
    if (toggle) {
      toggle.textContent = count > 0 && count === state.featureCount
        ? t("select_none") : t("select_all");
    }
    $$("#features .feature-item").forEach((item) => {
      const box = item.querySelector("input[type=checkbox]");
      item.classList.toggle("checked", !!(box && box.checked));
    });
    refreshPresetState();
    const status = $("#status-selected");
    if (status) {
      status.textContent = t("status_selected").replace("{count}", String(count));
    }
  }

  /* --------------------------------------------------- feature finder */
  function filterFeatures() {
    const query = (state.featureSearch || "").toLowerCase();
    const english = state.language === "en";
    let visible = 0;
    $$("#features .feature-group").forEach((group) => {
      let groupVisible = 0;
      $$(".feature-item", group).forEach((item) => {
        const match = !query || item.dataset.search.includes(query);
        item.classList.toggle("hidden", !match);
        if (match) groupVisible += 1;
      });
      group.classList.toggle("hidden", groupVisible === 0);
      if (query && groupVisible) group.open = true;
      visible += groupVisible;
    });
    const empty = $("#feature-empty");
    if (empty) {
      empty.textContent = t("feature_empty");
      empty.classList.toggle("hidden", !query || visible > 0);
    }
    setText("#feature-total", query
      ? `${visible} / ${state.featureCount} ${english ? "matched" : "匹配"}`
      : `${state.featureCount} ${english ? "features" : "个功能"}`);
  }

  /* ------------------------------------------------------ built-in samples */
  function renderSamples() {
    const section = $("#feature-samples");
    const container = $("#samples-list");
    if (!section || !container) return;
    const samples = ((state.meta && state.meta.samples) || [])
      .filter((sample) => sample && sample.available);
    const english = (state.language || "zh") === "en";
    container.innerHTML = "";
    section.classList.toggle("hidden", samples.length === 0);
    samples.forEach((sample) => {
      const isLog = sample.kind === "log" || sample.id === "log";
      const title = english
        ? (sample.title_en || sample.title || sample.id)
        : (sample.title || sample.title_en || sample.id);
      const description = english
        ? (sample.description_en || sample.description || "")
        : (sample.description || sample.description_en || "");
      const action = isLog ? t("sample_run_log") : t("sample_run_pcap");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "sample-btn";
      button.dataset.sampleId = sample.id;
      button.dataset.sampleKind = sample.kind || "";
      button.title = description || title;
      button.innerHTML = `<span class="sample-icon" aria-hidden="true">${
        icon(isLog ? "note" : "file")
      }</span><span class="sample-body">`
        + `<span class="sample-title">${esc(title)}</span>`
        + `<span class="sample-desc">${esc(description)}</span>`
        + `<span class="sample-action">${esc(action)}`
        + `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" `
        + `stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">`
        + `<path d="m9 6 6 6-6 6"/></svg></span></span>`;
      container.appendChild(button);
    });
  }

  function applySampleFeatures(features) {
    const wanted = new Set(Array.isArray(features) ? features : []);
    const boxes = $$("#features input[type=checkbox]");
    boxes.forEach((box) => {
      const next = wanted.has(box.value);
      if (box.checked !== next) {
        box.checked = next;
        box.dispatchEvent(new Event("change"));
      }
      const item = box.closest(".feature-item");
      if (item) item.classList.toggle("checked", next);
      if (next) {
        const group = box.closest(".feature-group");
        if (group) group.open = true;
      }
    });
    refreshSelected();
    renderRecentFeatures();
    return boxes.filter((box) => box.checked).map((box) => box.value);
  }

  async function runSample(sampleId) {
    const samples = (state.meta && state.meta.samples) || [];
    const sample = samples.find((item) => item && item.id === sampleId);
    if (!sample || !sample.available || !sample.path) {
      toast(t("sample_unavailable"), "warn", 4000);
      return;
    }
    if (state.uploading) {
      toast(t("sample_uploading"), "info", 2200);
      return;
    }
    if (state.jobId && !TERMINAL.has(state.jobStatus)) {
      toast(t("sample_busy"), "warn", 4500);
      return;
    }
    const english = (state.language || "zh") === "en";
    const title = english
      ? (sample.title_en || sample.title || sample.id)
      : (sample.title || sample.title_en || sample.id);
    setPcap(sample.path);
    const features = applySampleFeatures(sample.features);
    if (!features.length) {
      toast(t("sample_no_features"), "warn", 4000);
      return;
    }
    toast(t("sample_running").replace("{title}", title), "info", 3200);
    await startJob(features, collectParams(),
      t("sample_job_label").replace("{title}", title));
    if (isMobileLayout()) closeSidebarDrawer();
  }

  function restoreRecentFeatures() {
    try {
      const raw = JSON.parse(localStorage.getItem("fnet.recentFeatures") || "[]");
      state.recentFeatures = Array.isArray(raw)
        ? raw.filter((item) => typeof item === "string" && item).slice(0, 8) : [];
    } catch (error) {
      state.recentFeatures = [];
    }
  }

  function rememberFeatures(features) {
    const known = new Set(state.features.map((feature) => feature.checkbox));
    const next = features.filter((item) => known.has(item));
    state.recentFeatures = [...new Set([...next, ...state.recentFeatures])].slice(0, 8);
    try {
      localStorage.setItem("fnet.recentFeatures",
        JSON.stringify(state.recentFeatures));
    } catch (error) {}
    renderRecentFeatures();
  }

  function renderRecentFeatures() {
    const box = $("#recent-features");
    if (!box) return;
    const byCheckbox = new Map(state.features.map((feature) =>
      [feature.checkbox, feature]));
    const items = state.recentFeatures
      .map((checkbox) => byCheckbox.get(checkbox))
      .filter(Boolean);
    box.innerHTML = "";
    box.classList.toggle("hidden", !items.length);
    if (!items.length) return;
    const english = state.language === "en";
    const title = document.createElement("span");
    title.className = "recent-label";
    title.textContent = t("recent_label");
    box.appendChild(title);
    items.forEach((feature) => {
      const input = state.featureInputs.get(feature.checkbox);
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = `recent-chip${input && input.checked ? " active" : ""}`;
      chip.textContent = english && feature.title_en
        ? feature.title_en : feature.title;
      chip.title = (english && feature.description_en
        ? feature.description_en : feature.description) || feature.handler;
      chip.setAttribute("aria-pressed", String(!!(input && input.checked)));
      chip.addEventListener("click", () => {
        const box2 = state.featureInputs.get(feature.checkbox);
        if (!box2) return;
        box2.checked = !box2.checked;
        box2.dispatchEvent(new Event("change"));
      });
      box.appendChild(chip);
    });
  }

  /* ------------------------------------------------------- report export */
  function reportCatalog() {
    return (state.meta.report && state.meta.report.sections) || [];
  }

  function restoreReportSections() {
    const keys = new Set(reportCatalog().map((item) => item.key));
    const fallback = (state.meta.report && state.meta.report.default_sections) || [];
    let saved = [];
    try {
      saved = JSON.parse(localStorage.getItem("fnet.reportSections") || "[]");
    } catch (error) {
      saved = [];
    }
    if (!Array.isArray(saved)) saved = [];
    saved = saved.filter((key) => keys.has(key));
    state.reportSections = saved.length ? saved : fallback.filter((key) => keys.has(key));
  }

  function saveReportSections(sections) {
    state.reportSections = sections;
    try {
      localStorage.setItem("fnet.reportSections", JSON.stringify(sections));
    } catch (error) {}
  }

  function reportUrl(jobId, format = "html", inline = false) {
    const params = new URLSearchParams({
      job: jobId, format, token: TOKEN,
    });
    if (state.reportSections.length) {
      params.set("sections", state.reportSections.join(","));
    }
    if (inline) params.set("inline", "1");
    return `/api/report?${params.toString()}`;
  }

  function dispositionFilename(header, fallback) {
    const text = String(header || "");
    const star = /filename\*=UTF-8''([^;]+)/i.exec(text);
    if (star) {
      try {
        return decodeURIComponent(star[1].trim());
      } catch (error) {}
    }
    const plain = /filename(?!\*)=\s*"?([^";]+)"?/i.exec(text);
    return plain ? plain[1].trim() : fallback;
  }

  function reportDownloadFilename(header, jobId, format) {
    const suffix = format === "markdown" || format === "md" ? "md" : "html";
    return dispositionFilename(header,
      `fnet-report-${exportFileTag(jobId)}.${suffix}`);
  }

  async function downloadReport(jobId, format, button) {
    if (!jobId) { toast(msg("还没有分析任务", "No analysis job yet"), "warn"); return; }
    if (button && button.disabled) return;
    const restoreFocus = !!button && document.activeElement === button;
    if (button) {
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    }
    try {
      const response = await fetch(reportUrl(jobId, format), {
        headers: { "X-Fnet-Token": TOKEN },
      });
      const type = response.headers.get("content-type") || "";
      if (!response.ok) {
        let message = `HTTP ${response.status}`;
        if (type.includes("application/json")) {
          try {
            const data = await response.json();
            message = data.error || message;
          } catch (error) {}
        }
        throw new Error(message);
      }
      const blob = await response.blob();
      const filename = reportDownloadFilename(
        response.headers.get("content-disposition"), jobId, format);
      downloadBlob(filename, blob);
      const markdown = format === "markdown" || format === "md";
      toast(t(markdown ? "report_markdown_downloaded" : "report_html_downloaded"),
        "good", 2000);
    } catch (error) {
      const detail = (error && error.message) || String(error);
      toast(t("report_download_failed").replace("{error}", () => detail), "error", 7000);
    } finally {
      if (button) {
        button.disabled = false;
        button.removeAttribute("aria-busy");
        if (restoreFocus
            && (document.activeElement === document.body || document.activeElement === null)) {
          button.focus({ preventScroll: true });
        }
      }
    }
  }

  async function copyReportText(text) {
    if (!text) {
      toast(t("report_copy_empty"), "warn");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      toast(t("report_copied"), "good", 1800);
    } catch (error) {
      toast(t("report_copy_failed"), "warn");
    }
  }


  function statusLabel(status) {
    const keys = {
      running: "status_running", paused: "status_paused", done: "status_done",
      cancelled: "status_cancelled", error: "status_error",
    };
    if (keys[status]) return t(keys[status]);
    return { queued: state.language === "en" ? "Queued" : "排队",
      interrupted: state.language === "en" ? "Interrupted" : "已中断" }[status]
      || status;
  }

  async function loadHistory() {
    const data = await api("/api/history");
    state.history = data.jobs || [];
    setText("#history-count", String(state.history.length));
    renderHistory();
  }

  function historyStatusOf(job) {
    return String((job && job.status) || "interrupted");
  }

  function historyTime(job) {
    const raw = (job && (job.created || job.started || job.finished)) || "";
    const parsed = Date.parse(raw);
    return Number.isFinite(parsed) ? parsed : 0;
  }

  function historyDisplayName(job) {
    return String((job && (job.pcap_name || job.pcap)) || "").toLowerCase();
  }

  function historySearchText(job) {
    const features = Array.isArray(job.features) ? job.features : [];
    const titles = Array.isArray(job.feature_titles) ? job.feature_titles : [];
    const parts = [job.id, job.pcap, job.pcap_name, job.kind, ...titles, ...features];
    features.forEach((id) => {
      const feature = state.featureMap.get(id);
      if (!feature) return;
      parts.push(feature.title, feature.title_en, feature.handler, feature.checkbox);
    });
    const params = job.params && typeof job.params === "object" ? job.params : {};
    Object.entries(params).forEach(([key, value]) => {
      parts.push(key);
      if (value === null || value === undefined) return;
      if (typeof value === "object") {
        try { parts.push(JSON.stringify(value)); } catch (error) {}
      } else {
        parts.push(String(value));
      }
    });
    return parts.filter(Boolean).join(" ").toLowerCase();
  }

  function historyFeatureKeys(job) {
    const ids = (Array.isArray(job.features) ? job.features : [])
      .map((id) => String(id || "").trim()).filter(Boolean);
    if (ids.length) return ids;
    return (Array.isArray(job.feature_titles) ? job.feature_titles : [])
      .map((title) => `title:${title}`).filter((key) => key !== "title:");
  }

  function historyFeatureChoices() {
    const entries = new Map();
    state.history.forEach((job) => {
      const ids = Array.isArray(job.features) ? job.features : [];
      const titles = Array.isArray(job.feature_titles) ? job.feature_titles : [];
      if (ids.length) {
        ids.forEach((raw, index) => {
          const key = String(raw || "").trim();
          if (!key || entries.has(key)) return;
          const feature = state.featureMap.get(key);
          const fallback = titles[index] || key;
          entries.set(key, featureTitle({ checkbox: key, feature: fallback }) || fallback);
        });
      } else {
        titles.forEach((title) => {
          const key = `title:${title}`;
          if (!title || entries.has(key)) return;
          entries.set(key, String(title));
        });
      }
    });
    const ordered = [];
    const seen = new Set();
    (state.features || []).forEach((feature) => {
      if (!entries.has(feature.checkbox) || seen.has(feature.checkbox)) return;
      ordered.push({ value: feature.checkbox, label: entries.get(feature.checkbox) });
      seen.add(feature.checkbox);
    });
    const locale = state.language === "en" ? "en" : "zh-CN";
    Array.from(entries.keys())
      .filter((key) => !seen.has(key))
      .sort((a, b) => entries.get(a).localeCompare(entries.get(b), locale))
      .forEach((key) => ordered.push({ value: key, label: entries.get(key) }));
    return ordered;
  }

  const HISTORY_STATUS_ORDER = [
    "running", "done", "error", "cancelled", "paused", "interrupted", "queued",
  ];

  function historyStatusChoices() {
    const present = new Set(state.history.map(historyStatusOf));
    const ordered = HISTORY_STATUS_ORDER.filter((status) => present.has(status));
    Array.from(present)
      .filter((status) => !HISTORY_STATUS_ORDER.includes(status))
      .sort()
      .forEach((status) => ordered.push(status));
    return ordered.map((status) => ({ value: status, label: statusLabel(status) }));
  }

  function historyFiltersActive() {
    return !!(state.historyQuery.trim()
      || state.historyFeature !== "all"
      || state.historyStatus !== "all");
  }

  function filteredHistoryJobs() {
    const query = state.historyQuery.trim().toLowerCase();
    const feature = state.historyFeature;
    const status = state.historyStatus;
    const entries = [];
    state.history.forEach((job, index) => {
      if (status !== "all" && historyStatusOf(job) !== status) return;
      if (feature !== "all" && !historyFeatureKeys(job).includes(feature)) return;
      if (query && !historySearchText(job).includes(query)) return;
      entries.push({ job, index });
    });
    const mode = ["newest", "oldest", "name", "findings"].includes(state.historySort)
      ? state.historySort : "newest";
    const locale = state.language === "en" ? "en" : "zh-CN";
    entries.sort((a, b) => {
      let diff = 0;
      if (mode === "oldest") {
        diff = historyTime(a.job) - historyTime(b.job);
      } else if (mode === "name") {
        diff = historyDisplayName(a.job).localeCompare(historyDisplayName(b.job), locale, {
          numeric: true, sensitivity: "base",
        });
      } else if (mode === "findings") {
        diff = (Number(b.job.findings_count) || 0) - (Number(a.job.findings_count) || 0);
      } else {
        diff = historyTime(b.job) - historyTime(a.job);
      }
      return diff !== 0 ? diff : a.index - b.index;
    });
    return entries.map((entry) => entry.job);
  }

  function syncHistorySelect(select, cacheKey, choices, selected, allLabel) {
    if (!select) return selected;
    const signature = JSON.stringify([allLabel, choices]);
    let value = selected;
    if (value !== "all" && !choices.some((item) => item.value === value)) {
      value = "all";
    }
    if (state.historyOptionCache[cacheKey] !== signature) {
      const focused = document.activeElement === select;
      select.innerHTML = `<option value="all">${esc(allLabel)}</option>`
        + choices.map((item) =>
          `<option value="${esc(item.value)}">${esc(item.label)}</option>`).join("");
      state.historyOptionCache[cacheKey] = signature;
      if (focused) select.focus({ preventScroll: true });
    }
    select.value = value;
    return value;
  }

  function renderHistory() {
    const box = $("#history");
    if (!box) return;
    const total = state.history.length;
    const english = state.language === "en";
    setText("#history-count", String(total));
    state.historyFeature = syncHistorySelect(
      $("#history-feature"), "feature", historyFeatureChoices(),
      state.historyFeature, t("history_filter_feature_all"));
    state.historyStatus = syncHistorySelect(
      $("#history-status"), "status", historyStatusChoices(),
      state.historyStatus, t("history_filter_status_all"));
    const sortSelect = $("#history-sort");
    if (sortSelect) {
      if (!["newest", "oldest", "name", "findings"].includes(state.historySort)) {
        state.historySort = "newest";
      }
      sortSelect.value = state.historySort;
    }
    const searchInput = $("#history-search");
    const searchClear = $("#history-search-clear");
    if (searchClear) {
      searchClear.classList.toggle("hidden", !(searchInput && searchInput.value));
    }
    const clearButton = $("#history-clear");
    if (clearButton) clearButton.disabled = !historyFiltersActive();
    const jobs = filteredHistoryJobs();
    setText("#history-visible", t("history_count")
      .replace("{shown}", String(jobs.length))
      .replace("{total}", String(total)));
    if (!total) {
      box.innerHTML = emptyState(t("history_empty_title"), t("history_empty_hint"), "history");
      return;
    }
    if (!jobs.length) {
      box.innerHTML = `<div class="empty-state">
        <span class="empty-icon" aria-hidden="true">${icon("search")}</span>
        <div class="empty-title">${esc(t("history_no_match_title"))}</div>
        <div class="empty-hint">${esc(t("history_no_match_hint"))}</div>
        <button class="ghost small history-empty-clear" type="button" data-history-clear>${esc(t("history_clear_filters"))}</button>
      </div>`;
      return;
    }
    box.innerHTML = "";
    jobs.forEach((job) => {
      const row = document.createElement("div");
      row.className = "history-item";
      const status = job.status || "";
      const titles = historyFeatureTitles(job).join(english ? ", " : "、");
      const when = job.finished || job.started || job.created || "";
      row.innerHTML = `
        <div class="history-main">
          <div class="history-title">
            <span class="badge ${status === "done" ? "ok" : status === "running" ? "running" : status === "error" ? "bad" : ""}">${esc(statusLabel(status))}</span>
            <strong>${esc(job.pcap_name || job.pcap || (english ? "Unknown file" : "未知文件"))}</strong>
          </div>
          <div class="muted small">${esc(when)} · ${(job.features || []).length} ${english ? "features" : "个功能"} · ${english ? "job" : "任务"} ${esc(String(job.id).slice(0, 8))}</div>
          <div class="muted small history-features" title="${esc(titles)}">${esc(titles)}</div>
        </div>
        <div class="history-actions">
          <a class="ghost small" href="${esc(reportUrl(job.id))}" download title="${english ? "Download HTML report" : "下载 HTML 报告"}">HTML</a>
          <button class="ghost small" type="button" data-history="view" data-id="${esc(job.id)}">${esc(t("history_view"))}</button>
          <button class="ghost small" type="button" data-history="rerun" data-id="${esc(job.id)}">${esc(t("history_rerun"))}</button>
          <button class="ghost small danger-text" type="button" data-history="delete" data-id="${esc(job.id)}">${esc(t("history_delete"))}</button>
        </div>`;
      box.appendChild(row);
    });
  }

  function clearHistorySearch(focus = true) {
    state.historyQuery = "";
    const input = $("#history-search");
    if (input) input.value = "";
    renderHistory();
    if (focus && input) input.focus();
  }

  function clearHistoryFilters(focus = true) {
    state.historyQuery = "";
    state.historyFeature = "all";
    state.historyStatus = "all";
    const input = $("#history-search");
    if (input) input.value = "";
    const feature = $("#history-feature");
    if (feature) feature.value = "all";
    const status = $("#history-status");
    if (status) status.value = "all";
    renderHistory();
    if (focus && input) input.focus();
  }

  async function viewHistory(jobId) {
    const data = await api(`/api/history/${encodeURIComponent(jobId)}`);
    const job = data.job || {};
    const none = msg("（无）", "(none)");
    const params = Object.entries(job.params || {})
      .filter(([, value]) => value !== "" && value !== null && value !== undefined)
      .map(([key, value]) => `${key}=${value}`).join("  ") || none;
    const files = (data.artifacts || []).map((item) => item.name).join(msg("、", ", ")) || none;
    const report = data.report || msg("（该任务没有报告文本）", "(no report text for this job)");
    let findingsLine = none;
    try {
      const found = await api(`/api/findings?job=${encodeURIComponent(jobId)}&limit=1`);
      const kinds = Object.entries(found.kinds || {}).map(([key, count]) =>
        `${kindLabel(key)}×${count}`).join(" · ");
      findingsLine = state.language === "en"
        ? `${found.total} finding(s)${kinds ? ` (${kinds})` : ""}` +
          (found.derived ? " · inferred from logs" : "")
        : `${found.total} 条${kinds ? `（${kinds}）` : ""}` +
          (found.derived ? " · 由日志推断" : "");
    } catch (error) {}
    const modalText = `${msg("参数", "Parameters")}: ${params}\n${msg("结构化结果", "Findings")}: ${findingsLine}\n${msg("产出", "Artifacts")}: ${files}\n\n${report}` +
      (data.report_truncated ? msg("\n\n… 报告过长，已截断。", "\n\n… Report truncated.") : "");
    await openModal({
      title: `${t("history_report_title")} · ${String(jobId).slice(0, 8)}`,
      text: modalText,
      hideCancel: true, okText: t("close"),
      extraButtons: [
        {
          name: "report-copy", id: "report-copy", i18n: "report_copy",
          ariaLabelI18n: "report_copy", titleI18n: "report_copy",
          className: "modal-export-btn",
          onClick: () => copyReportText(modalText),
        },
        {
          name: "report-html", id: "report-html", i18n: "report_download_html",
          ariaLabelI18n: "report_download_html", titleI18n: "report_download_html",
          className: "modal-export-btn",
          onClick: (button) => downloadReport(jobId, "html", button),
        },
        {
          name: "report-markdown", id: "report-markdown", i18n: "report_download_markdown",
          ariaLabelI18n: "report_download_markdown", titleI18n: "report_download_markdown",
          className: "modal-export-btn",
          onClick: (button) => downloadReport(jobId, "markdown", button),
        },
      ],
    });
  }

  async function rerunHistory(jobId) {
    const job = state.history.find((item) => item.id === jobId);
    if (!job) { toast(msg("找不到历史任务", "History job not found"), "warn"); return; }
    setPcap(job.pcap, job.pcap_name);
    const wanted = new Set(job.features || []);
    $$("#features input[type=checkbox]").forEach((input) => {
      input.checked = wanted.has(input.value) || wanted.has(input.dataset.handler);
    });
    refreshSelected();
    renderRecentFeatures();
    rememberFeatures(job.features || []);
    await startJob(job.features || [], job.params || {}, msg("重跑历史任务", "Re-running history job"));
  }

  async function deleteHistory(jobId) {
    if (!confirm(msg("确定删除该历史任务及其产出文件吗？", "Delete this history job and its artifacts?"))) return;
    await api(`/api/history/${encodeURIComponent(jobId)}/delete`, {
      method: "POST", body: {},
    });
    toast(msg("历史任务已删除", "History job deleted"), "good");
    if (state.jobId === jobId) {
      state.jobId = null;
      state.jobStatus = "idle";
      state.jobCurrent = "";
      state.logs = [];
      state.artifacts = [];
      resetLogView();
      showLogEmpty("log_empty");
      updateLogMeta();
      renderArtifacts(null, []);
      setText("#artifact-count", "0");
      resetFindings();
      state.diagnostics = { timings: {}, statuses: {}, features: [], titles: [] };
      state.diagnosticsBusy = false;
      renderDiagnostics();
      setText("#job-state", t("status_idle"));
      $("#job-state").className = "badge muted";
      setProgress(0);
      setLinkDisabled($("#download-zip"), true);
      $("#start-btn").disabled = selectedFeatures().length === 0 || !state.pcap;
      updateStatusBar();
    }
    await loadHistory();
  }

  function applyInitial(initial) {
    // ``fnet capture.pcapng --features ...`` preselects both the capture and
    // the feature checkboxes; without it the WebUI simply uses the defaults.
    if (!initial) return;
    if (initial.pcap) {
      setPcap(initial.pcap);
      toast(`${msg("已预选", "Preselected")} ${inputKindOf(initial.pcap) === "log"
        ? msg("日志", "log") : msg("流量包", "capture")}: `
        + `${initial.pcap.split(/[\\/]/).pop()}`, "good");
    }
    const boxes = $$("#features input[type=checkbox]");
    if (Array.isArray(initial.features) && initial.features.length) {
      const wanted = new Set(initial.features);
      boxes.forEach((box) => {
        box.checked = wanted.has(box.value);
        box.dispatchEvent(new Event("change"));
      });
    }
    renderRecentFeatures();
  }

  const LOG_FILE_RE = /\.(log|txt|out|jsonl|ndjson|json|csv|tsv)$/i;

  function inputKindOf(path) {
    return LOG_FILE_RE.test(String(path || "")) ? "log" : "pcap";
  }

  function applyInputKindDefaults(path) {
    const kind = inputKindOf(path);
    if (state.inputKind === kind) return;
    const previous = state.inputKind;
    state.inputKind = kind;
    // Keep the historical pcap workflow intact: a user may tick extra
    // features before dropping the first capture.  Log inputs are a new path
    // and always start from every ``log``-category feature.
    if (kind !== "log" && !previous) return;
    const boxes = $$("#features input[type=checkbox]");
    if (!boxes.length) return;
    const byValue = new Map((state.features || []).map((feature) =>
      [feature.checkbox, feature]));
    boxes.forEach((box) => {
      const feature = byValue.get(box.value);
      box.checked = kind === "log"
        ? !!(feature && feature.category === "log")
        : !!(feature && feature.default);
      box.dispatchEvent(new Event("change"));
    });
    toast(kind === "log"
      ? msg("已按日志文件勾选日志分析功能（.log / .txt / .jsonl / .csv）",
        "Selected log analysis features for this log file (.log / .txt / .jsonl / .csv)")
      : msg("已恢复抓包的默认功能", "Restored default capture features"), "good", 5000);
  }

  function setPcap(path, name, size) {
    state.pcap = path || "";
    state.fileName = name || (path ? path.split(/[\\/]/).pop() : "");
    state.fileSize = size || 0;
    state.jobMeta = null;
    applyInputKindDefaults(state.pcap);
    setText("#file-name", state.fileName || t("file_name_empty"));
    updateFileMeta();
    setVal("pcap-path", state.pcap);
    refreshSelected();
  }

  function updateFileMeta() {
    if (!state.pcap) {
      setText("#file-meta", t("file_meta_empty"));
      return;
    }
    if (state.jobMeta && state.jobMeta.pcap === state.pcap) {
      setText("#file-meta", `${state.jobMeta.pcap} · ${state.jobMeta.count} ` +
        `${msg("个功能", "features")} · ${msg("任务", "job")} ${String(state.jobMeta.id).slice(0, 6)}`);
      return;
    }
    setText("#file-meta", `${state.pcap}${state.fileSize ? ` · ${fmtSize(state.fileSize)}` : ""}`);
  }

  function uploadFile(file, options = {}) {
    if (!file) return Promise.resolve(null);
    const { kind = "", onProgress = null } = options;
    return new Promise((resolve, reject) => {
      const form = new FormData();
      form.append("file", file, file.name);
      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/upload");
      xhr.setRequestHeader("X-Fnet-Token", TOKEN);
      if (kind) xhr.setRequestHeader("X-Kind", kind);
      state.upload = { xhr, name: file.name };
      if (onProgress && xhr.upload) {
        xhr.upload.onprogress = (event) => {
          if (event.lengthComputable) onProgress(event.loaded / event.total);
        };
      }
      xhr.onload = () => {
        state.upload = null;
        let data = null;
        try { data = JSON.parse(xhr.responseText || "{}"); }
        catch (error) { data = { ok: false, error: xhr.responseText }; }
        if (xhr.status >= 200 && xhr.status < 300 && data.ok !== false) {
          resolve(data);
        } else {
          reject(new Error(data.error || `HTTP ${xhr.status}`));
        }
      };
      xhr.onerror = () => {
        state.upload = null;
        reject(new Error(msg("上传连接失败", "Upload connection failed")));
      };
      xhr.onabort = () => {
        state.upload = null;
        reject(new Error(msg("上传已取消", "Upload cancelled")));
      };
      xhr.send(form);
    });
  }

  function cancelUpload() {
    if (!state.upload) return false;
    state.upload.xhr.abort();
    state.upload = null;
    setProgress(0);
    return true;
  }

  function uploadProgress(frac, name) {
    const pct = Math.max(0, Math.min(100, Math.round(frac * 100)));
    setProgress(pct);
    setText("#file-meta", `${msg("上传", "Uploading")} ${name} · ${pct}%${msg("（Esc 取消）", " (Esc to cancel)")}`);
  }

  async function uploadFiles(files) {
    const list = Array.from(files || []).filter(Boolean);
    if (!list.length) return;
    if (state.uploading) {
      toast(msg("正在上传，请稍候…", "Upload in progress, please wait…"), "info", 2000);
      return;
    }
    state.uploading = true;
    try {
      if (list.length === 1) {
        toast(`${msg("正在上传", "Uploading")} ${list[0].name}…`, "info");
        try {
          const data = await uploadFile(list[0], {
            onProgress: (frac) => uploadProgress(frac, list[0].name),
          });
          setPcap(data.path, data.name, data.size);
          setProgress(100);
          toast(`${msg("已加载", "Loaded")} ${data.name}`, "good");
        } catch (error) {
          setProgress(0);
          toast(error.message, "error", 7000);
        }
        return;
      }
      toast(`${msg("正在上传", "Uploading")} ${list.length} ${msg("个文件", "file(s)")}…`, "info", 6000);
      const uploaded = [];
      try {
        for (const [index, file] of list.entries()) {
          uploaded.push(await uploadFile(file, {
            onProgress: (frac) => uploadProgress(
              (index + frac) / list.length, `${file.name} (${index + 1}/${list.length})`),
          }));
        }
        setProgress(100);
        setPcap(uploaded[0].path, uploaded[0].name, uploaded[0].size);
        toast(msg(`已上传 ${uploaded.length} 个文件，开始批量排队`,
          `Uploaded ${uploaded.length} file(s), queuing batch`), "good", 5000);
        await startBatch(uploaded.map((item) => item.path));
      } catch (error) {
        setProgress(0);
        toast(error.message, "error", 8000);
      }
    } finally {
      state.uploading = false;
    }
  }

  async function startBatch(paths) {
    if (!paths || !paths.length) { toast(msg("请先选择输入文件", "Choose an input file first"), "warn"); return; }
    const features = selectedFeatures();
    if (!features.length) { toast(msg("请至少选择一个分析功能", "Select at least one analysis feature"), "warn"); return; }
    const concurrency = Number(val("batch-concurrency")) || 1;
    try {
      const data = await api("/api/batch", {
        method: "POST",
        body: {
          pcaps: paths, features, params: collectParams(), concurrency,
        },
      });
      state.batch.ids = (data.jobs || []).map((job) => job.id);
      state.batch.jobs = data.jobs || [];
      state.batch.summary = data.summary || null;
      state.batch.active = state.batch.jobs.length > 0;
      rememberFeatures(features);
      renderBatch();
      switchTab("batch");
      toast(msg(`已提交 ${state.batch.jobs.length} 个任务（并发 ${concurrency}）`,
        `Queued ${state.batch.jobs.length} job(s) (concurrency ${concurrency})`), "good", 4000);
      pollBatch();
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  async function pollBatch() {
    if (!state.batch.ids.length) { renderBatch(); return; }
    clearTimeout(state.batch.timer);
    state.batch.timer = null;
    try {
      const [data, batch] = await Promise.all([
        api("/api/jobs"), api("/api/batch"),
      ]);
      const wanted = new Set(state.batch.ids);
      const jobs = (data.jobs || []).filter((job) => wanted.has(job.id));
      if (jobs.length) state.batch.jobs = jobs;
      state.batch.summary = batch.summary || state.batch.summary;
      state.batch.active = jobs.some((job) => !TERMINAL.has(job.status));
      renderBatch();
      if (state.batch.active) {
        state.batch.timer = setTimeout(pollBatch, 1500);
      } else {
        loadHistory().catch(() => {});
        state.batch.active = false;
      }
    } catch (error) {
      toast(`${msg("批量队列刷新失败", "Batch refresh failed")}${msg("：", ": ")}${error.message}`, "error", 7000);
      state.batch.timer = setTimeout(pollBatch, 5000);
    }
  }

  function orderedBatchJobs(jobs) {
    const pending = (state.batch.summary && state.batch.summary.pending) || [];
    const rank = new Map(pending.map((id, index) => [id, index]));
    const weight = (job) => job.status === "running" ? 0
      : job.status === "queued" ? 1 : 2;
    return [...jobs].sort((left, right) => {
      const diff = weight(left) - weight(right);
      if (diff) return diff;
      if (left.status === "queued" && right.status === "queued") {
        return (rank.get(left.id) ?? 1e9) - (rank.get(right.id) ?? 1e9);
      }
      return String(left.created || "").localeCompare(String(right.created || ""));
    });
  }

  function batchPendingIds() {
    const pending = (state.batch.summary && state.batch.summary.pending) || [];
    if (pending.length) return [...pending];
    return orderedBatchJobs(state.batch.jobs || [])
      .filter((job) => job.status === "queued").map((job) => job.id);
  }

  function renderBatch() {
    const box = $("#batch");
    if (!box) return;
    const jobs = state.batch.jobs || [];
    const snapshot = state.batch.summary || {};
    setText("#batch-count", String(snapshot.total ?? jobs.length));
    const counted = jobs.reduce((acc, job) => {
      acc[job.status] = (acc[job.status] || 0) + 1;
      return acc;
    }, {});
    const paused = snapshot.paused ? t("batch_paused_suffix") : "";
    const summary = jobs.length
      ? t("batch_summary")
        .replace("{total}", String(jobs.length))
        .replace("{running}", String(counted.running || 0))
        .replace("{queued}", String(counted.queued || 0))
        .replace("{done}", String(counted.done || 0))
        .replace("{error}", String(counted.error || 0))
        .replace("{concurrency}", String(snapshot.concurrency
          || val("batch-concurrency") || 1)) + paused
      : "";
    setText("#batch-summary", summary);
    const pause = $("#batch-pause");
    if (pause) {
      pause.textContent = snapshot.paused
        ? t("batch_resume_queue") : t("batch_pause_queue");
    }
    const merge = $("#batch-merge");
    if (merge) merge.disabled = !jobs.some((job) => job.status === "done");
    if (!jobs.length) {
      box.innerHTML = emptyState(t("batch_empty_title"), t("batch_empty_hint"), "folder");
      return;
    }
    const english = state.language === "en";
    const rows = orderedBatchJobs(jobs).map((job) => {
      const done = TERMINAL.has(job.status);
      const pct = Math.max(0, Math.min(100, Number(job.progress) || 0));
      const badge = job.status === "done" ? "ok"
        : job.status === "error" ? "bad"
          : job.status === "running" ? "running" : "";
      const report = done && job.status === "done"
        ? `<a class="ghost small" href="${esc(reportUrl(job.id))}" download>${esc(t("batch_report"))}</a>`
        : "";
      const cancel = done ? ""
        : `<button class="ghost small danger-text" type="button" data-batch="cancel" data-id="${esc(job.id)}">${esc(t("batch_cancel"))}</button>`;
      const draggable = job.status === "queued";
      const grip = draggable
        ? `<span class="batch-grip" role="button" tabindex="0" data-batch-grip="${esc(job.id)}"`
          + ` aria-label="${esc(msg("调整排队顺序：按方向键上移或下移", "Reorder queued job: press Arrow Up or Arrow Down"))}"`
          + ` title="${esc(msg("拖拽调整排队顺序，或聚焦后按 ↑/↓", "Drag to reorder, or focus and press ↑/↓"))}">⋮⋮</span>` : "";
      return `
        <tr data-id="${esc(job.id)}" draggable="${draggable ? "true" : "false"}"
          class="${draggable ? "batch-queued" : ""}">
          <td class="batch-grip-cell">${grip}</td>
          <td><span class="badge ${badge}">${esc(statusLabel(job.status))}</span></td>
          <td class="batch-name">${esc(job.pcap_name || job.pcap || (english ? "Unknown file" : "未知文件"))}</td>
          <td>
            <div class="batch-progress">
              <div class="batch-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}" aria-label="${esc(msg("任务进度", "Job progress"))}"><div style="width:${pct}%"></div></div>
              <span class="muted small">${pct}%${job.current ? ` · ${esc(job.current)}` : ""}</span>
            </div>
          </td>
          <td>
            <div class="batch-actions">
              <button class="ghost small" type="button" data-batch="view" data-id="${esc(job.id)}">${esc(t("batch_log"))}</button>
              ${report}${cancel}
            </div>
          </td>
        </tr>`;
    }).join("");
    box.innerHTML = `
      <table class="batch-table">
        <thead><tr><th scope="col"></th><th scope="col">${esc(t("batch_col_status"))}</th><th scope="col">${esc(t("batch_col_file"))}</th><th scope="col">${esc(t("batch_col_progress"))}</th><th scope="col">${esc(t("batch_col_actions"))}</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>`;
  }

  async function batchControl(action, body = {}) {
    try {
      const data = await api(`/api/batch/${action}`, {
        method: "POST", body,
      });
      if (data.summary) state.batch.summary = data.summary;
      renderBatch();
      if (data.summary) state.batch.active = data.summary.active > 0;
      if (state.batch.active) pollBatch();
      return data;
    } catch (error) {
      toast(error.message, "error", 7000);
      return null;
    }
  }

  async function toggleBatchPause() {
    const paused = !!(state.batch.summary && state.batch.summary.paused);
    const data = await batchControl(paused ? "resume" : "pause");
    if (data) toast(paused ? msg("队列已继续", "Queue resumed") : msg("队列已暂停", "Queue paused"), "good", 1800);
  }

  async function reorderBatch(ids) {
    const data = await batchControl("reorder", { ids });
    if (data) toast(msg("排队顺序已更新", "Queue order updated"), "good", 1600);
    return data;
  }

  async function mergeBatchReport() {
    const ids = (state.batch.jobs || [])
      .filter((job) => job.status === "done").map((job) => job.id);
    if (!ids.length) { toast(msg("还没有已完成的任务可合并", "No completed jobs to merge yet"), "warn"); return; }
    const values = await openModal({
      title: msg(`合并 ${ids.length} 个任务的报告`, `Merge reports for ${ids.length} jobs`),
      fields: [{
        name: "format", label: msg("格式", "Format"), type: "select", value: "html",
        options: [
          { value: "html", label: msg("HTML（可直接打印为 PDF）", "HTML (printable to PDF)") },
          { value: "markdown", label: "Markdown" },
        ],
      }],
      okText: msg("下载", "Download"),
    });
    if (!values) return;
    const url = `/api/batch/report?jobs=${encodeURIComponent(ids.join(","))}` +
      `&format=${encodeURIComponent(values.format || "html")}` +
      `&token=${encodeURIComponent(TOKEN)}`;
    window.location.href = url;
    toast(msg(`已开始下载 ${ids.length} 个任务的合并报告`,
      `Downloading merged report for ${ids.length} job(s)`), "good", 2400);
  }

  function viewBatchJob(jobId) {
    const job = (state.batch.jobs || []).find((item) => item.id === jobId);
    if (!job) { toast(msg("找不到该批量任务", "Batch job not found"), "warn"); return; }
    setPcap(job.pcap, job.pcap_name);
    attachJob(job, `${msg("批量任务", "Batch job")} · ${statusLabel(job.status)}`);
  }

  async function cancelBatchJob(jobId) {
    try {
      await api(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: "POST", body: {},
      });
      toast(msg("已发送取消请求", "Cancellation requested"), "warn", 2200);
      pollBatch();
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  function clearBatch() {
    const before = (state.batch.jobs || []).length;
    state.batch.jobs = (state.batch.jobs || [])
      .filter((job) => !TERMINAL.has(job.status));
    state.batch.ids = state.batch.jobs.map((job) => job.id);
    renderBatch();
    if (before !== state.batch.jobs.length) toast(msg("已清空完成的任务", "Cleared finished jobs"), "good", 1800);
  }

  /* ------------------------------------------------------ visualization */
  function parseHierarchy(text) {
    const skip = new Set(["frame", "eth", "ip", "ipv6", "tcp", "udp"]);
    const items = [];
    String(text || "").split("\n").forEach((line) => {
      const match = line.match(/^\s*([\w.-]+)\s+frames:(\d+)\s+bytes:(\d+)\s*$/);
      if (!match || skip.has(match[1])) return;
      items.push({
        label: match[1], frames: Number(match[2]) || 0,
        bytes: Number(match[3]) || 0,
      });
    });
    return items.sort((a, b) => b.bytes - a.bytes).slice(0, 10);
  }

  function parseConversations(text) {
    const items = [];
    String(text || "").split("\n").forEach((line) => {
      if (!line.includes("<->")) return;
      const [left, rest] = line.split("<->");
      const match = rest.match(
        /([\d,]+)\s+([\d,]+) bytes\s+([\d,]+)\s+([\d,]+) bytes\s+([\d,]+)\s+([\d,]+) bytes/);
      if (!match) return;
      const peer = rest.trim().split(/\s+/)[0] || "?";
      items.push({
        label: `${left.trim()} ↔ ${peer}`,
        frames: Number(match[5].replace(/,/g, "")) || 0,
        bytes: Number(match[6].replace(/,/g, "")) || 0,
      });
    });
    return items.sort((a, b) => b.bytes - a.bytes).slice(0, 8);
  }

  function renderBars(selector, items, metric, emptyText) {
    const box = $(selector);
    if (!box) return;
    if (!items || !items.length) {
      box.classList.add("muted");
      box.textContent = emptyText
        || (state.language === "en" ? "No data for this chart" : "没有可用于图表的数据");
      return;
    }
    const value = (item) => Math.max(0, Number(item[metric]) || 0);
    const max = Math.max(...items.map(value), 1);
    box.classList.remove("muted");
    const clickable = selector === "#viz-protocols";
    const unit = state.viz.log
      ? (state.language === "en" ? "items" : "条")
      : (state.language === "en" ? "frames" : "帧");
    box.innerHTML = items.map((item) => {
      const width = Math.max(1, Math.round(value(item) / max * 100));
      const label = metric === "frames"
        ? `${item.frames} ${unit}` : fmtSize(item.bytes);
      const drill = state.language === "en" ? "click to drill down" : "点击下钻";
      return `
        <div class="viz-bar-row${clickable ? " drillable" : ""}"
          title="${esc(item.label)} · ${esc(label)}${clickable ? ` · ${drill}` : ""}"
          ${clickable ? `data-protocol="${esc(item.label)}" role="button" tabindex="0"` : ""}>
          <span class="viz-bar-label">${esc(item.label)}</span>
          <span class="viz-bar-track"><span style="width:${width}%"></span></span>
          <span class="viz-bar-value">${esc(label)}</span>
        </div>`;
    }).join("");
  }

  function timelineVisible() {
    const points = (state.viz.timeline && state.viz.timeline.points) || [];
    if (!state.viz.zoom || !points.length) return { points, start: 0, end: points.length - 1 };
    const start = Math.max(0, Math.min(state.viz.zoom[0], points.length - 1));
    const end = Math.max(start, Math.min(state.viz.zoom[1], points.length - 1));
    return { points: points.slice(start, end + 1), start, end };
  }

  function timelineBucketLabel(data, point, index, total) {
    const unit = data && data.kind === "log" ? msg("条", "items") : msg("帧", "frames");
    const time = (Number(point.time) - Number((data && data.start) || 0)).toFixed(2);
    return t("viz_timeline_bucket")
      .replace("{index}", String(index + 1))
      .replace("{total}", String(total))
      .replace("{time}", time)
      .replace("{frames}", String(point.frames ?? 0))
      .replace("{unit}", unit)
      .replace("{bytes}", fmtSize(point.bytes));
  }

  function syncTimelineActive(svg, data, all) {
    if (!svg || !data) return;
    const active = state.viz.active;
    svg.querySelectorAll(".tl-bar").forEach((bar) => {
      const on = active != null && Number(bar.dataset.index) === active;
      bar.classList.toggle("active", on);
      bar.setAttribute("aria-selected", on ? "true" : "false");
    });
    if (active == null) svg.removeAttribute("aria-activedescendant");
    else svg.setAttribute("aria-activedescendant", `tl-bucket-${active}`);
    const point = active == null ? null : all[active];
    const label = point ? timelineBucketLabel(data, point, active, all.length) : "";
    const info = $("#viz-timeline-active");
    if (info) info.textContent = label;
    const live = $("#viz-timeline-live");
    if (live) {
      const next = label
        ? t("viz_timeline_live")
          .replace("{bucket}", label)
          .replace("{hint}", t("viz_timeline_bucket_hint"))
        : "";
      if (live.textContent !== next) live.textContent = next;
    }
    state.viz.svg = svg.outerHTML;
  }

  function setTimelineActive(index) {
    const data = state.viz.timeline;
    const all = (data && data.points) || [];
    if (!all.length) return;
    const { start, end } = timelineVisible();
    const next = Math.max(start, Math.min(end, Number(index)));
    if (!Number.isFinite(next)) return;
    state.viz.active = next;
    const svg = $("#viz-timeline-svg");
    if (svg) syncTimelineActive(svg, data, all);
  }

  function renderTimeline() {
    const box = $("#viz-timeline");
    if (!box) return;
    state.viz.cancelDrag = null;
    const data = state.viz.timeline;
    const all = (data && data.points) || [];
    const csvButton = $("#viz-export-csv");
    if (csvButton) csvButton.disabled = all.length === 0;
    if (!all.length) {
      box.classList.add("muted");
      box.innerHTML = emptyState((data && data.text) || t("viz_no_timeline"), "", "history");
      state.viz.svg = "";
      state.viz.active = null;
      const live = $("#viz-timeline-live");
      if (live) live.textContent = "";
      return;
    }
    const { points, start, end } = timelineVisible();
    if (state.viz.active != null) {
      state.viz.active = Math.max(start, Math.min(end, state.viz.active));
    }
    const active = state.viz.active;
    const isLog = !!(data && data.kind === "log");
    const metric = isLog || val("viz-metric") === "frames" ? "frames" : "bytes";
    const max = Math.max(...points.map((point) => Number(point[metric]) || 0), 1);
    box.classList.remove("muted");
    const width = 1000, height = 260, left = 42, right = 12, top = 12, bottom = 34;
    const plotW = width - left - right, plotH = height - top - bottom;
    const slot = plotW / Math.max(points.length, 1);
    const gap = Math.max(0.5, slot * 0.12);
    const bars = points.map((point, index) => {
      const amount = Number(point[metric]) || 0;
      const barH = amount ? Math.max(2, Math.round(amount / max * plotH)) : 1;
      const x = left + index * slot + gap / 2;
      const y = top + plotH - barH;
      const bucketIndex = start + index;
      const label = timelineBucketLabel(data, point, bucketIndex, all.length);
      const selected = active === bucketIndex;
      return `<rect class="tl-bar${selected ? " active" : ""}" id="tl-bucket-${bucketIndex}"
        role="option" aria-selected="${selected ? "true" : "false"}"
        aria-label="${esc(label)}" x="${x.toFixed(2)}" y="${y.toFixed(2)}"
        width="${Math.max(1, slot - gap).toFixed(2)}" height="${barH}"
        data-index="${bucketIndex}" data-start="${point.time}"
        data-end="${point.time + ((data.duration || 0) / Math.max(all.length, 1))}">
        <title>${esc(label)}</title></rect>`;
    }).join("");
    const span = data.duration || 0;
    const lowTime = points.length ? points[0].time - (data.start || 0) : 0;
    const highTime = points.length ? points[points.length - 1].time - (data.start || 0) : span;
    const spanTotal = highTime - lowTime;
    const stampLabel = (value) => (spanTotal > 0 && spanTotal < 1
      ? `${(value * 1000).toFixed(0)}ms` : `${value.toFixed(1)}s`);
    const grid = [0, 0.25, 0.5, 0.75, 1].map((ratio) => {
      const x = left + plotW * ratio;
      const stamp = lowTime + spanTotal * ratio;
      return `<line class="tl-grid" x1="${x}" y1="${top}" x2="${x}" y2="${top + plotH}" aria-hidden="true"></line>
        <text class="tl-label" x="${x}" y="${height - 10}" text-anchor="middle" aria-hidden="true">${stampLabel(stamp)}</text>`;
    }).join("");
    const zoomHint = t("viz_timeline_zoom")
      .replace("{shown}", String(points.length))
      .replace("{total}", String(all.length));
    const keyboardHint = t("viz_timeline_keyboard");
    const svgLabel = `${t("viz_timeline")} — ${zoomHint} · ${keyboardHint}`;
    const svg = `<svg id="viz-timeline-svg" viewBox="0 0 ${width} ${height}"
      role="listbox" aria-orientation="horizontal" tabindex="0"
      aria-label="${esc(svgLabel)}"${active != null ? ` aria-activedescendant="tl-bucket-${active}"` : ""}
      xmlns="http://www.w3.org/2000/svg">
      <rect class="tl-bg" x="0" y="0" width="${width}" height="${height}" aria-hidden="true"></rect>
      ${grid}
      <line class="tl-axis" x1="${left}" y1="${top + plotH}" x2="${left + plotW}" y2="${top + plotH}" aria-hidden="true"></line>
      ${bars}
      <rect id="tl-select" class="tl-select hidden" x="0" y="${top}" width="0" height="${plotH}" aria-hidden="true"></rect>
    </svg>
    <div class="tl-foot muted small">
      <span class="tl-foot-summary">${esc(data.text || "")} · ${esc(zoomHint)} · ${esc(keyboardHint)}</span>
      <span id="viz-timeline-active" class="tl-active-info"></span>
    </div>`;
    const hadFocus = box.contains(document.activeElement)
      && document.activeElement.tagName.toLowerCase() === "svg";
    box.innerHTML = svg;
    const rendered = box.querySelector("svg");
    bindTimeline(rendered, data, all);
    syncTimelineActive(rendered, data, all);
    if (hadFocus && rendered) rendered.focus({ preventScroll: true });
  }

  function bindTimeline(svg, data, all) {
    if (!svg) return;
    const left = 42, right = 12, width = 1000;
    const plotW = width - left - right;
    const total = Math.max(0, all.length - 1);
    const clamp = (value, low, high) => Math.max(low, Math.min(high, value));
    const zoomAround = (center, factor) => {
      const current = state.viz.zoom || [0, total];
      const span = Math.max(2, current[1] - current[0]);
      const nextSpan = clamp(Math.round(span * factor), 2, Math.max(2, total));
      if (nextSpan >= total) {
        state.viz.zoom = null;
        renderTimeline();
        return;
      }
      const low = clamp(center - Math.round(nextSpan / 2), 0, Math.max(0, total - nextSpan));
      state.viz.zoom = [low, low + nextSpan];
      renderTimeline();
    };
    const indexAt = (event) => {
      const rect = svg.getBoundingClientRect();
      const x = (event.clientX - rect.left) / Math.max(1, rect.width) * width;
      const ratio = clamp((x - left) / plotW, 0, 1);
      return Math.round(ratio * total);
    };
    let wheelState = null;
    let wheelRaf = null;
    svg.addEventListener("wheel", (event) => {
      event.preventDefault();
      const center = indexAt(event);
      const factor = event.deltaY < 0 ? 0.7 : 1.4;
      if (!wheelState) wheelState = { center, factor: 1 };
      wheelState.center = center;
      wheelState.factor *= factor;
      if (wheelRaf) return;
      wheelRaf = requestAnimationFrame(() => {
        wheelRaf = null;
        const pending = wheelState;
        wheelState = null;
        if (pending) zoomAround(pending.center, pending.factor);
      });
    }, { passive: false });
    let drag = null;
    let justDragged = false;
    const finishDrag = (commit) => {
      if (!drag) return;
      const { start, current, pointerId, captureTarget } = drag;
      drag = null;
      state.viz.cancelDrag = null;
      try { (captureTarget || svg).releasePointerCapture(pointerId); } catch (error) {}
      const box = svg.querySelector("#tl-select");
      const low = Math.min(start, current);
      const high = Math.max(start, current);
      if (commit && high - low >= 2) {
        justDragged = true;
        setTimeout(() => { justDragged = false; }, 0);
        state.viz.zoom = [low, high];
        renderTimeline();
      } else if (box) {
        box.classList.add("hidden");
      }
    };
    svg.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      const captureTarget = event.target instanceof Element ? event.target : svg;
      drag = { start: indexAt(event), current: indexAt(event), pointerId: event.pointerId, captureTarget };
      state.viz.cancelDrag = () => finishDrag(false);
      try { captureTarget.setPointerCapture(event.pointerId); } catch (error) {}
      const box = svg.querySelector("#tl-select");
      if (box) box.classList.remove("hidden");
    });
    svg.addEventListener("pointermove", (event) => {
      if (!drag) return;
      drag.current = indexAt(event);
      const low = Math.min(drag.start, drag.current);
      const high = Math.max(drag.start, drag.current);
      if (high - low < 1) return;
      const slot = plotW / Math.max(all.length, 1);
      const box = svg.querySelector("#tl-select");
      if (!box) return;
      box.setAttribute("x", (left + low * slot).toFixed(2));
      box.setAttribute("width", (Math.max(1, (high - low + 1) * slot)).toFixed(2));
    });
    svg.addEventListener("pointerup", () => finishDrag(true));
    svg.addEventListener("pointercancel", () => finishDrag(false));
    svg.addEventListener("dblclick", () => {
      state.viz.zoom = null;
      renderTimeline();
    });
    svg.addEventListener("focus", () => {
      if (state.viz.active == null) setTimelineActive(timelineVisible().start);
    });
    svg.addEventListener("keydown", (event) => {
      const current = state.viz.zoom || [0, total];
      const span = Math.max(2, current[1] - current[0]);
      const center = Math.round((current[0] + current[1]) / 2);
      const visible = timelineVisible();
      const zoomed = !!state.viz.zoom;
      let handled = true;
      if (event.key === "+" || event.key === "=") zoomAround(center, 0.7);
      else if (event.key === "-" || event.key === "_") zoomAround(center, 1.4);
      else if (event.key === "0" || event.key === "Home") {
        state.viz.zoom = null;
        renderTimeline();
      } else if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
        const delta = event.key === "ArrowLeft" ? -1 : 1;
        if (!zoomed || event.shiftKey) {
          if (state.viz.active == null) {
            setTimelineActive(visible.start);
          } else {
            const next = clamp(state.viz.active + delta, visible.start, visible.end);
            if (next !== state.viz.active) setTimelineActive(next);
          }
        } else {
          const step = Math.max(1, Math.round(span / 8)) * delta;
          const low = clamp(current[0] + step, 0, Math.max(0, total - span));
          state.viz.zoom = [low, Math.min(total, low + span)];
          renderTimeline();
        }
      } else if (event.key === "Enter" || event.key === " " || event.key === "Spacebar") {
        if (event.repeat) {
          event.preventDefault();
          event.stopPropagation();
          return;
        }
        const active = state.viz.active == null
          ? visible.start : clamp(state.viz.active, visible.start, visible.end);
        setTimelineActive(active);
        const point = all[active];
        if (point) {
          const duration = (data.duration || 0) / Math.max(all.length, 1);
          openTimelineBucket(Number(point.time), Number(point.time) + duration);
        }
      } else if (event.key === "Escape") {
        if (drag) {
          finishDrag(false);
        } else {
          state.viz.zoom = null;
          renderTimeline();
        }
      } else {
        handled = false;
      }
      if (handled) {
        event.preventDefault();
        event.stopPropagation();
      }
    });
    svg.addEventListener("click", (event) => {
      if (justDragged) return;
      const bar = event.target.closest(".tl-bar");
      if (!bar) return;
      const index = Number(bar.dataset.index);
      if (Number.isFinite(index)) setTimelineActive(index);
      svg.focus({ preventScroll: true });
      openTimelineBucket(Number(bar.dataset.start), Number(bar.dataset.end));
    });
  }

  function drilldownPackets(data) {
    return Array.isArray(data && data.packets) ? data.packets : [];
  }

  function drilldownLines(packets) {
    return packets.map((item) =>
      `#${item.frame}  ${item.time}s  ${item.protocol || ""}  ` +
      `${item.src || ""} → ${item.dst || ""}  ${item.info || ""}`);
  }

  function drilldownFileTag(value, fallback = "capture") {
    const tag = String(value ?? "").trim()
      .replace(/[^A-Za-z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return tag || fallback;
  }

  function timelineBucketBaseName(start) {
    const startTag = csvSeconds(start) || "0";
    return `fnet-timeline-bucket-${startTag}-${exportFileTag(packetJob())}`;
  }

  function protocolDetailBaseName(protocol) {
    return `fnet-protocol-${drilldownFileTag(protocol, "protocol")}-${exportFileTag(packetJob())}`;
  }

  const DRILLDOWN_CSV_COLUMNS = ["frame", "time", "protocol", "src", "dst", "info"];

  function buildDrilldownCsv(packets) {
    const rows = [DRILLDOWN_CSV_COLUMNS];
    (Array.isArray(packets) ? packets : []).forEach((item) => {
      rows.push(DRILLDOWN_CSV_COLUMNS.map((key) => (item ? item[key] : "")));
    });
    return rows.map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
  }

  async function runDrilldownAction(button, action) {
    if (button && button.disabled) return;
    const restoreFocus = !!button && document.activeElement === button;
    if (button) {
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    }
    try {
      await action();
    } catch (error) {
      const detail = (error && error.message) || String(error);
      toast(t("drill_export_failed").replace("{error}", () => detail), "error", 7000);
    } finally {
      if (button) {
        button.disabled = false;
        button.removeAttribute("aria-busy");
        if (restoreFocus
            && (document.activeElement === document.body || document.activeElement === null)) {
          button.focus({ preventScroll: true });
        }
      }
    }
  }

  async function copyDrilldownText(text, button) {
    if (!text) {
      toast(t("drill_copy_empty"), "warn", 2400);
      return;
    }
    await runDrilldownAction(button, async () => {
      try {
        await navigator.clipboard.writeText(text);
        toast(t("drill_copied"), "good", 1800);
      } catch (error) {
        toast(t("drill_copy_failed"), "warn", 5000);
      }
    });
  }

  async function downloadDrilldownCsv(baseName, packets, button) {
    if (!Array.isArray(packets) || !packets.length) {
      toast(t("drill_export_empty"), "warn", 2400);
      return;
    }
    await runDrilldownAction(button, async () => {
      downloadText(`${baseName}.csv`, buildDrilldownCsv(packets), "text/csv;charset=utf-8");
      toast(t("drill_csv_downloaded"), "good", 1800);
    });
  }

  async function downloadDrilldownJson(baseName, data, button) {
    if (!drilldownPackets(data).length) {
      toast(t("drill_export_empty"), "warn", 2400);
      return;
    }
    await runDrilldownAction(button, async () => {
      const json = JSON.stringify(data, null, 2) + "\n";
      downloadText(`${baseName}.json`, json, "application/json;charset=utf-8");
      toast(t("drill_json_downloaded"), "good", 1800);
    });
  }

  async function openDrilldownModal({ idPrefix, title, text, data, packets, baseName }) {
    const hasData = packets.length > 0;
    const buttons = [
      {
        name: "drill-copy", id: `${idPrefix}-copy`, i18n: "drill_copy",
        ariaLabelI18n: "drill_copy_aria", titleI18n: "drill_copy_aria",
        className: "modal-export-btn drill-export-btn",
        disabled: !hasData,
        onClick: (button) => copyDrilldownText(hasData ? text : "", button),
      },
      {
        name: "drill-csv", id: `${idPrefix}-csv`, i18n: "drill_csv",
        ariaLabelI18n: "drill_csv_aria", titleI18n: "drill_csv_aria",
        className: "modal-export-btn drill-export-btn",
        disabled: !hasData,
        onClick: (button) => downloadDrilldownCsv(baseName, packets, button),
      },
      {
        name: "drill-json", id: `${idPrefix}-json`, i18n: "drill_json",
        ariaLabelI18n: "drill_json_aria", titleI18n: "drill_json_aria",
        className: "modal-export-btn drill-export-btn",
        disabled: !hasData,
        onClick: (button) => downloadDrilldownJson(baseName, data, button),
      },
    ];
    await openModal({
      title, text, hideCancel: true, okText: t("close"), extraButtons: buttons,
    });
  }

  async function openTimelineBucket(start, end) {
    if (!state.pcap) return;
    try {
      const data = await api("/api/action", {
        method: "POST",
        body: {
          action: "stats", sub: "timeline_packets", pcap: state.pcap,
          start, end, limit: 200,
        },
      });
      const packets = drilldownPackets(data);
      const lines = drilldownLines(packets);
      await openDrilldownModal({
        idPrefix: "timeline-bucket",
        title: data.text || msg("时间线数据包", "Timeline packets"),
        text: lines.join("\n") || msg("（无数据包）", "(no packets)"),
        data, packets, baseName: timelineBucketBaseName(start),
      });
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  async function openProtocolDetail(protocol) {
    if (!state.pcap) { toast(msg("请先选择输入文件", "Choose an input file first"), "warn"); return; }
    try {
      const data = await api("/api/action", {
        method: "POST",
        body: {
          action: "stats", sub: "protocol", pcap: state.pcap,
          protocol, limit: 300,
        },
      });
      const packets = drilldownPackets(data);
      const lines = drilldownLines(packets);
      await openDrilldownModal({
        idPrefix: "protocol-detail",
        title: msg(`${protocol} 协议下钻 · ${lines.length} 个数据包`,
          `${protocol} drill-down · ${lines.length} packet(s)`),
        text: lines.join("\n") || msg("（无数据包）", "(no packets)"),
        data, packets, baseName: protocolDetailBaseName(protocol),
      });
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  function renderTopology() {
    const box = $("#viz-topology");
    if (!box) return;
    const data = state.viz.topologyApi || state.viz.topology;
    const nodes = (data && data.nodes) || [];
    const edges = (data && (data.links || data.edges)) || [];
    if (!nodes.length) {
      box.classList.add("muted");
      box.innerHTML = emptyState((data && data.text) || t("viz_no_topology"), "", "inbox");
      return;
    }
    box.classList.remove("muted");
    const width = 1000, height = 420, cx = width / 2, cy = height / 2;
    // Log topology carries no byte counts; size nodes/edges by event count.
    const topoLog = !!(data && data.kind === "log");
    const weightOf = (item) => topoLog
      ? Math.max(0, Number(item.frames) || 0)
      : Math.max(0, Number(item.bytes) || 0);
    const maxBytes = Math.max(...nodes.map(weightOf), 1);
    const positions = {};
    nodes.forEach((node, index) => {
      const ratio = index / Math.max(nodes.length, 1);
      const ring = index < 8 ? 105 : 185;
      const angle = ratio * Math.PI * 2 - Math.PI / 2;
      positions[node.id] = {
        x: cx + Math.cos(angle) * ring,
        y: cy + Math.sin(angle) * ring,
        radius: 5 + Math.sqrt(weightOf(node) / maxBytes) * 17,
      };
    });
    const edgeSvg = edges.map((edge) => {
      const a = positions[edge.source], b = positions[edge.target];
      if (!a || !b) return "";
      const weight = 1 + Math.min(7, Math.sqrt(weightOf(edge) /
        Math.max((topoLog ? data.max_frames : data.max_bytes) || maxBytes, 1)) * 9);
      const color = protoColor(edge.protocol);
      const dash = protoDash(edge.protocol);
      const frameUnit = msg("帧", "frames");
      return `<line class="topo-edge" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}"
        x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"
        stroke="${color}" stroke-width="${weight.toFixed(2)}"${dash ? ` stroke-dasharray="${dash}"` : ""}><title>${esc(edge.protocol)} · ${edge.frames} ${frameUnit} · ${fmtSize(edge.bytes)} · ${frameUnit} ${esc(edge.first_frame ?? "")}-${esc(edge.last_frame ?? "")}</title></line>`;
    }).join("");
    const nodeSvg = nodes.map((node) => {
      const pos = positions[node.id];
      const label = node.label || (node.port ? `${node.ip}:${node.port}` : node.ip);
      const nodeUnit = state.viz.log ? msg("条", "items") : msg("帧", "frames");
      const nodeAria = state.language === "en"
        ? `Filter findings by ${label}` : `按 ${label} 过滤结果`;
      const hitRadius = Math.max(pos.radius + 6, 14);
      return `<g class="topo-node" data-node="${esc(node.id)}" tabindex="0" role="button"
        aria-label="${esc(nodeAria)}">
        <circle class="topo-hit" cx="${pos.x.toFixed(1)}" cy="${pos.y.toFixed(1)}" r="${hitRadius.toFixed(1)}"></circle>
        <circle cx="${pos.x.toFixed(1)}" cy="${pos.y.toFixed(1)}" r="${pos.radius.toFixed(1)}"
          fill="${protoColor((node.protocols || [])[0])}"><title>${esc(label)} · ${node.count ?? node.frames ?? 0} ${nodeUnit} · ${fmtSize(node.bytes)} · ${esc((node.protocols || []).join(", "))}</title></circle>
        <text x="${pos.x.toFixed(1)}" y="${(pos.y + pos.radius + 13).toFixed(1)}"
          text-anchor="middle">${esc(label.length > 24 ? label.slice(0, 23) + "…" : label)}</text>
      </g>`;
    }).join("");
    const protocols = [...new Set(edges.map((edge) => edge.protocol))].slice(0, 8);
    const legend = protocols.map((name) => {
      const dash = protoDash(name);
      return `<span class="topo-legend-item"><svg class="topo-legend-line" width="18" height="6" viewBox="0 0 18 6" aria-hidden="true"><line x1="0" y1="3" x2="18" y2="3" stroke="${protoColor(name)}" stroke-width="2"${dash ? ` stroke-dasharray="${dash}"` : ""}/></svg>${esc(name)}</span>`;
    }).join("");
    box.innerHTML = `<svg id="viz-topology-svg" viewBox="0 0 ${width} ${height}"
      role="group" aria-label="${esc(t("viz_topology"))}" xmlns="http://www.w3.org/2000/svg">
      <rect class="tl-bg" x="0" y="0" width="${width}" height="${height}"></rect>
      ${edgeSvg}${nodeSvg}</svg>
      ${legend ? `<div class="topo-legend">${legend}</div>` : ""}
      <div class="muted small">${esc(data.text || "")} · ${esc(t("topo_hint"))}</div>`;
  }

  const PROTO_COLORS = {
    HTTP: "#4ea1ff", HTTPS: "#4ea1ff", TLS: "#7ad97a", SSL: "#7ad97a",
    DNS: "#ffd166", TCP: "#c792ea", UDP: "#67d8ef", SSH: "#ff7b72",
    HTTP2: "#a3e635", QUIC: "#f78c6c", SMB: "#e0a3ff", ARP: "#9aa4b0",
  };
  const PROTO_COLORS_LIGHT = {
    HTTP: "#1d4ed8", HTTPS: "#1d4ed8", TLS: "#15803d", SSL: "#15803d",
    DNS: "#b45309", TCP: "#7c3aed", UDP: "#0e7490", SSH: "#b91c1c",
    HTTP2: "#4d7c0f", QUIC: "#c2410c", SMB: "#9333ea", ARP: "#64748b",
  };
  const PROTO_DASH = {
    TLS: "8 4", SSL: "8 4", DNS: "2 4", UDP: "6 3",
    SSH: "10 3 2 3", HTTP2: "4 4", QUIC: "8 2", SMB: "3 3", ARP: "1 4",
  };

  function protoColor(name) {
    const key = String(name || "").toUpperCase();
    const light = document.documentElement.dataset.mode === "light";
    const palette = light ? PROTO_COLORS_LIGHT : PROTO_COLORS;
    if (palette[key]) return palette[key];
    let hash = 0;
    for (let i = 0; i < key.length; i++) hash = (hash * 31 + key.charCodeAt(i)) | 0;
    const fallback = light
      ? ["#1d4ed8", "#15803d", "#b45309", "#b91c1c", "#7c3aed", "#0e7490", "#c2410c", "#4d7c0f"]
      : ["#4ea1ff", "#7ad97a", "#ffd166", "#ff7b72", "#c792ea", "#67d8ef", "#f78c6c", "#a3e635"];
    return fallback[Math.abs(hash) % fallback.length];
  }

  function protoDash(name) {
    const key = String(name || "").toUpperCase();
    if (key in PROTO_DASH) return PROTO_DASH[key];
    let hash = 0;
    for (let i = 0; i < key.length; i++) hash = (hash * 31 + key.charCodeAt(i)) | 0;
    return ["", "6 3", "2 4", "8 3"][Math.abs(hash) % 4];
  }

  function filterFindingsByEndpoint(endpoint) {
    // Nodes are "ip:port"; findings search matches summary/detail/frame/
    // feature text, so filter on the endpoint string itself.
    const target = String(endpoint || "").trim();
    if (!target) return;
    switchTab("findings");
    setVal("findings-search", target);
    state.findingsPage = 1;
    const findingsBox = $("#findings");
    if (findingsBox) findingsBox.focus({ preventScroll: true });
    const job = packetJob();
    if (job) loadFindings(job, { quiet: true });
    else renderFindings();
  }

  async function loadViz() {
    if (!state.pcap) { toast(msg("请先选择输入文件", "Choose an input file first"), "warn"); return; }
    const buckets = Number(val("viz-buckets")) || 60;
    setText("#viz-summary", t("viz_loading"));
    const grid = $("#tab-viz .viz-grid");
    if (grid) grid.classList.add("loading");
    try {
      const calls = [
        { sub: "timeline", buckets },
        { sub: "hierarchy" },
        { sub: "ip" },
        { sub: "topology" },
      ].map((body) => api("/api/action", {
        method: "POST", body: { action: "stats", pcap: state.pcap, ...body },
      }).catch((error) => ({ ok: false, text: error.message })));
      const [timeline, hierarchy, talkers, topology] = await Promise.all(calls);
      // Log inputs answer with kind:"log" and structured items; failed
      // responses are kept so their reason text can be shown in the panel.
      state.viz.log = [timeline, hierarchy, talkers, topology]
        .some((data) => data && data.kind === "log");
      state.viz.timeline = timeline;
      state.viz.hierarchy = hierarchy.ok
        ? ((hierarchy.items && hierarchy.items.length)
          ? hierarchy.items : parseHierarchy(hierarchy.text)) : null;
      state.viz.talkers = talkers.ok
        ? ((talkers.items && talkers.items.length)
          ? talkers.items.slice(0, 8) : parseConversations(talkers.text)) : null;
      state.viz.topology = topology;
      state.viz.zoom = null;
      state.viz.active = null;
      // Log jobs get the extra 实体统计 card (loaded in the background).
      if (state.viz.log) loadEntityStats().catch(() => {});
      // Prefer the job-scoped topology API when a task is attached; it keeps
      // historical jobs replottable even after the pcap picker moves on.
      state.viz.topologyApi = null;
      const jobId = packetJob();
      if (jobId && !state.viz.log) {
        try {
          const data = await api(`/api/topology?job=${encodeURIComponent(jobId)}`);
          if (data.ok && (data.nodes || []).length) state.viz.topologyApi = data;
        } catch (error) { /* fall back to the pcap-based stats above */ }
      }
      const talkersTitle = document.querySelector("#viz-talkers")
        ?.closest(".viz-card")?.querySelector("h4");
      if (talkersTitle) {
        talkersTitle.textContent = state.viz.log
          ? t("viz_talkers_log") : t("viz_talkers");
      }
      setText("#viz-summary", timeline.ok
        ? (timeline.text || "") : (timeline.text || msg("统计失败", "Statistics failed")));
      renderViz();
    } finally {
      if (grid) grid.classList.remove("loading");
    }
  }

  function renderViz() {
    const metric = state.viz.log || val("viz-metric") === "frames"
      ? "frames" : "bytes";
    const english = state.language === "en";
    renderTimeline();
    renderTopology();
    renderBars("#viz-protocols", state.viz.hierarchy, metric,
      state.viz.log
        ? (english ? "Log job: hierarchy shows log level counts" : "日志任务：协议分层显示日志级别统计")
        : undefined);
    renderBars("#viz-talkers", state.viz.talkers, metric,
      state.viz.log
        ? (english ? "Log job: top entities are counted by client_id/user/IP" : "日志任务：Top 实体基于 client_id/user/IP 统计")
        : undefined);
    if (!state.viz.log) removeEntityCard();
  }

  /* ------------------------------------------------------ entity stats --
   * Log jobs only: a card showing the full per-entity statistics table
   * (the same shape as the feature report's 实体统计 table), driven by
   * POST /api/action {action:"stats", sub:"entities"} on the log input. */
  function ensureEntityCard() {
    const existing = $("#viz-entities-card");
    if (existing) return existing;
    const grid = document.querySelector("#tab-viz .viz-grid");
    if (!grid) return null;
    const card = document.createElement("div");
    card.className = "viz-card wide";
    card.id = "viz-entities-card";
    card.innerHTML = `
      <h4>${esc(t("viz_entity_title"))}
        <select id="viz-entity-dim" class="ghost small"
          title="${esc(t("viz_entity_dim_title"))}"></select>
        <button id="viz-entity-refresh" class="ghost small" type="button">${esc(t("viz_entity_refresh"))}</button>
      </h4>
      <div id="viz-entity-bars" class="viz-bars muted">${esc(t("viz_no_data"))}</div>
      <div id="viz-entity-table" class="entity-table-wrap muted">${esc(t("viz_no_data"))}</div>
      <div id="viz-entity-note" class="muted small"></div>`;
    grid.appendChild(card);
    $("#viz-entity-refresh").addEventListener("click", () => {
      loadEntityStats().catch((error) => setEntityError(error.message));
    });
    $("#viz-entity-dim").addEventListener("change", () => {
      state.viz.entityDimension = val("viz-entity-dim");
      loadEntityStats().catch((error) => setEntityError(error.message));
    });
    return card;
  }

  function removeEntityCard() {
    const card = $("#viz-entities-card");
    if (card) card.remove();
  }

  function setEntityError(text) {
    const box = $("#viz-entity-table");
    if (box) {
      box.classList.add("muted");
      box.textContent = text || msg("统计失败", "Statistics failed");
    }
  }

  // Like api() but keeps ok:false payloads (with dimensions) instead of
  // throwing, so the card can render server-side reasons and fall back to
  // an available dimension itself.
  async function postActionRaw(body) {
    const response = await fetch("/api/action", {
      method: "POST",
      headers: { "X-Fnet-Token": TOKEN, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const type = response.headers.get("content-type") || "";
    if (type.includes("application/json")) return response.json();
    return { ok: false, text: await response.text() };
  }

  async function loadEntityStats(dimension) {
    if (!state.viz.log || !state.pcap) return;
    if (!ensureEntityCard()) return;
    const dim = dimension || state.viz.entityDimension || "client_id";
    setEntityError(t("viz_loading"));
    let data;
    try {
      data = await postActionRaw({
        action: "stats", sub: "entities", pcap: state.pcap,
        dimension: dim, limit: 50,
        ...(state.viz.entityParams || {}),
      });
    } catch (error) {
      data = { ok: false, text: error.message, dimensions: [] };
    }
    // The default dimension may not exist in this log; retry once with the
    // first dimension the server offers instead of leaving an error.
    const dims = data.dimensions || [];
    if (!data.ok && dims.length && !dims.includes(dim)) {
      state.viz.entityDimension = dims[0];
      return loadEntityStats(dims[0]);
    }
    state.viz.entityDimension = data.ok ? data.dimension : dim;
    state.viz.entityData = data;
    renderEntityStats(data);
  }

  function renderEntityStats(data) {
    if (!ensureEntityCard()) return;
    state.viz.entityData = data;
    const dims = data.dimensions || [];
    const select = $("#viz-entity-dim");
    if (select && dims.length) {
      const current = state.viz.entityDimension || "client_id";
      select.innerHTML = dims.map((name) =>
        `<option value="${esc(name)}"${name === current ? " selected" : ""}>${esc(name)}</option>`).join("");
    }
    const note = $("#viz-entity-note");
    const items = (data.ok && data.items) || [];
    renderBars("#viz-entity-bars",
      items.slice(0, 10).map((item) => ({
        label: String(item.value ?? ""), frames: Number(item.count) || 0,
        bytes: 0,
      })),
      "frames", data.ok ? msg("没有实体统计数据", "No entity statistics") : "");
    if (!data.ok) {
      setEntityError(data.text || msg("统计失败", "Statistics failed"));
      if (note) note.textContent = "";
      return;
    }
    if (!items.length) {
      setEntityError(msg("没有实体统计数据", "No entity statistics"));
      if (note) note.textContent = "";
      return;
    }
    const table = $("#viz-entity-table");
    table.classList.remove("muted");
    const pct = (ratio) => `${(Number(ratio) * 100).toFixed(1)}%`;
    const headers = state.language === "en"
      ? ["Value", "Count", "Share", "Failures", "Failure rate",
        "Successes", "Success rate", "First", "Last"]
      : ["值", "次数", "占比", "失败次数", "失败率",
        "成功次数", "成功率", "首次", "末次"];
    table.innerHTML = `<table class="entity-table"><thead><tr>
        ${headers.map((label) => `<th>${esc(label)}</th>`).join("")}</tr></thead>
      <tbody>${items.map((item) => `<tr>
        <td class="mono" title="${esc(item.sample || "")}">${esc(item.value)}</td>
        <td>${esc(item.count)}</td>
        <td>${pct(item.share)}</td>
        <td>${esc(item.fail)}</td>
        <td>${pct(item.fail_rate)}</td>
        <td>${esc(item.success)}</td>
        <td>${pct(item.success_rate)}</td>
        <td class="mono">${esc(item.first || "-")}</td>
        <td class="mono">${esc(item.last || "-")}</td>
      </tr>`).join("")}</tbody></table>`;
    if (note) {
      note.textContent = data.truncated
        ? msg(`仅显示前 ${items.length} 条（共 ${data.total} 条），完整数据见 log_entities.csv`,
          `Showing the first ${items.length} of ${data.total}; full data in log_entities.csv`)
        : (data.text || "");
    }
  }

  function csvCell(value) {
    const text = value == null ? "" : String(value);
    if (/[",\r\n]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
    return text;
  }

  function csvSeconds(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return "";
    return String(Number(number.toFixed(6)));
  }

  // Full current timeline (all buckets, including log jobs). ``time`` is the
  // raw bucket timestamp (relative seconds for captures, epoch seconds for
  // logs); ``elapsed_seconds`` is relative to the timeline start.
  function buildTimelineCsv(data) {
    const points = (data && data.points) || [];
    const start = Number(data && data.start) || 0;
    const kind = data && data.kind === "log" ? "log" : "pcap";
    const rows = [["index", "time", "elapsed_seconds", "frames", "bytes", "kind"]];
    points.forEach((point, index) => {
      const time = Number(point && point.time);
      rows.push([
        index,
        csvSeconds(time),
        csvSeconds(Number.isFinite(time) ? time - start : NaN),
        Math.max(0, Math.trunc(Number(point && point.frames) || 0)),
        Math.max(0, Math.trunc(Number(point && point.bytes) || 0)),
        kind,
      ]);
    });
    return rows.map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
  }

  function downloadTimelineCsv() {
    const data = state.viz.timeline;
    const points = (data && data.points) || [];
    if (!points.length) {
      toast(t("viz_export_csv_empty"), "warn", 2400);
      return;
    }
    try {
      const csv = buildTimelineCsv(data);
      downloadText(`fnet-timeline-${exportFileTag(packetJob())}.csv`, csv,
        "text/csv;charset=utf-8");
      toast(t("viz_export_csv_downloaded"), "good", 1800);
    } catch (error) {
      const detail = (error && error.message) || String(error);
      toast(t("viz_export_csv_failed").replace("{error}", () => detail), "error", 7000);
    }
  }

  function downloadSvg() {
    if (!state.viz.svg) { toast(msg("请先刷新图表", "Refresh charts first"), "warn"); return; }
    downloadText(`fnet-timeline-${Date.now()}.svg`, state.viz.svg);
  }

  async function downloadPng() {
    if (!state.viz.svg) { toast(msg("请先刷新图表", "Refresh charts first"), "warn"); return; }
    try {
      const background = (getComputedStyle(document.documentElement)
        .getPropertyValue("--log") || "#12161c").trim() || "#12161c";
      const svg = state.viz.svg.replace("<svg ", `<svg style="background:${background}" `);
      const url = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
      const image = new Image();
      await new Promise((resolve, reject) => {
        image.onload = resolve;
        image.onerror = () => reject(new Error(msg("SVG 渲染失败", "SVG rendering failed")));
        image.src = url;
      });
      const canvas = document.createElement("canvas");
      canvas.width = 1600;
      canvas.height = 416;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = background;
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
      const link = document.createElement("a");
      link.href = canvas.toDataURL("image/png");
      link.download = `fnet-timeline-${Date.now()}.png`;
      link.click();
      toast(msg("PNG 已导出", "PNG exported"), "good", 1800);
    } catch (error) {
      toast(`${msg("PNG 导出失败", "PNG export failed")}${msg("：", ": ")}${error.message}`, "error", 7000);
    }
  }

  async function uploadTlsKey(file) {
    if (!file) return;
    const kind = state.tlsKeyKind === "key" ? "key" : "keylog";
    try {
      const data = await uploadFile(file, { kind });
      toast(data.text || msg("TLS 密钥已上传", "TLS key uploaded"), "good", 6000);
      await refreshMeta();
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  async function startJob(features, params, label) {
    if (!state.pcap) { toast(msg("请先选择输入文件", "Choose an input file first"), "warn"); return; }
    if (!features.length) { toast(msg("请至少选择一个分析功能", "Select at least one analysis feature"), "warn"); return; }
    try {
      const data = await api("/api/analyze", {
        method: "POST",
        body: { pcap: state.pcap, features, params },
      });
      attachJob(data.job, label);
      rememberFeatures(features);
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  function attachJob(job, label) {
    if (!job) return;
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
    state.jobId = job.id;
    state.jobStatus = job.status || "running";
    state.jobCurrent = "";
    state.cursor = 0;
    state.logs = [];
    state.artifacts = [];
    state.jobMeta = null;
    state.diagnostics = { timings: {}, statuses: {}, features: [], titles: [] };
    state.diagnosticsBusy = false;
    renderDiagnostics();
    resetLogView();
    showLogEmpty("log_empty");
    updateLogMeta();
    renderArtifacts(job, []);
    setText("#artifact-count", "0");
    resetFindings();
    setLinkDisabled($("#download-zip"), true);
    $("#start-btn").disabled = true;
    $("#cancel-btn").disabled = false;
    $("#pause-btn").disabled = false;
    state.paused = false;
    setPauseButton();
    setText("#job-state", label || t("status_running"));
    $("#job-state").className = "badge running";
    setProgress(0);
    updateStatusBar();
    switchTab("log");
    pollJob(job.id);
  }

  function setPauseButton() {
    const button = $("#pause-btn");
    if (!button) return;
    const text = state.paused ? msg("继续", "Resume") : t("pause");
    const label = button.querySelector(".btn-label");
    if (label) label.textContent = text;
    else button.textContent = text;
    button.classList.toggle("primary", state.paused);
  }

  async function togglePause() {
    if (!state.jobId) return;
    try {
      if (state.paused) {
        const data = await api(`/api/jobs/${state.jobId}/resume`,
          { method: "POST", body: {} });
        attachJob(data.job, t("status_running"));
        toast(state.language === "en" ? "Job resumed" : "任务已继续", "good");
      } else {
        await api(`/api/jobs/${state.jobId}/pause`,
          { method: "POST", body: {} });
        toast(state.language === "en"
          ? "Pausing after the current feature"
          : "将在当前功能结束后暂停", "warn");
      }
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  function setProgress(value) {
    const pct = Math.max(0, Math.min(100, Number(value) || 0));
    const bar = $("#progress-bar");
    if (bar) {
      bar.style.width = `${pct}%`;
      const track = bar.parentElement;
      if (track) track.setAttribute("aria-valuenow", String(Math.round(pct)));
    }
    setText("#progress-text", `${Math.round(pct)}%`);
    setText("#status-progress", `${Math.round(pct)}%`);
  }

  async function pollJob(jobId) {
    if (state.jobId !== jobId) return;
    try {
      const data = await api(`/api/jobs/${jobId}?cursor=${state.cursor}`);
      if (state.jobId !== jobId) return;
      appendLogs(data.logs);
      state.cursor = data.cursor || state.cursor;
      updateJob(data.job, data.artifacts);
      if (TERMINAL.has(data.job.status)) {
        state.pollTimer = null;
        $("#cancel-btn").disabled = true;
        $("#start-btn").disabled = selectedFeatures().length === 0 || !state.pcap;
        if (data.job.status !== "paused") {
          state.paused = false;
          setPauseButton();
        }
        if (data.job.status === "done") {
          $("#pause-btn").disabled = true;
          toast(msg(`分析完成：${data.job.feature_titles.length} 个功能`,
            `Analysis complete: ${data.job.feature_titles.length} feature(s)`), "good");
        } else if (data.job.status === "cancelled") {
          $("#pause-btn").disabled = true;
          toast(msg("分析已取消", "Analysis cancelled"), "warn");
        } else if (data.job.status === "paused") {
          state.paused = true;
          $("#pause-btn").disabled = false;
          setPauseButton();
          toast(state.language === "en"
            ? "Job paused — click Resume to continue"
            : "任务已暂停，点击“继续”恢复", "warn", 6000);
        } else {
          $("#pause-btn").disabled = true;
          toast(`${msg("分析结束", "Analysis ended")} (${data.job.status})${data.job.error
            ? `${msg("：", ": ")}${data.job.error}` : ""}`, "error", 8000);
        }
        loadHistory().catch(() => {});
        loadFindings(jobId, { quiet: true });
        return;
      }
      $("#pause-btn").disabled = false;
      state.pollTimer = setTimeout(() => pollJob(jobId), 450);
    } catch (error) {
      toast(`${msg("获取任务状态失败", "Failed to fetch job status")}${msg("：", ": ")}${error.message}`, "error", 7000);
      state.pollTimer = setTimeout(() => pollJob(jobId), 1200);
    }
  }

  function diagnosticsDuration(value) {
    const ms = Number(value);
    if (!Number.isFinite(ms) || ms < 0) return "0";
    return ms >= 100 ? String(Math.round(ms)) : String(Math.round(ms * 10) / 10);
  }

  function diagnosticsLabel(key, titles) {
    const feature = state.featureMap.get(key);
    const fallback = titles.get(key) || (feature && feature.title) || key;
    return featureTitle({ checkbox: key, feature: fallback }) || fallback;
  }

  const DIAGNOSTICS_STATUS_KEYS = {
    done: "diagnostics_status_done",
    error: "diagnostics_status_error",
    skipped: "diagnostics_status_skipped",
    other: "diagnostics_status_other",
  };

  function diagnosticsStatusClass(status) {
    return ["done", "error", "cancelled", "running", "paused"].includes(status)
      ? status : "other";
  }

  // Summary buckets: done, error, skipped (cancelled/skipped), other.
  function diagnosticsStatusBucket(status) {
    if (status === "done") return "done";
    if (status === "error") return "error";
    if (status === "cancelled" || status === "canceled" || status === "skipped") {
      return "skipped";
    }
    return "other";
  }

  function diagnosticsJobName(jobId) {
    const data = state.diagnostics || {};
    const source = data.jobName
      || (state.jobMeta && state.jobMeta.pcap)
      || state.fileName || state.pcap || "";
    const base = String(source).split(/[\\/]/).pop() || "";
    return base || String(jobId || "");
  }

  function diagnosticsRows() {
    const data = state.diagnostics || {};
    const timings = data.timings && typeof data.timings === "object"
      && !Array.isArray(data.timings) ? data.timings : {};
    const statuses = data.statuses && typeof data.statuses === "object"
      && !Array.isArray(data.statuses) ? data.statuses : {};
    const features = Array.isArray(data.features) ? data.features : [];
    const titles = new Map();
    (Array.isArray(data.titles) ? data.titles : []).forEach((title, index) => {
      const key = features[index];
      if (key && title) titles.set(String(key), String(title));
    });
    return Object.entries(timings).map(([key, raw]) => {
      if (raw === null || raw === undefined || raw === "" || typeof raw === "boolean") return null;
      const ms = Number(raw);
      if (!Number.isFinite(ms) || ms < 0) return null;
      const status = String(statuses[key] || "done");
      return {
        checkbox: key,
        key,
        title: diagnosticsLabel(key, titles),
        status,
        statusClass: diagnosticsStatusClass(status),
        statusBucket: diagnosticsStatusBucket(status),
        ms: Math.round(ms * 1000) / 1000,
      };
    }).filter(Boolean).sort((left, right) =>
      right.ms - left.ms || left.key.localeCompare(right.key));
  }

  function diagnosticsSnapshot() {
    const rows = diagnosticsRows();
    const totalMs = Math.round(rows.reduce((sum, row) => sum + row.ms, 0) * 1000) / 1000;
    const maxMs = rows.length ? Math.max(...rows.map((row) => row.ms)) : 0;
    const statusCounts = { done: 0, error: 0, skipped: 0, other: 0 };
    rows.forEach((row) => { statusCounts[row.statusBucket] += 1; });
    const slowest = rows.filter((row) => row.ms === maxMs).map((row) => row.checkbox);
    const data = state.diagnostics || {};
    const jobId = String(data.jobId || state.jobId || "");
    const features = rows.map((row) => ({
      checkbox: row.checkbox,
      title: row.title,
      status: row.status,
      ms: row.ms,
    }));
    return {
      rows,
      totalMs,
      maxMs,
      statusCounts,
      slowest,
      jobId,
      jobName: diagnosticsJobName(jobId),
      features,
    };
  }

  function diagnosticsButtons() {
    return ["#diagnostics-copy", "#diagnostics-json", "#diagnostics-csv"]
      .map((selector) => $(selector)).filter(Boolean);
  }

  function diagnosticsFileBase() {
    const data = state.diagnostics || {};
    const raw = String(data.jobId || state.jobId || "").trim();
    const safe = raw.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
    return `fnet-diagnostics-${safe || exportFileTag(raw)}`;
  }

  // Stable export schema for diagnostics JSON/CSV:
  //   JSON: { job_id, job_name, generated_at, total_ms, feature_count,
  //           status_counts: { done, error, skipped, other },
  //           slowest: [checkbox, ...],  // ties included
  //           features: [{ checkbox, title, status, ms }, ...] }
  //   CSV:  header checkbox,title,status,ms (RFC4180, CRLF), rows sorted by ms desc.
  function buildDiagnosticsJson() {
    const snapshot = diagnosticsSnapshot();
    if (!snapshot.rows.length) return "";
    const payload = {
      job_id: snapshot.jobId,
      job_name: snapshot.jobName,
      generated_at: new Date().toISOString(),
      total_ms: snapshot.totalMs,
      feature_count: snapshot.features.length,
      status_counts: snapshot.statusCounts,
      slowest: snapshot.slowest,
      features: snapshot.features,
    };
    return JSON.stringify(payload, null, 2) + "\n";
  }

  const DIAGNOSTICS_CSV_COLUMNS = ["checkbox", "title", "status", "ms"];

  function buildDiagnosticsCsv() {
    const snapshot = diagnosticsSnapshot();
    if (!snapshot.rows.length) return "";
    const rows = [DIAGNOSTICS_CSV_COLUMNS];
    snapshot.features.forEach((item) => {
      rows.push([item.checkbox, item.title, item.status, item.ms]);
    });
    return rows.map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
  }

  function diagnosticsSummaryText() {
    const snapshot = diagnosticsSnapshot();
    if (!snapshot.rows.length) return "";
    const unit = t("diagnostics_ms_unit");
    const counts = snapshot.statusCounts;
    const statusLine = [
      `${t("diagnostics_status_done")} ${counts.done}`,
      `${t("diagnostics_status_error")} ${counts.error}`,
      `${t("diagnostics_status_skipped")} ${counts.skipped}`,
      `${t("diagnostics_status_other")} ${counts.other}`,
    ].join(" · ");
    const lines = [
      t("diagnostics_title"),
      `${t("diagnostics_copy_job_id")}: ${snapshot.jobId || "-"}`,
      `${t("diagnostics_copy_job_name")}: ${snapshot.jobName || "-"}`,
      `${t("diagnostics_copy_total")}: ${diagnosticsDuration(snapshot.totalMs)} ${unit}`,
      `${t("diagnostics_copy_features")}: ${snapshot.rows.length}`,
      `${t("diagnostics_copy_status")}: ${statusLine}`,
      `${t("diagnostics_copy_breakdown")}:`,
    ];
    snapshot.rows.forEach((row) => {
      const slowest = row.ms === snapshot.maxMs;
      lines.push(`- ${row.title} [${row.checkbox}] ${statusLabel(row.status)} `
        + `${diagnosticsDuration(row.ms)} ${unit}`
        + (slowest ? ` [${t("diagnostics_slowest")}]` : ""));
    });
    return lines.join("\n");
  }

  async function diagnosticsCopyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (error) {}
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-1000px";
    area.style.left = "-1000px";
    area.style.opacity = "0";
    document.body.appendChild(area);
    const selection = typeof document.getSelection === "function"
      ? document.getSelection() : null;
    const previous = selection && selection.rangeCount > 0
      ? selection.getRangeAt(0) : null;
    area.focus();
    area.select();
    let ok = false;
    try {
      ok = typeof document.execCommand === "function" && document.execCommand("copy");
    } catch (error) {
      ok = false;
    }
    area.remove();
    if (previous && selection) {
      selection.removeAllRanges();
      selection.addRange(previous);
    }
    return ok;
  }

  async function runDiagnosticsAction(button, action) {
    if (button && button.disabled) return;
    if (!diagnosticsRows().length) {
      toast(t("diagnostics_empty"), "warn", 2400);
      return;
    }
    const restoreFocus = !!button && document.activeElement === button;
    state.diagnosticsBusy = true;
    diagnosticsButtons().forEach((item) => {
      item.disabled = true;
      item.setAttribute("aria-busy", "true");
    });
    try {
      await action();
    } catch (error) {
      const detail = (error && error.message) || String(error);
      toast(t("diagnostics_export_failed").replace("{error}", () => detail), "error", 7000);
    } finally {
      state.diagnosticsBusy = false;
      const hasRows = diagnosticsRows().length > 0;
      diagnosticsButtons().forEach((item) => {
        item.disabled = !hasRows;
        item.removeAttribute("aria-busy");
      });
      if (button && restoreFocus && !button.disabled
          && !button.closest(".hidden")
          && (document.activeElement === document.body || document.activeElement === null)) {
        button.focus({ preventScroll: true });
      }
    }
  }

  async function copyDiagnostics(button) {
    await runDiagnosticsAction(button, async () => {
      const text = diagnosticsSummaryText();
      if (!text) {
        toast(t("diagnostics_empty"), "warn", 2400);
        return;
      }
      const ok = await diagnosticsCopyText(text);
      if (ok) toast(t("diagnostics_copied"), "good", 1800);
      else toast(t("diagnostics_copy_failed"), "warn", 5000);
    });
  }

  async function downloadDiagnosticsJson(button) {
    await runDiagnosticsAction(button, async () => {
      const json = buildDiagnosticsJson();
      if (!json) {
        toast(t("diagnostics_empty"), "warn", 2400);
        return;
      }
      downloadText(`${diagnosticsFileBase()}.json`, json, "application/json;charset=utf-8");
      toast(t("diagnostics_json_downloaded"), "good", 1800);
    });
  }

  async function downloadDiagnosticsCsv(button) {
    await runDiagnosticsAction(button, async () => {
      const csv = buildDiagnosticsCsv();
      if (!csv) {
        toast(t("diagnostics_empty"), "warn", 2400);
        return;
      }
      downloadText(`${diagnosticsFileBase()}.csv`, csv, "text/csv;charset=utf-8");
      toast(t("diagnostics_csv_downloaded"), "good", 1800);
    });
  }

  function renderDiagnostics() {
    const panel = $("#run-diagnostics");
    if (!panel) return;
    const snapshot = diagnosticsSnapshot();
    const rows = snapshot.rows;
    const list = $("#diagnostics-list");
    const summary = $("#diagnostics-summary");
    const totalEl = $("#diagnostics-total");
    const statusEl = $("#diagnostics-status-summary");
    const actions = $("#diagnostics-actions");
    const buttons = diagnosticsButtons();
    if (!rows.length) {
      panel.classList.add("hidden");
      if (list) list.innerHTML = "";
      if (summary) summary.textContent = "";
      if (totalEl) totalEl.textContent = "";
      if (statusEl) statusEl.innerHTML = "";
      if (actions) actions.classList.add("hidden");
      buttons.forEach((button) => {
        button.disabled = true;
        button.removeAttribute("aria-busy");
      });
      return;
    }
    panel.classList.remove("hidden");
    const unit = t("diagnostics_ms_unit");
    const totalText = `${diagnosticsDuration(snapshot.totalMs)} ${unit}`;
    if (summary) {
      summary.textContent = t("diagnostics_summary")
        .replace("{count}", String(rows.length))
        .replace("{total}", totalText);
    }
    if (totalEl) {
      totalEl.textContent = t("diagnostics_total").replace("{total}", totalText);
    }
    if (statusEl) {
      statusEl.innerHTML = ["done", "error", "skipped", "other"].map((bucket) => {
        const label = t(DIAGNOSTICS_STATUS_KEYS[bucket]);
        return `<span class="diagnostics-stat ${bucket}" title="${esc(label)}">`
          + `<span class="diagnostics-stat-label">${esc(label)}</span> `
          + `<span class="diagnostics-stat-value">${snapshot.statusCounts[bucket]}</span></span>`;
      }).join("");
    }
    if (actions) actions.classList.remove("hidden");
    buttons.forEach((button) => {
      button.disabled = !!state.diagnosticsBusy;
    });
    if (!list) return;
    const max = snapshot.maxMs;
    list.innerHTML = rows.map((row) => {
      const status = row.status;
      const statusClass = row.statusClass;
      const pct = max > 0 && row.ms > 0
        ? Math.max(2, Math.round((row.ms / max) * 100)) : 0;
      const name = row.title;
      const slowest = row.ms === max;
      const slowestBadge = slowest
        ? `<span class="diagnostics-slowest" title="${esc(t("diagnostics_slowest_title"))}">${esc(t("diagnostics_slowest"))}</span>`
        : "";
      return `<div class="diagnostics-row${slowest ? " slowest" : ""}" role="listitem" data-checkbox="${esc(row.checkbox)}" data-status="${esc(status)}"${slowest ? " data-slowest=\"true\"" : ""}>
        <div class="diagnostics-row-head">
          <span class="diagnostics-name" title="${esc(name)}">${esc(name)}</span>
          <span class="diagnostics-meta">
            ${slowestBadge}
            <span class="diagnostics-status ${esc(statusClass)}">${esc(statusLabel(status))}</span>
            <span class="diagnostics-ms">${esc(diagnosticsDuration(row.ms))} ${esc(unit)}</span>
          </span>
        </div>
        <div class="diagnostics-bar-track" aria-hidden="true"><div class="diagnostics-bar-fill" style="width:${pct}%"></div></div>
      </div>`;
    }).join("");
  }

  function updateDiagnostics(job) {
    const timings = job && job.feature_timings && typeof job.feature_timings === "object"
      && !Array.isArray(job.feature_timings) ? job.feature_timings : {};
    state.diagnostics = {
      jobId: job && job.id ? String(job.id) : "",
      jobName: job && (job.pcap_name || job.pcap)
        ? String(job.pcap_name || job.pcap) : "",
      timings,
      statuses: job && job.feature_status && typeof job.feature_status === "object"
        && !Array.isArray(job.feature_status) ? job.feature_status : {},
      features: job && Array.isArray(job.features) ? job.features : [],
      titles: job && Array.isArray(job.feature_titles) ? job.feature_titles : [],
    };
    renderDiagnostics();
  }

  function updateJob(job, artifacts) {
    setProgress(job.progress);
    state.jobStatus = job.status || state.jobStatus;
    state.jobCurrent = job.current || "";
    const base = statusLabel(job.status);
    setText("#job-state", job.status === "running"
      ? (job.current
        ? `${base} · ${job.current}` : base)
      : job.status === "paused"
        ? `${base} · ${job.completed ? job.completed.length : 0}/${job.feature_titles?.length || ""}`
        : base);
    $("#job-state").className = `badge ${
      job.status === "done" ? "ok" : job.status === "running" ? "running" :
        job.status === "error" ? "bad" : ""}`;
    if (job.feature_titles) {
      state.jobMeta = {
        pcap: job.pcap, count: job.feature_titles.length, id: job.id,
      };
      updateFileMeta();
    }
    if (typeof job.findings_count === "number" && !state.findingsJob) {
      setText("#findings-count", String(job.findings_count));
    }
    if (artifacts && artifacts.length) renderArtifacts(job, artifacts);
    updateDiagnostics(job);
    updateStatusBar();
  }

  async function cancelJob() {
    if (!state.jobId) return;
    try {
      await api(`/api/jobs/${state.jobId}/cancel`, { method: "POST", body: {} });
      toast(msg("已发送取消请求", "Cancellation requested"), "warn");
    } catch (error) {
      toast(error.message, "error");
    }
  }

  /* ----------------------------------------------------------- artifacts */
  function renderArtifacts(job, artifacts) {
    state.artifacts = artifacts || [];
    setText("#artifact-count", String(state.artifacts.length));
    const box = $("#artifacts");
    if (!box) return;
    if (!state.artifacts.length) {
      box.innerHTML = emptyState(t("artifacts_empty_title"), t("artifacts_empty_hint"), "folder");
      setLinkDisabled($("#download-zip"), true);
      return;
    }
    box.innerHTML = "";
    state.artifacts.forEach((artifact) => {
      const row = document.createElement("div");
      row.className = "artifact";
      const url = `/api/download?job=${encodeURIComponent(job.id)}&path=${
        encodeURIComponent(artifact.name)}&token=${encodeURIComponent(TOKEN)}`;
      row.innerHTML = `<span class="artifact-icon" aria-hidden="true">${icon("file")}</span>
        <span class="name">${esc(artifact.name)}</span>
        <span class="size">${fmtSize(artifact.size)}</span>
        <a class="dl" href="${url}" download>${icon("download")}${esc(t("artifact_download"))}</a>`;
      box.appendChild(row);
    });
    const zip = $("#download-zip");
    zip.href = `/api/download?job=${encodeURIComponent(job.id)}&token=${encodeURIComponent(TOKEN)}`;
    setLinkDisabled(zip, false);
  }

  /* ------------------------------------------------------------ findings */
  const LEVEL_NAMES = {
    zh: { debug: "调试", info: "信息", good: "成功", warn: "警告", error: "错误" },
    en: { debug: "Debug", info: "Info", good: "Success", warn: "Warning", error: "Error" },
  };

  function levelName(level) {
    const dict = LEVEL_NAMES[state.language] || LEVEL_NAMES.zh;
    return dict[level] || LEVEL_NAMES.zh[level] || level || "";
  }

  function knownLevel(level) {
    return (LEVEL_NAMES.zh[level] || LEVEL_NAMES.en[level]) ? level : "info";
  }

  // 默认排序：时间倒序（capture 优先于 wall-clock time），相同时间按 seq 倒序。
  const FINDINGS_DEFAULT_SORT = { key: "time", dir: -1 };
  const FINDING_COLUMNS = [
    ["kind", "col_kind"], ["level", "col_level"], ["frame", "col_frame"],
    ["time", "col_time"], ["feature", "col_feature"], ["summary", "col_summary"],
    ["detail", "col_detail"],
  ];
  const FINDING_COL_WIDTH = { kind: 132, level: 86, frame: 78, time: 106, feature: 150 };
  const FINDING_ROW_HEIGHT = 42;
  const FINDINGS_VIRTUAL_THRESHOLD = 120;

  let findingsSortCache = { source: null, key: null, dir: null, lang: null, items: null };
  let findingsFilterCache = {
    source: null, kind: null, level: null, annotation: null, query: null, lang: null, items: null,
  };
  let findingsScrollRaf = null;

  const ANNOTATION_STATUSES = ["confirmed", "false_positive", "starred"];
  const ANNOTATION_FILTERS = [
    ["all", "ann_all"], ["none", "ann_none"], ["confirmed", "ann_confirmed"],
    ["false_positive", "ann_false_positive"], ["starred", "ann_starred"],
  ];

  function findingAnnotationRecord(item) {
    const record = item && item.annotation;
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      return { status: "", note: "" };
    }
    return {
      status: String(record.status ?? "").trim().toLowerCase(),
      note: String(record.note ?? "").trim(),
    };
  }

  function findingAnnotationStatus(item) {
    const status = findingAnnotationRecord(item).status;
    return ANNOTATION_STATUSES.includes(status) ? status : "";
  }

  function findingAnnotationKind(item) {
    const { status, note } = findingAnnotationRecord(item);
    if (ANNOTATION_STATUSES.includes(status)) return status;
    if (status || note) return "note";
    return "";
  }

  function findingAnnotationBucket(item) {
    const kind = findingAnnotationKind(item);
    if (!kind) return "none";
    return kind === "note" ? "other" : kind;
  }

  function findingAnnotationCounts() {
    const counts = { all: state.findings.length, none: 0, confirmed: 0, false_positive: 0, starred: 0 };
    state.findings.forEach((item) => {
      const bucket = findingAnnotationBucket(item);
      if (Object.prototype.hasOwnProperty.call(counts, bucket)) counts[bucket] += 1;
    });
    return counts;
  }

  function renderFindingsAnnotationOptions() {
    const select = $("#findings-annotation");
    if (!select) return;
    const current = select.value || "all";
    const counts = findingAnnotationCounts();
    select.innerHTML = ANNOTATION_FILTERS.map(([value, key]) =>
      `<option value="${value}">${esc(t(key))} (${counts[value] ?? 0})</option>`).join("");
    select.value = ANNOTATION_FILTERS.some(([value]) => value === current) ? current : "all";
  }

  function findingAnnotationBadge(item) {
    const kind = findingAnnotationKind(item);
    if (!kind) return "";
    const record = findingAnnotationRecord(item);
    const status = findingAnnotationStatus(item);
    const label = status ? t(`ann_${status}`)
      : record.status ? clip(record.status, 24) : t("ann_note");
    const titleParts = [];
    if (status) titleParts.push(t(`ann_${status}`));
    else if (record.status) titleParts.push(record.status);
    else titleParts.push(t("ann_note"));
    if (record.note) titleParts.push(`${t("ann_note")}: ${clip(record.note, 160)}`);
    const iconName = status === "confirmed" ? "check"
      : status === "false_positive" ? "close"
        : status === "starred" ? "star" : "note";
    return `<span class="finding-ann ${esc(kind)}" title="${esc(titleParts.join(" · "))}">`
      + `${icon(iconName)}<span>${esc(label)}</span></span>`;
  }

  function findingValue(item, key) {
    if (key === "kind") return kindLabel(item.kind) || "";
    if (key === "level") return levelName(item.level);
    if (key === "feature") return featureTitle(item);
    return String(item[key] ?? "");
  }

  function findingTime(item) {
    return String(item.capture || item.time || "");
  }

  function findingMatches(item, criteria) {
    if (criteria.kind !== "all" && item.kind !== criteria.kind) return false;
    if (criteria.level !== "all" && item.level !== criteria.level) return false;
    if (criteria.annotation && criteria.annotation !== "all"
        && findingAnnotationBucket(item) !== criteria.annotation) return false;
    if (!criteria.query) return true;
    return FINDING_COLUMNS.some(([key]) =>
      findingValue(item, key).toLowerCase().includes(criteria.query))
      || String(LEVEL_NAMES.zh[item.level] || "").toLowerCase().includes(criteria.query)
      || String(LEVEL_NAMES.en[item.level] || "").toLowerCase().includes(criteria.query);
  }

  function sortedFindings() {
    const { key, dir } = state.findingsSort || FINDINGS_DEFAULT_SORT;
    const cache = findingsSortCache;
    if (cache.source === state.findings && cache.key === key
        && cache.dir === dir && cache.lang === state.language && cache.items) {
      return cache.items;
    }
    const items = [...state.findings].sort((left, right) => {
      if (key === "time") {
        // 时间列按显示时间字符串比较（%H:%M:%S / 抓包时间戳都可用字典序），
        // 相同时间回退到 seq，保持发现顺序稳定。
        const a = findingTime(left);
        const b = findingTime(right);
        if (a !== b) return (a < b ? -1 : a > b ? 1 : 0) * dir;
        return ((Number(left.seq) || 0) - (Number(right.seq) || 0)) * dir;
      }
      if (key === "seq" || key === "frame") {
        return ((Number(left[key]) || 0) - (Number(right[key]) || 0)) * dir;
      }
      const a = findingValue(left, key).toLowerCase();
      const b = findingValue(right, key).toLowerCase();
      return (a < b ? -1 : a > b ? 1 : 0) * dir;
    });
    findingsSortCache = { source: state.findings, key, dir, lang: state.language, items };
    return items;
  }

  function filteredFindings(sorted) {
    const kind = val("findings-kind") || "all";
    const level = val("findings-level") || "all";
    const annotation = val("findings-annotation") || "all";
    const query = val("findings-search").toLowerCase();
    const cache = findingsFilterCache;
    if (cache.source === sorted && cache.kind === kind
        && cache.level === level && cache.annotation === annotation
        && cache.query === query
        && cache.lang === state.language && cache.items) {
      return cache.items;
    }
    const criteria = { kind, level, annotation, query };
    const items = sorted.filter((item) => findingMatches(item, criteria));
    findingsFilterCache = {
      source: sorted, kind, level, annotation, query, lang: state.language, items,
    };
    return items;
  }

  function clip(text, limit = 140) {
    const value = String(text ?? "").replace(/\s+/g, " ").trim();
    return value.length > limit ? `${value.slice(0, limit)}…` : value;
  }

  function visibleFindingColumns() {
    return FINDING_COLUMNS.filter(([key]) => !state.findingsHidden.has(key));
  }

  function findingCellTitle(item, key) {
    if (key === "frame") return item.frame ? `#${item.frame}` : "";
    if (key === "time") return findingTime(item) || "-";
    if (key === "level") return levelName(item.level);
    if (key === "summary") return clip(item.summary, 400);
    if (key === "detail") return clip(item.detail, 500);
    return clip(findingValue(item, key), 160);
  }

  function findingCell(item, key) {
    if (key === "frame") {
      const frame = Number(item.frame) || 0;
      return frame
        ? `<button type="button" class="frame-link" data-frame="${frame}" title="${esc(t("view_packet").replace("{frame}", String(frame)))}">${esc(frame)}</button>`
        : "";
    }
    if (key === "time") {
      const when = findingTime(item);
      return `<span class="mono">${esc(when || "-")}</span>`;
    }
    if (key === "level") {
      const level = knownLevel(item.level);
      return `<span class="finding-level ${level}">${esc(levelName(level))}</span>`;
    }
    if (key === "summary") {
      const badge = findingAnnotationBadge(item);
      const summary = `<span class="finding-summary">${highlightFlags(esc(clip(item.summary, 180)))}</span>`;
      return badge ? `<div class="finding-summary-cell">${badge}${summary}</div>` : summary;
    }
    if (key === "detail") {
      return `<span class="mono muted finding-detail">${esc(clip(item.detail, 160))}</span>`;
    }
    if (key === "kind") {
      return `<span class="finding-kind">${esc(clip(findingValue(item, key), 80))}</span>`;
    }
    return esc(clip(findingValue(item, key), 80));
  }

  function findingRowHtml(item, columns) {
    const level = knownLevel(item.level);
    const seq = String(item.seq);
    const selected = state.findingsSelected.has(seq);
    const cells = columns.map(([key]) => {
      const classes = [];
      if (key === "frame" || key === "time") classes.push("mono");
      const title = findingCellTitle(item, key);
      return `<td${classes.length ? ` class="${classes.join(" ")}"` : ""}${title ? ` title="${esc(title)}"` : ""}>${findingCell(item, key)}</td>`;
    }).join("");
    const annotationKind = findingAnnotationKind(item);
    return `<tr data-seq="${esc(seq)}" data-ann="${esc(annotationKind)}" tabindex="0" class="lvl-${level}${selected ? " selected" : ""}">
      <td class="select-cell"><input type="checkbox" class="finding-select" data-seq="${esc(seq)}"
        ${selected ? "checked" : ""} aria-label="${esc(t("select_finding").replace("{seq}", seq))}"></td>
      ${cells}</tr>`;
  }

  function pageSlice(items) {
    const size = Math.max(1, Number(state.findingsPageSize) || 100);
    const pages = Math.max(1, Math.ceil(items.length / size));
    state.findingsPage = Math.min(Math.max(1, state.findingsPage), pages);
    const start = (state.findingsPage - 1) * size;
    return { items: items.slice(start, start + size), pages, start, size };
  }

  function renderFindingsColumns() {
    const panel = $("#findings-columns");
    if (!panel) return;
    panel.innerHTML = FINDING_COLUMNS.map(([key, labelKey]) => `
      <label class="inline"><input type="checkbox" data-column="${esc(key)}"
        ${state.findingsHidden.has(key) ? "" : "checked"}> ${esc(t(labelKey))}</label>`).join("");
  }

  function renderFindingsPager(page) {
    const box = $("#findings-pager");
    if (!box) return;
    if (!state.findingsVisible.length) { box.innerHTML = ""; return; }
    const info = t("pager_info")
      .replace("{page}", String(state.findingsPage))
      .replace("{pages}", String(page.pages))
      .replace("{count}", String(page.items.length));
    box.innerHTML = `
      <button class="ghost small" type="button" data-page="1" data-pager-action="first" ${page.pages <= 1 || state.findingsPage === 1 ? "disabled" : ""}>${icon("chevronsLeft")}${esc(t("pager_first"))}</button>
      <button class="ghost small" type="button" data-page="${state.findingsPage - 1}" data-pager-action="prev" ${state.findingsPage <= 1 ? "disabled" : ""}>${icon("chevronLeft")}${esc(t("pager_prev"))}</button>
      <span class="muted small pager-info">${esc(info)}</span>
      <button class="ghost small" type="button" data-page="${state.findingsPage + 1}" data-pager-action="next" ${state.findingsPage >= page.pages ? "disabled" : ""}>${esc(t("pager_next"))}${icon("chevronRight")}</button>
      <button class="ghost small" type="button" data-page="${page.pages}" data-pager-action="last" ${state.findingsPage >= page.pages ? "disabled" : ""}>${esc(t("pager_last"))}${icon("chevronsRight")}</button>`;
  }

  function resetFindingsScroll() {
    const box = $("#findings");
    if (box) box.scrollTop = 0;
  }

  function restorePagerFocus(action) {
    const pager = $("#findings-pager");
    const target = pager && ((action &&
      pager.querySelector(`button[data-pager-action="${action}"]:not([disabled])`))
      || pager.querySelector("button[data-pager-action]:not([disabled])"));
    if (target) {
      target.focus({ preventScroll: true });
      return;
    }
    const box = $("#findings");
    if (box) box.focus({ preventScroll: true });
  }

  function captureFindingsFocus() {
    const active = document.activeElement;
    if (!active || !active.closest) return null;
    if (active.closest("#findings-columns")) {
      return active.dataset && active.dataset.column
        ? { column: active.dataset.column } : null;
    }
    if (!active.closest("#findings")) return null;
    const header = active.closest("th[data-sort]");
    if (header) return { sort: header.dataset.sort };
    const row = active.closest("tr[data-seq]");
    if (row) {
      const kind = active.classList.contains("finding-select") ? "select"
        : active.classList.contains("frame-link") ? "frame" : "row";
      return { seq: row.dataset.seq, kind };
    }
    return { container: true };
  }

  function restoreFindingsFocus(focus) {
    if (!focus) return;
    if (focus.column) {
      const box = document.querySelector(
        `#findings-columns input[data-column="${focus.column}"]`);
      if (box) box.focus({ preventScroll: true });
      return;
    }
    const box = $("#findings");
    if (!box) return;
    if (focus.sort) {
      const header = box.querySelector(`th[data-sort="${focus.sort}"]`);
      if (header) {
        header.focus({ preventScroll: true });
        return;
      }
    }
    if (focus.seq) {
      const row = Array.from(box.querySelectorAll("tr[data-seq]"))
        .find((node) => node.dataset.seq === focus.seq);
      if (row) {
        const target = focus.kind === "select"
          ? row.querySelector(".finding-select")
          : focus.kind === "frame" ? row.querySelector(".frame-link") : row;
        if (target) {
          target.focus({ preventScroll: true });
          return;
        }
      }
    }
    if (focus.container || document.activeElement === document.body) {
      box.focus({ preventScroll: true });
    }
  }

  function syncPageSelectionState() {
    const box = $("#findings-select-page");
    if (!box) return;
    const page = pageSlice(state.findingsVisible);
    const selectedOnPage = page.items.filter((item) =>
      state.findingsSelected.has(String(item.seq))).length;
    box.checked = page.items.length > 0 && selectedOnPage === page.items.length;
    box.indeterminate = selectedOnPage > 0 && selectedOnPage < page.items.length;
  }

  function updateFindingsVisibleText() {
    const base = state.findingsVisibleText || "";
    const count = state.findingsSelected.size;
    const suffix = count ? ` · ${msg(`已选 ${count} 条`, `${count} selected`)}` : "";
    if (base) setText("#findings-visible", base + suffix);
    else setText("#findings-visible", count ? suffix.replace(/^ · /, "") : "");
  }

  function updateSelectionIndicators() {
    syncPageSelectionState();
    updateFindingsVisibleText();
    const copySel = $("#findings-copy-selected");
    if (copySel) copySel.disabled = state.findingsSelected.size === 0;
    updateBatchAnnotationControls();
  }

  function applySelectionToRenderedRows() {
    $$("#findings tbody tr[data-seq]").forEach((row) => {
      const selected = state.findingsSelected.has(row.dataset.seq);
      row.classList.toggle("selected", selected);
      const box = row.querySelector(".finding-select");
      if (box) box.checked = selected;
    });
  }

  // Rows beyond ~120 per page are virtualised: only the visible window (plus
  // overscan) lives in the DOM, with spacer rows preserving the scroll height.
  function renderVirtualRows(force = false, forcedScrollTop = null) {
    const v = state.findingsVirtual;
    if (!v) return;
    const headerHeight = 38;
    const rawScroll = forcedScrollTop == null ? v.box.scrollTop : forcedScrollTop;
    const scrollTop = Math.max(0, rawScroll - headerHeight);
    const viewHeight = v.box.clientHeight || 600;
    const first = Math.max(0, Math.floor(scrollTop / FINDING_ROW_HEIGHT) - 6);
    const last = Math.min(v.count,
      Math.ceil((scrollTop + viewHeight) / FINDING_ROW_HEIGHT) + 6);
    if (!force && first === v.range[0] && last === v.range[1]) return;
    v.range = [first, last];
    const active = document.activeElement;
    const activeRow = active && active.closest
      ? active.closest("#findings tr[data-seq]") : null;
    const activeSeq = activeRow ? activeRow.dataset.seq : null;
    const activeKind = active && active.classList
      ? (active.classList.contains("finding-select") ? "select"
        : active.classList.contains("frame-link") ? "frame" : "row")
      : null;
    const rows = [];
    if (first > 0) {
      rows.push(`<tr class="v-spacer" aria-hidden="true"><td colspan="${v.columns.length + 1}" style="height:${first * FINDING_ROW_HEIGHT}px"></td></tr>`);
    }
    for (let index = first; index < last; index += 1) {
      rows.push(findingRowHtml(v.items[index], v.columns));
    }
    if (last < v.count) {
      rows.push(`<tr class="v-spacer" aria-hidden="true"><td colspan="${v.columns.length + 1}" style="height:${(v.count - last) * FINDING_ROW_HEIGHT}px"></td></tr>`);
    }
    v.tbody.innerHTML = rows.join("");
    if (activeSeq && activeKind) {
      const row = Array.from(v.tbody.querySelectorAll("tr[data-seq]"))
        .find((node) => node.dataset.seq === activeSeq);
      if (row) {
        const target = activeKind === "select"
          ? row.querySelector(".finding-select")
          : activeKind === "frame" ? row.querySelector(".frame-link") : row;
        if (target) target.focus({ preventScroll: true });
      }
    }
  }

  function renderFindings() {
    const box = $("#findings");
    if (!box) return;
    const focus = captureFindingsFocus();
    renderFlagBar();
    renderFindingsAnnotationOptions();
    const sorted = sortedFindings();
    state.findingsVisible = filteredFindings(sorted);
    const total = state.findings.length;
    const page = pageSlice(state.findingsVisible);
    const english = state.language === "en";
    state.findingsVisibleText = state.findingsTruncated
      ? (english
        ? `${state.findingsVisible.length} / ${total} matched (truncated, export CSV for all)`
        : `匹配 ${state.findingsVisible.length} / ${total} 条（已截断，可导出 CSV 查看全部）`)
      : (total
        ? (english
          ? `${state.findingsVisible.length} / ${total} matched · ${page.items.length} on page`
          : `匹配 ${state.findingsVisible.length} / ${total} 条 · 本页 ${page.items.length} 条`)
        : "");
    let summary = "";
    if (state.findingsDerived) {
      summary = english
        ? "(legacy job: inferred from logs)" : "（旧任务：结果由日志推断）";
    } else if (total) {
      summary = Object.entries(state.findings.reduce((acc, item) => {
        acc[item.kind] = (acc[item.kind] || 0) + 1;
        return acc;
      }, {})).map(([key, count]) => `${kindLabel(key)}×${count}`).join(" · ");
    }
    setText("#findings-summary", summary);
    renderFindingsColumns();
    const previousScrollTop = box.scrollTop;
    state.findingsVirtual = null;
    if (!total) {
      box.innerHTML = state.jobId
        ? emptyState(t("findings_empty_job_title"), t("findings_empty_job_hint"), "inbox")
        : emptyState(t("findings_empty_title"), t("findings_empty_hint"), "inbox");
      renderFindingsPager(page);
      updateSelectionIndicators();
      restoreFindingsFocus(focus);
      return;
    }
    if (!state.findingsVisible.length) {
      box.innerHTML = emptyState(t("findings_no_match_title"), t("findings_no_match_hint"), "search");
      renderFindingsPager(page);
      updateSelectionIndicators();
      restoreFindingsFocus(focus);
      return;
    }
    const sort = state.findingsSort || FINDINGS_DEFAULT_SORT;
    const columns = visibleFindingColumns();
    const pageSelected = page.items.length > 0
      && page.items.every((item) => state.findingsSelected.has(String(item.seq)));
    const selectedOnPage = page.items.filter((item) =>
      state.findingsSelected.has(String(item.seq))).length;
    const head = columns.map(([key, labelKey]) => {
      const active = sort.key === key;
      const mark = active
        ? `<span class="sort-mark" aria-hidden="true">${sort.dir > 0 ? "▲" : "▼"}</span>` : "";
      const ariaSort = active ? (sort.dir > 0 ? "ascending" : "descending") : "none";
      return `<th scope="col" data-sort="${key}" tabindex="0" class="${active ? "sorted" : ""}"
        aria-sort="${ariaSort}" title="${esc(t("sort_hint"))}">${esc(t(labelKey))}${mark}</th>`;
    }).join("");
    const colgroup = `<colgroup><col style="width:40px">` + columns.map(([key]) =>
      FINDING_COL_WIDTH[key] ? `<col style="width:${FINDING_COL_WIDTH[key]}px">` : "<col>").join("") + `</colgroup>`;
    const allColumns = columns.length === FINDING_COLUMNS.length;
    const minWidth = allColumns ? 0 : Math.max(420,
      40 + columns.reduce((sum, [key]) => sum + (FINDING_COL_WIDTH[key] || 180), 0));
    const tableStyle = minWidth ? ` style="min-width:${minWidth}px"` : "";
    box.innerHTML = `<table class="findings-table"${tableStyle}>
      ${colgroup}
      <thead><tr><th scope="col" class="select-cell"><input type="checkbox" id="findings-select-page"
        ${pageSelected ? "checked" : ""} aria-label="${esc(t("select_page"))}"></th>${head}</tr></thead>
      <tbody></tbody></table>`;
    const tbody = box.querySelector("tbody");
    if (page.items.length > FINDINGS_VIRTUAL_THRESHOLD) {
      state.findingsVirtual = {
        items: page.items, columns, tbody, box,
        count: page.items.length, range: [-1, -1],
      };
      renderVirtualRows(true, previousScrollTop);
      box.scrollTop = previousScrollTop;
    } else {
      tbody.innerHTML = page.items.map((item) => findingRowHtml(item, columns)).join("");
      box.scrollTop = previousScrollTop;
    }
    const pageBox = $("#findings-select-page");
    if (pageBox) pageBox.indeterminate = selectedOnPage > 0 && selectedOnPage < page.items.length;
    renderFindingsPager(page);
    updateSelectionIndicators();
    restoreFindingsFocus(focus);
  }

  function highlightFlags(escaped) {
    return String(escaped).replace(/flag\{[^}\s]{1,200}\}/gi,
      (match) => `<mark>${match}</mark>`);
  }

  /* ------------------------------------------------------- flags & payload */
  // findings.make() 会把 extra 的值统一 str()，列表会变成 "['flag{a}']" 这种
  // Python repr；这里同时接受数组、`、`/`,` 分隔串和带引号的 repr。
  function parseFlagValue(value) {
    if (Array.isArray(value)) {
      return value.map((entry) => String(entry ?? "").trim()).filter(Boolean);
    }
    let text = String(value ?? "").trim();
    if (!text) return [];
    if (/^[\[(].*[\])]$/.test(text)) text = text.slice(1, -1);
    return text.split(/[、,，]/)
      .map((entry) => entry.trim().replace(/^['"]+|['"]+$/g, "").trim())
      .filter(Boolean);
  }

  function findingFlagList(item) {
    const out = [];
    const seen = new Set();
    const push = (flag) => {
      const text = String(flag ?? "").trim();
      if (!text || seen.has(text)) return;
      seen.add(text);
      out.push(text);
    };
    if (item && item.kind === "flag") push(item.summary);
    parseFlagValue(item && item.extra && item.extra.flags).forEach(push);
    return out;
  }

  // 汇总条：kind=flag 的 summary 优先，extra.flags 兜底；去重保序，
  // 有 seq 的 chip 可以打开对应结果，没有 seq 的只提供复制。
  function collectFindingFlags() {
    const seen = new Set();
    const out = [];
    const push = (flag, seq) => {
      const text = String(flag ?? "").trim();
      if (!text || seen.has(text)) return;
      seen.add(text);
      out.push({ flag: text, seq: seq == null ? "" : String(seq) });
    };
    const items = state.findings || [];
    // kind=flag 的条目优先，保证同名 flag 的 chip 仍能打开对应结果。
    items.forEach((item) => {
      if (item.kind !== "flag") return;
      const seq = item.seq == null ? "" : String(item.seq);
      push(item.summary, seq);
    });
    items.forEach((item) => {
      parseFlagValue(item.extra && item.extra.flags)
        .forEach((flag) => push(flag, ""));
    });
    return out;
  }

  async function copyFlagText(text) {
    try {
      await navigator.clipboard.writeText(String(text || ""));
      toast(t("flag_copied"), "good", 1600);
    } catch (error) {
      toast(t("flag_copy_failed"), "warn");
    }
  }

  function renderFlagBar() {
    const bar = $("#flag-bar");
    if (!bar) return;
    const flags = collectFindingFlags();
    if (!flags.length) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }
    bar.classList.remove("hidden");
    const title = t("flag_bar_title").replace("{count}", String(flags.length));
    const items = flags.map((entry) => {
      const chip = entry.seq
        ? `<button type="button" class="flag-chip" data-flag-seq="${esc(entry.seq)}"`
          + ` aria-label="${esc(msg("查看结果", "Open finding"))} ${esc(entry.flag)}">${esc(entry.flag)}</button>`
        : `<span class="flag-chip">${esc(entry.flag)}</span>`;
      return chip
        + `<button type="button" class="ghost small flag-copy"`
        + ` data-flag-copy="${esc(entry.flag)}" aria-label="${esc(msg("复制", "Copy"))} ${esc(entry.flag)}">`
        + `${esc(t("flag_copy"))}</button>`;
    }).join("");
    bar.innerHTML = `<div class="flag-bar-head">${esc(title)}</div>`
      + `<div class="flag-bar-items">${items}</div>`;
  }

  function flagBannerHtml(flags) {
    if (!flags || !flags.length) return "";
    const rows = flags.map((flag) => `
      <div class="flag-banner-row">
        <span class="flag-banner-title">${esc(t("flag_banner_label"))}</span>
        <code class="mono flag-banner-code">${highlightFlags(esc(flag))}</code>
        <button type="button" class="ghost small" data-flag-copy="${esc(flag)}">${esc(t("flag_copy"))}</button>
      </div>`).join("");
    return `<div class="flag-banner">${rows}</div>`;
  }

  const SMB_FIELD_ORDER = [
    "smb", "stream", "client", "server", "dialect", "session_id",
    "account", "user", "domain", "workstation", "auth", "hash", "mode",
    "share", "path", "name", "size", "md5", "artifact", "pipe",
    "encrypted", "share_flags", "transforms", "encrypted_bytes",
    "original_size", "algorithm", "nonce", "first_frame",
    "security_mode", "capabilities",
  ];

  function smbFieldLabel(key) {
    return t(`smb_field_${key}`, key);
  }

  function smbDetailHtml(item) {
    const extra = item.extra || {};
    const rows = [];
    SMB_FIELD_ORDER.forEach((key) => {
      if (extra[key] === undefined || extra[key] === null || extra[key] === "") return;
      rows.push([key, extra[key]]);
    });
    Object.entries(extra).forEach(([key, value]) => {
      if (key === "protocol" || SMB_FIELD_ORDER.includes(key)) return;
      if (value === undefined || value === null || value === "") return;
      rows.push([key, value]);
    });
    if (!rows.length) return "";
    const body = rows.map(([key, value]) => {
      const text = clip(String(value), 400);
      const display = key === "hash"
        ? `<code class="mono">${esc(text)}</code>`
        : esc(text);
      return `<tr><th>${esc(smbFieldLabel(key))}</th><td>${display}</td></tr>`;
    }).join("");
    const hint = extra.smb === "encrypted"
      ? `<p class="muted small">${esc(t("smb_encrypted_hint"))}</p>` : "";
    return `<h4>${esc(t("smb_detail_title"))}</h4>
      <table class="smb-detail">${body}</table>${hint}`;
  }

  function isSmbFinding(item) {
    return Boolean(item && item.extra && item.extra.protocol === "smb2");
  }

  /* ------------------------------------------------- encoded string probe */
  // 从 finding 自由文本里找出疑似 Base64 / Hex / URL 编码的串，供结果详情
  // 弹窗的“一键解码”使用。这里只做格式与可解码性判断，不发请求。
  const DECODE_PROBE_TEXT_LIMIT = 8192; // 超过 8KB 的文本只取第一个命中
  const DECODE_PROBE_MAX_HITS = 6;      // 弹窗里最多展示几组解码按钮
  const DECODE_PROBE_MIN_TOKEN = 6;     // 短于 6 字符不值得出一个按钮

  // 按字符集取“最大连续段”：天然排除两侧标点、中文括号等分隔符。
  // 不用 lookbehind（老 Safari 会在解析阶段直接抛错），用捕获组 + 前瞻。
  function decodeProbeRuns(source, charset, minLen) {
    const re = new RegExp(
      `(^|[^${charset}])([${charset}]{${minLen},})(?=[^${charset}]|$)`, "g");
    const out = [];
    let match;
    while ((match = re.exec(source)) !== null) {
      out.push(match[2]);
    }
    return out;
  }

  // Hex：≥16 位纯十六进制（charset 由 run 提取保证，这里补全量校验以供
  // Base64 分支复用）且长度为偶数；要求至少出现一个 a-f，
  // 否则一串手机号 / 快递单号也会被当成密文。
  function decodeProbeHexLooksValid(token) {
    return /^[0-9a-fA-F]+$/.test(token) && token.length % 2 === 0
      && /[a-fA-F]/.test(token);
  }

  // Base64（含 URL-safe 变体）：必须真的能解出文本才算命中。两条标准：
  // 1) 解码字节基本是合法 UTF-8（乱码表现为 U+FFFD，以此滤掉恰好落在
  //    Base64 字符集里的普通长单词）；
  // 2) 或 ≥85% 为可打印 ASCII（hexdump / 纯文本式二进制载荷）。
  function decodeProbeBase64LooksValid(token) {
    if (decodeProbeHexLooksValid(token)) return false; // 纯 hex 交给 Hex 分支
    const body = token.replace(/=+$/, "");
    if (body.length % 4 === 1) return false; // 去掉补位后长度不可能成立
    let raw = "";
    try {
      const normalized = body.replace(/-/g, "+").replace(/_/g, "/");
      raw = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
    } catch (error) {
      return false;
    }
    if (raw.length < 6) return false;
    try {
      const bytes = Uint8Array.from(raw, (ch) => ch.charCodeAt(0) & 0xff);
      let printable = 0;
      for (let i = 0; i < bytes.length; i += 1) {
        const b = bytes[i];
        if (b === 0x09 || b === 0x0a || b === 0x0d
          || (b >= 0x20 && b < 0x7f)) printable += 1;
      }
      if (printable / bytes.length >= 0.85) return true;
      const decoded = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      const bad = (decoded.match(/\uFFFD/g) || []).length;
      return decoded.length > 0 && bad / decoded.length <= 0.05;
    } catch (error) {
      return false;
    }
  }

  // 对一段文本扫描，返回去重后的 { kind, token } 命中。
  function decodeProbeScan(text) {
    const source = String(text || "");
    const hits = [];
    const seen = new Set();
    const consider = (kind, token) => {
      if (token.length < DECODE_PROBE_MIN_TOKEN || seen.has(token)) return;
      seen.add(token);
      hits.push({ kind, token });
    };
    // URL 编码：连续非空白片段里出现 ≥2 个 %xx（单个 %20 多半只是空格转义）。
    // 无 %xx 时直接跳过，避免对超长文本做昂贵的回溯匹配。
    if ((source.match(/%[0-9a-fA-F]{2}/g) || []).length >= 2) {
      (source.match(/(?:\S*%[0-9a-fA-F]{2}){2,}\S*/g) || [])
        .forEach((token) => consider("url", token));
    }
    // Hex：≥16 位且为偶数长度（判偶交由 validator）。
    decodeProbeRuns(source, "0-9a-fA-F", 16).forEach((token) => {
      if (decodeProbeHexLooksValid(token)) consider("hex", token);
    });
    // Base64（含 URL-safe）：≥16 字符且能解出可读文本。run 里可能有
    // "data=<base64>" 这类内嵌 '='，先按 '=' 切段再逐段尝试。
    decodeProbeRuns(source, "A-Za-z0-9+/=_-", 16).forEach((run) => {
      const parts = run.split(/=+/).filter((part) => part.length >= 16);
      const tokens = parts.length ? parts : [run];
      tokens.forEach((token) => {
        if (decodeProbeBase64LooksValid(token)) consider("base64", token);
      });
    });
    return hits;
  }

  function decodeKindLabel(kind) {
    const labels = state.language === "en"
      ? { base64: "Base64", hex: "Hex", url: "URL-encoded" }
      : { base64: "Base64", hex: "Hex", url: "URL 编码" };
    return labels[kind] || kind;
  }

  // 汇总一条 finding 的疑似编码串：只扫字符串类型的 summary/detail/extra
  // （数组值逐项看），非字符串值一律跳过；任一文本超过 8KB 时只取第一个命中。
  function findEncodedStrings(item) {
    const texts = [];
    if (item && typeof item === "object") {
      [item.summary, item.detail].forEach((value) => {
        if (typeof value === "string" && value) texts.push(value);
      });
      const extra = item.extra;
      if (extra && typeof extra === "object" && !Array.isArray(extra)) {
        Object.values(extra).forEach((value) => {
          if (typeof value === "string" && value) texts.push(value);
          else if (Array.isArray(value)) {
            value.forEach((entry) => {
              if (typeof entry === "string" && entry) texts.push(entry);
            });
          }
        });
      }
    }
    let overLimit = false;
    const hits = [];
    texts.forEach((text) => {
      if (text.length > DECODE_PROBE_TEXT_LIMIT) overLimit = true;
      decodeProbeScan(text).forEach((hit) => {
        if (!hits.some((entry) => entry.token === hit.token)) hits.push(hit);
      });
    });
    return overLimit ? hits.slice(0, 1) : hits.slice(0, DECODE_PROBE_MAX_HITS);
  }

  // 序号圈号 ①②③…超过 20 个回退成 "1."（正常最多 DECODE_PROBE_MAX_HITS 组）。
  function decodeHitMark(index) {
    return index < 20 ? String.fromCharCode(0x2460 + index) : `${index + 1}.`;
  }

  /* ------------------------------------------- finding decode（一键解码） */
  // 结果详情弹窗里的编码串动作面板；命中列表在 showFinding 打开弹窗前写入。
  let findingDecodeHits = [];
  const findingDecodeResults = new Map();

  function decodePanelHtml(hits) {
    const groups = hits.map((hit, index) => `
      <div class="decode-group">
        <div class="decode-group-head">
          <span class="decode-group-title">${esc(decodeHitMark(index))}
            ${esc(decodeKindLabel(hit.kind))} · ${hit.token.length}
            ${esc(t("decode_chars"))}</span>
          <button type="button" class="ghost small" data-decode-action="run"
            data-decode-index="${index}">${esc(t("decode_run"))}</button>
        </div>
        <pre class="decode-token">${esc(clip(hit.token, 300))}</pre>
        <div class="decode-result-area" data-decode-result="${index}"></div>
      </div>`).join("");
    return `<div class="decode-panel">
      <div class="decode-panel-head">
        <h4>${esc(t("decode_panel_title"))}${esc(msg(`（${hits.length}）`, ` (${hits.length})`))}</h4>
        <button type="button" class="ghost small" data-decode-action="cyberchef">
          ${esc(t("decode_cyberchef"))}</button>
      </div>
      ${groups}
    </div>`;
  }

  // /api/decode 返回 {ok, candidates:[{label,value}], flags}；“原始文本
  // （未识别编码）”是服务端识别失败时的兜底项，按失败处理。
  const DECODE_FALLBACK_LABEL = "原始文本（未识别编码）";

  async function runFindingDecode(index) {
    const hit = findingDecodeHits[index];
    let area = $(`[data-decode-result="${index}"]`);
    if (!hit || !area) return;
    area.innerHTML = `<div class="muted small">${esc(t("decode_running"))}</div>`;
    let data = null;
    try {
      data = await api("/api/decode", { method: "POST", body: { text: hit.token } });
    } catch (error) {
      if (findingDecodeHits[index] !== hit) return;
      area = $(`[data-decode-result="${index}"]`);
      if (!area) return;
      area.innerHTML = `<div class="decode-error">${esc(t("decode_failed"))}${esc(msg("：", ": "))}`
        + `${esc(clip(String(error.message || error), 200))}</div>`;
      return;
    }
    if (findingDecodeHits[index] !== hit) return;
    area = $(`[data-decode-result="${index}"]`);
    if (!area) return;
    if (!data || data.ok === false) {
      area.innerHTML = `<div class="decode-error">${esc(t("decode_failed"))}${esc(msg("：", ": "))}`
        + `${esc(clip(String((data && data.error) || ""), 200))}</div>`;
      return;
    }
    const candidates = (Array.isArray(data.candidates)) ? data.candidates : [];
    const real = candidates.filter((item) => item && item.value
      && item.label !== DECODE_FALLBACK_LABEL);
    if (!real.length) {
      area.innerHTML = `<div class="decode-error">${esc(t("decode_no_result"))}</div>`;
      return;
    }
    findingDecodeResults.set(index,
      real.map((item) => `[${item.label}]\n${item.value}`).join("\n\n"));
    area.innerHTML = `<div class="decode-result">`
      + real.map((item) => `
        <div class="decode-item">
          <div class="decode-label">${esc(item.label)}</div>
          <div class="decode-value">${highlightFlags(esc(String(item.value)))}</div>
        </div>`).join("")
      + `</div>
      <button type="button" class="ghost small" data-decode-action="copy"
        data-decode-index="${index}">${esc(t("decode_copy"))}</button>`;
  }

  async function copyFindingDecode(index) {
    const text = findingDecodeResults.get(index) || "";
    try {
      await navigator.clipboard.writeText(text);
      toast(t("decode_copied"), "good", 1600);
    } catch (error) {
      toast(t("decode_copy_failed"), "warn");
    }
  }

  // CyberChef 是整页跳转（plugin_run 通道），无法携带载荷；行为与工具菜单一致。
  async function openCyberChef() {
    try {
      await api("/api/action", {
        method: "POST",
        body: { action: "plugin_run", key: "cyberchef", target: state.pcap || "" },
      });
      toast(t("decode_cyberchef_opened"), "good", 1800);
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  async function handleDecodeAction(button) {
    const action = button.dataset.decodeAction;
    if (action === "cyberchef") return openCyberChef();
    const index = Number(button.dataset.decodeIndex) || 0;
    if (action === "copy") return copyFindingDecode(index);
    if (action === "run") return runFindingDecode(index);
  }

  /* ---------------------------------------- finding payload（载荷 / 破解） */
  // 隧道类 finding 的 extra 带 artifact/bin（载荷文件）与 payload_preview
  // （重组后的原始文本）。载荷面板内联在详情弹窗里，破解走
  // POST /api/payload/crack，命中后服务端把明文写回任务目录。
  let findingPayloadPlain = "";

  function payloadArtifactName(item) {
    const extra = (item && item.extra) || {};
    const name = String(extra.artifact || extra.bin || "").trim();
    if (!name) return "";
    const encrypted = String(extra.encrypted ?? "").trim().toLowerCase();
    if (!/\.bin$/i.test(name) && encrypted !== "true") return "";
    return name;
  }

  function payloadOptions(pairs) {
    return pairs.map(([value, label]) =>
      `<option value="${esc(value)}">${esc(label)}</option>`).join("");
  }

  function payloadPanelHtml(item) {
    const name = payloadArtifactName(item);
    if (!name) return "";
    const preview = String((item.extra && item.extra.payload_preview) || "");
    const previewHtml = preview
      ? `<pre class="payload-preview">${esc(preview)}</pre>
        <button type="button" class="ghost small" data-payload-action="copy-preview">${esc(t("payload_copy"))}</button>`
      : `<div class="payload-empty">${esc(t("payload_preview_empty"))}</div>`;
    const ciphers = payloadOptions([
      ["", t("payload_auto")],
      ["aes-128-cbc", "aes-128-cbc"], ["aes-128-ctr", "aes-128-ctr"],
      ["aes-128-ecb", "aes-128-ecb"], ["aes-256-cbc", "aes-256-cbc"],
      ["aes-256-ctr", "aes-256-ctr"], ["aes-256-ecb", "aes-256-ecb"],
    ]);
    const digests = payloadOptions([
      ["", t("payload_auto")], ["md5", "md5"], ["sha256", "sha256"],
    ]);
    const salts = payloadOptions([
      ["auto", t("payload_salted_auto")],
      ["true", t("payload_salted_yes")],
      ["false", t("payload_salted_no")],
    ]);
    return `<div class="payload-panel" data-payload-artifact="${esc(name)}">
      <div class="payload-head">
        <h4>${esc(t("payload_title"))} <code class="mono">${esc(name)}</code></h4>
        <div class="payload-actions">
          <button type="button" class="ghost small" data-payload-action="download">${esc(t("payload_download"))}</button>
          <button type="button" class="ghost small" data-payload-action="toggle">${esc(t("payload_crack"))}</button>
        </div>
      </div>
      <div class="payload-preview-block">
        <div class="payload-preview-title">${esc(t("payload_preview_title"))}</div>
        ${previewHtml}
      </div>
      <div class="payload-crack-form hidden">
        <div class="field full">
          <label for="payload-password">${esc(t("payload_password"))}</label>
          <input id="payload-password" type="text" spellcheck="false"
            placeholder="${esc(t("payload_password_ph"))}">
        </div>
        <div class="field full">
          <label for="payload-passwords">${esc(t("payload_passwords"))}</label>
          <textarea id="payload-passwords" rows="3" spellcheck="false"
            placeholder="${esc(t("payload_passwords_ph"))}"></textarea>
        </div>
        <div class="field">
          <label for="payload-cipher">${esc(t("payload_cipher"))}</label>
          <select id="payload-cipher">${ciphers}</select>
        </div>
        <div class="field">
          <label for="payload-digest">${esc(t("payload_digest"))}</label>
          <select id="payload-digest">${digests}</select>
        </div>
        <div class="field">
          <label for="payload-salted">${esc(t("payload_salted"))}</label>
          <select id="payload-salted">${salts}</select>
        </div>
        <div class="field">
          <label class="inline"><input id="payload-base64" type="checkbox">
            ${esc(t("payload_base64"))}</label>
        </div>
        <div class="field full payload-run-row">
          <button type="button" class="ghost small" data-payload-action="run">${esc(t("payload_run"))}</button>
        </div>
      </div>
      <div id="payload-result" class="payload-result hidden"></div>
    </div>`;
  }

  function downloadJobFile(name) {
    const job = state.findingsJob || state.jobId || "";
    if (!job || !name) {
      toast(t("payload_need_job"), "warn");
      return;
    }
    const url = `/api/download?job=${encodeURIComponent(job)}`
      + `&path=${encodeURIComponent(name)}&token=${encodeURIComponent(TOKEN)}`;
    window.open(url, "_blank", "noopener");
  }

  async function copyPayloadText(text, okKey) {
    try {
      await navigator.clipboard.writeText(String(text || ""));
      toast(t(okKey), "good", 1600);
    } catch (error) {
      toast(t("flag_copy_failed"), "warn");
    }
  }

  function renderPayloadResult(box, data) {
    if (!box) return;
    const flags = parseFlagValue(data && data.flags);
    if (data && data.hit) {
      const preview = String(data.preview || "");
      findingPayloadPlain = preview;
      const saved = String(data.saved || "");
      const password = String(data.password || "");
      const chips = flags.map((flag) =>
        `<span class="flag-chip">${highlightFlags(esc(flag))}</span>`).join(" ");
      box.innerHTML = `<div class="payload-result-ok">
        <div class="payload-result-head">${esc(t("payload_hit"))} ·
          <code class="mono">${esc(data.cipher || "?")} / ${esc(data.digest || "?")}</code></div>
        ${password ? `<div class="payload-result-line">${esc(t("payload_password_hit"))}:
          <code class="mono">${esc(password)}</code></div>` : ""}
        ${data.recipe ? `<div class="payload-result-line">${esc(t("payload_recipe"))}:
          <code class="mono">${esc(data.recipe)}</code></div>` : ""}
        ${chips ? `<div class="payload-result-flags">${chips}</div>` : ""}
        <pre class="payload-plain">${highlightFlags(esc(preview))}</pre>
        <div class="payload-result-actions">
          ${saved ? `<span class="muted small">${esc(t("payload_saved"))}:
            <code class="mono">${esc(saved)}</code></span>` : ""}
          <button type="button" class="ghost small" data-payload-action="copy-plain">${esc(t("payload_copy_plain"))}</button>
          ${saved ? `<button type="button" class="ghost small" data-payload-action="download-decoded"
            data-payload-saved="${esc(saved)}">${esc(t("payload_download_decoded"))}</button>` : ""}
        </div>
      </div>`;
      return;
    }
    const recipe = String((data && data.recipe) || "");
    const attempts = Number(data && data.attempts) || 0;
    box.innerHTML = `<div class="payload-result-miss">
      <div class="payload-result-head">${esc(t("payload_miss").replace("{count}", String(attempts)))}</div>
      ${recipe ? `<pre class="payload-recipe">${esc(recipe)}</pre>` : ""}
      ${data && data.error ? `<div class="payload-result-line">${esc(clip(String(data.error), 300))}</div>` : ""}
    </div>`;
  }

  async function runPayloadCrack(button) {
    const panel = button.closest(".payload-panel");
    const box = panel ? panel.querySelector("#payload-result") : null;
    if (!panel || !box) return;
    const job = state.findingsJob || state.jobId || "";
    if (!job) {
      box.classList.remove("hidden");
      box.innerHTML = `<div class="payload-result-fail">${esc(t("payload_need_job"))}</div>`;
      return;
    }
    const passwords = String(($("#payload-passwords") || {}).value || "")
      .split(/\r?\n/).map((entry) => entry.trim()).filter(Boolean);
    const saltedRaw = val("payload-salted");
    const body = {
      job,
      path: panel.dataset.payloadArtifact || "",
      password: String(($("#payload-password") || {}).value || ""),
      passwords,
      cipher: val("payload-cipher"),
      digest: val("payload-digest"),
      salted: saltedRaw === "true" ? true : saltedRaw === "false" ? false : "auto",
      base64: checked("payload-base64"),
    };
    const label = button.textContent;
    button.disabled = true;
    button.textContent = t("payload_running");
    box.classList.remove("hidden");
    box.innerHTML = `<div class="muted small">${esc(t("payload_running"))}</div>`;
    try {
      const data = await api("/api/payload/crack", { method: "POST", body });
      renderPayloadResult(box, data);
    } catch (error) {
      box.innerHTML = `<div class="payload-result-fail">${esc(t("payload_failed"))}${esc(msg("：", ": "))}
        ${esc(clip(String(error.message || error), 300))}</div>`;
    } finally {
      button.disabled = false;
      button.textContent = label || t("payload_run");
    }
  }

  async function handlePayloadAction(button) {
    const action = button.dataset.payloadAction;
    const panel = button.closest(".payload-panel");
    if (action === "download") {
      return downloadJobFile(panel && panel.dataset.payloadArtifact);
    }
    if (action === "copy-preview") {
      const pre = panel && panel.querySelector(".payload-preview");
      return copyPayloadText(pre ? pre.textContent : "", "payload_copied");
    }
    if (action === "copy-plain") {
      const pre = panel && panel.querySelector(".payload-plain");
      return copyPayloadText(pre ? pre.textContent : findingPayloadPlain,
        "payload_plain_copied");
    }
    if (action === "download-decoded") {
      return downloadJobFile(button.dataset.payloadSaved);
    }
    if (action === "toggle") {
      const form = panel && panel.querySelector(".payload-crack-form");
      if (!form) return;
      const hidden = form.classList.toggle("hidden");
      button.textContent = hidden ? t("payload_crack") : t("payload_crack_hide");
      return;
    }
    if (action === "run") return runPayloadCrack(button);
  }

  async function showFinding(seq) {
    const item = state.findings.find((entry) => String(entry.seq) === String(seq));
    if (!item) return;
    const dash = "—";
    const lines = state.language === "en"
      ? [
        `Kind: ${findingValue(item, "kind")}`,
        `Level: ${findingValue(item, "level")}`,
        `Feature: ${featureTitle(item) || dash}`,
        `Frame: ${item.frame || dash}    Time: ${item.capture || item.time || dash}`,
        "",
        item.summary || "",
      ]
      : [
        `类别: ${findingValue(item, "kind")}`,
        `级别: ${findingValue(item, "level")}`,
        `功能: ${featureTitle(item) || dash}`,
        `帧: ${item.frame || dash}    时间: ${item.capture || item.time || dash}`,
        "",
        item.summary || "",
      ];
    if (item.detail) lines.push("", item.detail);
    if (item.annotation && item.annotation.note) {
      lines.push("", `${msg("备注", "Note")}: ${item.annotation.note}`);
    }
    const ann = item.annotation || { status: "", note: "" };
    const crackable = Boolean(item.extra && item.extra.hash)
      && Boolean(state.meta && state.meta.crack && state.meta.crack.available);
    const smb = isSmbFinding(item);
    const ntlmcrackable = isNtlmCrackable(item);
    // 疑似编码串：命中时在详情区下方渲染“一键解码”面板（默认解码第一个）。
    // 载荷预览里已经原样展示的编码串不再重复渲染一份解码面板。
    findingDecodeHits = findEncodedStrings(item);
    if (payloadArtifactName(item)) {
      const payloadPreview = String((item.extra && item.extra.payload_preview) || "");
      if (payloadPreview) {
        findingDecodeHits = findingDecodeHits
          .filter((hit) => !payloadPreview.includes(hit.token));
      }
    }
    findingDecodeResults.clear();
    findingPayloadPlain = "";
    const flagBanner = flagBannerHtml(findingFlagList(item));
    const payloadPanel = payloadPanelHtml(item);
    const detailHtml = flagBanner + payloadPanel
      + (smb ? smbDetailHtml(item) : "")
      + (findingDecodeHits.length ? decodePanelHtml(findingDecodeHits) : "");
    const extraButtons = [];
    if (smb && state.meta && state.meta.smb && state.meta.smb.available) {
      extraButtons.push({ name: "smb", label: t("smb_decrypt_button") });
    }
    if (crackable) extraButtons.push({ name: "crack", label: t("crack_button") });
    if (ntlmcrackable) {
      extraButtons.push({ name: "ntlmcrack", label: t("ntlmcrack_button") });
    }
    const modalPromise = openModal({
      title: `${msg("结果详情", "Finding detail")} · ${findingValue(item, "kind")}`,
      text: lines.join("\n"),
      html: detailHtml,
      fields: [
        {
          name: "status", label: t("ann_status"), type: "select",
          value: ann.status || "",
          options: [
            { value: "", label: t("ann_none") },
            { value: "confirmed", label: t("ann_confirmed") },
            { value: "false_positive", label: t("ann_false_positive") },
            { value: "starred", label: t("ann_starred") },
          ],
        },
        { name: "note", label: t("ann_note"), type: "textarea", value: ann.note || "" },
      ],
      okText: t("ann_save"),
      extraButtons,
    });
    if (findingDecodeHits.length) {
      // 默认自动解码第一处命中；失败只写进面板，不影响弹窗其余交互。
      runFindingDecode(0).catch(() => {});
    }
    const values = await modalPromise;
    if (!values) return;
    if (values.__action === "crack") {
      await openCrackDialog(item);
      return;
    }
    if (values.__action === "ntlmcrack") {
      await openNtlmCrackDialog(item);
      return;
    }
    if (values.__action === "smb") {
      await openSmbDecryptDialog(item);
      return;
    }
    const job = packetJob();
    if (!job) { toast(state.language === "en"
      ? "No analysis job available" : "还没有可标注的分析任务", "warn"); return; }
    try {
      await api("/api/annotations", {
        method: "POST",
        body: { job, seq: item.seq, status: values.status || "",
                note: values.note || "" },
      });
      toast(t("ann_saved"), "good", 1800);
      await loadFindings(job, { quiet: true });
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  /* --------------------------------------------------------------- SMB3 */
  // Fields the SMB3 dialog can prefill; the server side resolver knows where
  // each value came from and reports it in `sources`.
  const SMB3_HINT_FIELDS = ["password", "nt_hash", "session_key",
                            "user", "domain", "stream"];
  const SMB3_SECRETS = ["password", "nt_hash", "session_key"];
  const SMB3_HINT_LABELS = {
    password: "smb_hint_password",
    nt_hash: "smb_hint_nt_hash",
    session_key: "smb_hint_session_key",
    user: "smb_hint_user",
    domain: "smb_hint_domain",
    stream: "smb_hint_stream",
  };

  function isNtHash(value) {
    return /^[0-9a-fA-F]{32}$/.test(String(value || "").trim());
  }

  // GET /api/smb/hints may be missing (old server), fail or answer junk; the
  // caller only needs to know whether usable hints came back.
  async function loadSmbHints(job, stream) {
    const query = `?job=${encodeURIComponent(job)}`
      + (stream ? `&stream=${encodeURIComponent(stream)}` : "");
    try {
      const data = await api(`/api/smb/hints${query}`);
      if (!data || data.ok === false || !data.hints
          || typeof data.hints !== "object" || Array.isArray(data.hints)) {
        return { payload: null, failed: true,
                 error: clip((data && (data.error || data.text)) || "") };
      }
      return { payload: data, failed: false, error: "" };
    } catch (error) {
      return { payload: null, failed: true, error: clip(error.message || error) };
    }
  }

  // The clicked finding wins over server hints, an empty string is not a
  // value, and a NetNTLMv2 line is never an NT hash — both sides are checked.
  function mergeSmbHints(extra, payload) {
    const sourceExtra = (typeof extra === "object" && extra
      && !Array.isArray(extra)) ? extra : {};
    const rawPayload = (typeof payload === "object" && payload) ? payload : {};
    const hints = (typeof rawPayload.hints === "object" && rawPayload.hints
      && !Array.isArray(rawPayload.hints)) ? rawPayload.hints : {};
    const sources = (typeof rawPayload.sources === "object" && rawPayload.sources
      && !Array.isArray(rawPayload.sources)) ? rawPayload.sources : {};
    const values = {};
    const filled = [];
    SMB3_HINT_FIELDS.forEach((name) => {
      const hashKey = name === "nt_hash" ? "hash" : name;
      let own = String(sourceExtra[hashKey] ?? "").trim();
      let hinted = String(hints[name] ?? "").trim();
      if (name === "nt_hash") {
        if (!isNtHash(own)) own = "";
        if (!isNtHash(hinted)) hinted = "";
      }
      if (name === "stream") {
        // 只发送纯数字的 TCP 流号，非数字（如 "0abc"）绝不发给解密接口。
        if (!/^\d+$/.test(own)) own = "";
        if (!/^\d+$/.test(hinted)) hinted = "";
      }
      const value = own || hinted;
      if (!value) return;
      values[name] = value;
      filled.push({ name, value, fromFinding: Boolean(own),
                    source: own ? "" : clip(String(sources[name] || "").trim(), 160) });
    });
    return { values, filled };
  }

  function smbFillSummary(filled, prefix) {
    if (!Array.isArray(filled) || !filled.length) return "";
    const zh = state.language !== "en";
    const parts = filled.map((entry) => {
      const label = t(SMB3_HINT_LABELS[entry.name] || entry.name);
      const source = entry.fromFinding
        ? t("smb_hints_from_finding") : entry.source;
      if (!source) return label;
      return zh ? `${label}（${source}）` : `${label} (${source})`;
    });
    return `${prefix}${parts.join(zh ? "、" : ", ")}`;
  }

  function smbDialogText(payload, failed, error, filled) {
    const lines = [t("smb_decrypt_hint")];
    const summary = smbFillSummary(filled, t("smb_hints_prefill"));
    if (summary) {
      lines.push("", summary);
      (Array.isArray(payload && payload.notes) ? payload.notes.slice(0, 3) : [])
        .forEach((note) => {
          const text = String(note || "").trim();
          if (text) lines.push(clip(text, 160));
        });
    } else if (failed) {
      lines.push("", error ? `${t("smb_hints_failed")}${msg("：", ": ")}${error}`
                           : t("smb_hints_failed"));
    } else {
      lines.push("", t("smb_hints_none"));
    }
    return lines.join("\n");
  }

  // A cracked account carries the plaintext password; its `hash` is a
  // NetNTLMv2 line and must be cracked before it can be used here.
  function smbAccountValues(account) {
    const values = {};
    if (!account || typeof account !== "object" || Array.isArray(account)) {
      return values;
    }
    ["user", "domain", "stream", "password", "nt_hash"].forEach((name) => {
      const raw = String(account[name] ?? "").trim();
      if (name === "stream" && !/^\d+$/.test(raw)) return;
      if (name === "nt_hash" && !isNtHash(raw)) return;
      if (raw) values[name] = raw;
    });
    return values;
  }

  function smbAccountLabel(account) {
    if (!account || typeof account !== "object") return "";
    const name = [String(account.domain || "").trim(),
                  String(account.user || "").trim()].filter(Boolean).join("\\");
    const stream = String(account.stream ?? "").trim();
    if (!name) return `${t("smb_stream_short")} ${stream}`;
    return stream ? `${name} · ${t("smb_stream_short")} ${stream}` : name;
  }

  function smbDecryptFields(values, accounts) {
    const fields = [];
    if (accounts.length > 1) {
      fields.push({
        name: "account", label: t("smb_account_pick"), type: "select",
        value: "",
        options: [{ value: "", label: t("smb_account_none") }].concat(
          accounts.map((account, index) => ({
            value: String(index), label: smbAccountLabel(account),
          }))),
      });
    }
    fields.push(
      { name: "password", label: t("smb_password"), type: "password",
        value: values.password || "", placeholder: "haha" },
      { name: "nt_hash", label: t("smb_nt_hash"), value: values.nt_hash || "",
        placeholder: "31d6cfe0d16ae931b73c59d7e0c089c0" },
      { name: "session_key", label: t("smb_session_key"),
        value: values.session_key || "",
        placeholder: "2e9dd1f6407acfad0ccfa0cee66c12da" },
      { name: "user", label: t("smb_user"), value: values.user || "" },
      { name: "domain", label: t("smb_domain"), value: values.domain || "" },
      { name: "stream", label: t("smb_stream"), value: values.stream || "" },
    );
    return fields;
  }

  // Write hint values into the live inputs, skipping what the user typed.
  function applySmbHintValues(values, touched) {
    const written = [];
    SMB3_HINT_FIELDS.forEach((name) => {
      const input = $(`#modal-field-${name}`);
      const value = String(values[name] || "").trim();
      if (!input || !value || touched.has(name)) return;
      input.value = value;
      written.push(name);
    });
    return written;
  }

  // openModal has no change callback, so the account dropdown is wired up by
  // hand once the body exists.
  function bindSmbAccountPicker(accounts, touched) {
    const select = $("#modal-field-account");
    if (!select || accounts.length < 2) return;
    select.addEventListener("change", () => {
      const index = Number(select.value);
      if (!select.value || index < 0 || index >= accounts.length) return;
      const account = accounts[index];
      const values = smbAccountValues(account);
      ["user", "domain", "stream", "password", "nt_hash"].forEach((name) => {
        const input = $(`#modal-field-${name}`);
        if (!input) return;
        const value = String(values[name] || "");
        // A stream the account does not name keeps whatever is in the field.
        if (!value && name === "stream") return;
        input.value = value;
        if (value) touched.add(name);
      });
    });
  }

  function smbKeyEntries(data) {
    const raw = Array.isArray(data.keys) && data.keys.length
      ? data.keys
      : (Array.isArray(data.sessions) ? data.sessions : []);
    const lines = [];
    const seen = new Set();
    raw.forEach((entry) => {
      const item = typeof entry === "string" ? { key: entry }
        : (typeof entry === "object" && entry ? entry : {});
      const hex = String(item.key || item.session_key || "").trim();
      if (!hex) return;
      const stream = String(item.stream ?? "").trim();
      const parts = [];
      if (stream) parts.push(`${t("smb_stream_short")} ${stream}`);
      if (item.cipher) parts.push(String(item.cipher));
      parts.push(hex);
      const line = parts.join(" · ");
      if (seen.has(line)) return;
      seen.add(line);
      lines.push(line);
    });
    return lines;
  }

  async function openSmbDecryptDialog(item) {
    const meta = state.meta && state.meta.smb;
    if (!meta || !meta.available) {
      toast(t("smb_no_tshark"), "warn", 6000);
      return;
    }
    const job = packetJob();
    if (!job) { toast(t("smb_need_job"), "warn"); return; }
    const extra = (item && item.extra) || {};
    const touched = new Set();
    let payload = null;
    let failed = false;
    let failure = "";
    let merged = mergeSmbHints(extra, null);
    // `meta.hints` is missing on an old server: open the dialog as before.
    if (meta.hints) {
      const result = await loadSmbHints(job, String(extra.stream ?? "").trim());
      payload = result.payload;
      failed = result.failed;
      failure = result.error;
      merged = mergeSmbHints(extra, payload);
    }
    const accounts = Array.isArray(payload && payload.accounts)
      ? payload.accounts.filter((account) => {
        if (!account || typeof account !== "object" || Array.isArray(account))
          return false;
        const user = String(account.user || "").trim();
        const domain = String(account.domain || "").trim();
        const stream = String(account.stream || "").trim();
        return Boolean(user || domain || stream);
      })
      : [];
    let secretSeen = SMB3_SECRETS.some((name) => merged.values[name]);

    async function recheckSmbHints(button) {
      if (button) button.disabled = true;
      try {
        const streamInput = $("#modal-field-stream");
        const stream = streamInput ? String(streamInput.value || "").trim()
          : String(extra.stream ?? "").trim();
        const result = await loadSmbHints(job, stream);
        if (!alive()) return;
        payload = result.payload;
        failed = result.failed;
        failure = result.error;
        merged = mergeSmbHints(extra, payload);
        const written = applySmbHintValues(merged.values, touched);
        if (written.some((name) => SMB3_SECRETS.includes(name))) {
          secretSeen = true;
        }
        textBlock.textContent = smbDialogText(payload, failed, failure,
                                              merged.filled);
        const fresh = merged.filled.filter((entry) =>
          written.includes(entry.name));
        const summary = smbFillSummary(fresh, t("smb_hints_saved"));
        toast(summary || (failed ? t("smb_hints_failed") : t("smb_hints_none")),
              summary ? "good" : "warn", 5000);
      } finally {
        if (button) button.disabled = false;
      }
    }

    const options = {
      title: t("smb_decrypt_title"),
      text: smbDialogText(payload, failed, failure, merged.filled),
      fields: smbDecryptFields(merged.values, accounts),
      okText: t("smb_start"),
      extraButtons: meta.hints
        ? [{ name: "hints", label: t("smb_hints_recheck"),
             onClick: recheckSmbHints }]
        : [],
    };
    // openModal builds the body synchronously and only resolves on submit, so
    // the live behaviour is wired up before awaiting the returned promise.
    const pending = openModal(options);
    const textBlock = $("#modal-body pre");
    // A late answer must not touch a modal that the user already replaced.
    const alive = () => $("#modal-body pre") === textBlock && textBlock;
    $$("[id^=modal-field-]", $("#modal-body")).forEach((input) => {
      if (input.tagName === "SELECT") return;
      const name = input.id.replace("modal-field-", "");
      input.addEventListener("input", () => touched.add(name));
    });
    bindSmbAccountPicker(accounts, touched);
    const values = await pending;
    if (!values) return;
    if (!values.password && !values.nt_hash && !values.session_key
        && !secretSeen) {
      toast(t("smb_need_secret"), "warn", 5000);
      return;
    }
    openModal({
      title: `${t("smb_result_title")} · ${t("smb_running")}`,
      text: t("smb_running"),
      hideCancel: true,
      okText: t("smb_close"),
    });
    try {
      const data = await api("/api/smb/decrypt", {
        method: "POST",
        body: {
          job,
          password: values.password || "",
          nt_hash: values.nt_hash || "",
          session_key: values.session_key || "",
          user: values.user || "",
          domain: values.domain || "",
          // 只发送纯数字的 TCP 流号，用户手工输入的非数字流号丢弃。
          stream: /^\d+$/.test(String(values.stream || "")) ? values.stream : "",
        },
      });
      renderSmbResult(data, job);
    } catch (error) {
      renderSmbResult({ ok: false, error: error.message, log: [] }, job);
    }
  }

  function renderSmbResult(data, job) {
    const body = $("#modal-body");
    if (body) {
      body.innerHTML = "";
      const pre = document.createElement("pre");
      const lines = (data.log || []).slice();
      pre.textContent = lines.length
        ? lines.join("\n")
        : (data.text || data.error || t("smb_no_result"));
      body.appendChild(pre);
      const keys = smbKeyEntries(data);
      if (keys.length) {
        const title = document.createElement("h4");
        title.textContent = t("smb_keys");
        body.appendChild(title);
        const box = document.createElement("div");
        box.className = "smb-files";
        box.innerHTML = keys.map(
          (line) => `<div class="mono">${esc(line)}</div>`).join("");
        body.appendChild(box);
      }
      if (data.flags && data.flags.length) {
        const title = document.createElement("h4");
        title.textContent = t("smb_flags");
        body.appendChild(title);
        const flags = document.createElement("div");
        flags.className = "smb-flags";
        flags.innerHTML = data.flags
          .map((flag) => `<code class="mono">${esc(flag)}</code>`).join(" ");
        body.appendChild(flags);
      }
      if (data.files && data.files.length) {
        const title = document.createElement("h4");
        title.textContent = t("smb_files");
        body.appendChild(title);
        const files = document.createElement("div");
        files.className = "smb-files";
        files.innerHTML = data.files.map((file) => `<div class="mono">${esc(file.name)}
          <span class="muted">${fmtSize(file.size)}</span></div>`).join("");
        body.appendChild(files);
      }
    }
    setText("#modal-title",
      `${t("smb_result_title")} · ${data.ok ? t("smb_ok") : t("smb_failed")}`);
    if (data.ok) {
      toast(t("smb_ok"), "good", 3000);
      refreshJobArtifacts(job);
    } else {
      toast(data.error || t("smb_failed"), "error", 7000);
    }
  }

  async function refreshJobArtifacts(job) {
    if (!job) return;
    try {
      const data = await api(`/api/jobs/${encodeURIComponent(job)}?cursor=${state.cursor}`);
      if (data.job && data.artifacts) updateJob(data.job, data.artifacts);
      await loadFindings(job, { quiet: true });
    } catch (error) {
      /* artifact refresh is best-effort */
    }
  }
  /* ------------------------------------------------------------- hashcat */
  const CRACK_STATUS_KEYS = {
    running: "crack_running", cracked: "crack_cracked",
    exhausted: "crack_exhausted", error: "crack_error",
    cancelled: "crack_cancelled",
  };

  function crackStatusLabel(status) {
    return t(CRACK_STATUS_KEYS[status] || "crack_running");
  }

  function stopCrackPoll() {
    if (!state.crack) return;
    if (state.crack.timer) clearInterval(state.crack.timer);
    state.crack.timer = null;
    state.crack.id = "";
  }

  function workloadOptions() {
    const zh = ["1 - 低（桌面不卡顿）", "2 - 经济", "3 - 默认", "4 - 高（占满 GPU）"];
    const en = ["1 - Low (desktop stays usable)", "2 - Economic", "3 - Default", "4 - High (uses the whole GPU)"];
    const labels = state.language === "en" ? en : zh;
    return labels.map((label, index) => ({ value: String(index + 1), label }));
  }

  async function openCrackDialog(item) {
    const meta = state.meta && state.meta.crack;
    if (!meta || !meta.available) {
      toast(t("crack_no_hashcat"), "warn", 6000);
      return;
    }
    const job = packetJob();
    if (!job) {
      toast(state.language === "en"
        ? "No analysis job available" : "还没有可破解的分析任务", "warn");
      return;
    }
    const settings = meta.settings || {};
    const values = await openModal({
      title: `${t("crack_title")} · ${findingValue(item, "kind")}`,
      text: item.detail || "",
      fields: [
        {
          name: "wordlist", label: t("crack_wordlist"),
          value: settings.wordlist || "",
          placeholder: "/usr/share/wordlists/rockyou.txt",
        },
        {
          name: "workload", label: t("crack_workload"), type: "select",
          value: String(settings.workload || "3"),
          options: workloadOptions(),
        },
        {
          name: "optimized", label: t("crack_optimized"), type: "checkbox",
          value: settings.optimized !== false,
        },
        {
          name: "force", label: t("crack_force"), type: "checkbox",
          value: Boolean(settings.force),
        },
        {
          name: "timeout", label: t("crack_timeout"), type: "number",
          value: settings.timeout || 300,
        },
        {
          name: "extra", label: t("crack_extra"),
          value: settings.extra || "",
          placeholder: "--username -r rules/best64.rule",
        },
      ],
      okText: t("crack_start"),
    });
    if (!values) return;
    try {
      const data = await api("/api/crack", {
        method: "POST",
        body: {
          job, seq: item.seq,
          wordlist: values.wordlist,
          workload: values.workload,
          optimized: Boolean(values.optimized),
          force: Boolean(values.force),
          timeout: Number(values.timeout) || settings.timeout || 300,
          extra: values.extra || "",
        },
      });
      if (data.settings && state.meta.crack) {
        state.meta.crack.settings = data.settings;
      }
      showCrackProgress(data.task);
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  function showCrackProgress(task) {
    const running = !task.finished;
    openModal({
      title: `${t("crack_title")} · ${crackStatusLabel(task.status)}`,
      text: "",
      hideCancel: true,
      okText: t("crack_close"),
      extraButtons: running
        ? [{
            name: "stop", label: t("crack_stop"),
            onClick: (button) => { button.disabled = true; cancelCrack(task.id); },
          }]
        : [],
    });
    state.crack.id = task.id;
    state.crack.password = "";
    renderCrackProgress(task);
    if (!running) return;
    state.crack.timer = setInterval(async () => {
      if (state.crack.id !== task.id) return;
      try {
        const data = await api(`/api/crack?id=${encodeURIComponent(task.id)}`);
        if (state.crack.id !== task.id) return;
        renderCrackProgress(data.task);
      } catch (error) {
        stopCrackPoll();
        renderCrackProgress({ ...task, status: "error", error: error.message,
                              finished: true });
      }
    }, 1000);
  }

  function renderCrackProgress(task) {
    const body = $("#modal-body");
    const nearBottom = !body
      || body.scrollHeight - body.scrollTop - body.clientHeight < 60;
    let pre = $("#modal-body pre");
    if (!pre) {
      pre = document.createElement("pre");
      $("#modal-body").appendChild(pre);
    }
    const parts = [];
    if (task.log) parts.push(task.log.trim());
    if (task.password) parts.push(`${t("crack_password")}: ${task.password}`);
    if (task.error) parts.push(task.error);
    if (!parts.length) parts.push(crackStatusLabel(task.status));
    pre.textContent = parts.join("\n\n");
    if (nearBottom && body) body.scrollTop = body.scrollHeight;
    setText("#modal-title",
      `${t("crack_title")} · ${crackStatusLabel(task.status)}`);
    const foot = $("#modal-ok").parentElement;
    const stop = foot && foot.querySelector(".modal-extra");
    if (stop) {
      stop.disabled = Boolean(task.finished);
      stop.style.display = task.finished ? "none" : "";
    }
    if (task.password && foot && !foot.querySelector(".modal-crack-copy")) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "ghost modal-extra modal-crack-copy";
      button.textContent = `${t("crack_password")} ⧉`;
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(task.password);
          toast(t("crack_copied"), "good", 1800);
        } catch (error) {
          toast(task.password, "info", 8000);
        }
      });
      foot.insertBefore(button, $("#modal-cancel"));
    }
    if (task.password && state.crack.password !== task.password) {
      state.crack.password = task.password;
      toast(`${t("crack_cracked")}: ${task.password}`, "good", 10000);
    }
    if (task.finished) stopCrackPoll();
  }

  async function cancelCrack(id) {
    try {
      const data = await api("/api/crack/cancel", {
        method: "POST", body: { id },
      });
      toast(data.text || t("crack_cancelled"), "good", 2000);
    } catch (error) {
      toast(error.message, "error", 6000);
    }
  }

  /* -------------------------------------------- NetNTLMv2 local cracking */
  const NTLMCRACK_STATUS_KEYS = {
    running: "ntlmcrack_running", cracked: "ntlmcrack_cracked",
    exhausted: "ntlmcrack_exhausted", error: "ntlmcrack_error",
    cancelled: "ntlmcrack_cancelled",
  };

  function ntlmcrackStatusLabel(status) {
    return t(NTLMCRACK_STATUS_KEYS[status] || "ntlmcrack_running");
  }

  function stopNtlmCrackPoll() {
    if (!state.ntlm) return;
    if (state.ntlm.timer) clearInterval(state.ntlm.timer);
    state.ntlm.timer = null;
    state.ntlm.id = "";
  }

  function isNtlmCrackable(item) {
    const extra = (item && item.extra) || {};
    const protocol = String(extra.protocol || "").toLowerCase();
    // NTLM/SMB 协议结果，或任何携带 NetNTLMv2 哈希行的 kind=hash 结果
    if (!["ntlm", "smb2"].includes(protocol) && item?.kind !== "hash") {
      return false;
    }
    return Boolean(ntlmTargetFields(extra));
  }

  function ntlmTargetFields(extra) {
    // hashcat -m 5600 行（user::domain:challenge:proof:blob）；响应长度
    // 下限 25 字节可挡掉 NetNTLMv1 行（lm+nt 恒为 24 字节）。
    const line = String(extra.hash || "").trim();
    const parts = line.includes("::") ? line.split("::", 2)[1].split(":") : [];
    if (parts.length === 4 && /^[0-9a-fA-F]{16}$/.test(parts[1])
        && /^[0-9a-fA-F]{32}$/.test(parts[2])
        && /^[0-9a-fA-F]{18,}$/.test(parts[3])
        && (parts[2] + parts[3]).length >= 50) {
      return { user: (line.split("::", 1)[0] || "").trim(),
               domain: parts[0], challenge: parts[1],
               nt_response: parts[2] + parts[3] };
    }
    // 结构化字段（user + challenge + ntproofstr/blob 或 nt_response）
    const user = String(extra.user || extra.account || "").trim()
      .split("\\").pop().split("@")[0].trim();
    const proof = String(extra.ntproofstr || extra.proof || "").trim();
    const blob = String(extra.blob || "").trim();
    const response = String(extra.nt_response || "").trim() || proof + blob;
    if (user && /^[0-9a-fA-F]{16}$/.test(String(extra.challenge || "").trim())
        && /^[0-9a-fA-F]{50,}$/.test(response)) {
      return { user, domain: String(extra.domain || ""),
               challenge: String(extra.challenge).trim(), nt_response: response };
    }
    return null;
  }

  async function openNtlmCrackDialog(item) {
    const job = packetJob();
    if (!job) {
      toast(state.language === "en"
        ? "No analysis job available" : "还没有可破解的分析任务", "warn");
      return;
    }
    const target = ntlmTargetFields((item && item.extra) || {});
    if (!target) {
      toast(t("ntlmcrack_error"), "warn", 6000);
      return;
    }
    const values = await openModal({
      title: `${t("ntlmcrack_title")} · ${target.user || "?"}`,
      text: t("ntlmcrack_hint"),
      fields: [
        { name: "candidates", label: t("ntlmcrack_candidates"), type: "textarea",
          value: "", placeholder: "Password123, admin, 123456" },
        { name: "min_len", label: t("ntlmcrack_min_len"), type: "number",
          value: 1, placeholder: "1" },
        { name: "max_len", label: t("ntlmcrack_max_len"), type: "number",
          value: 4, placeholder: "4" },
        {
          name: "alphabet", label: t("ntlmcrack_alphabet"),
          value: "ascii_letters+digits",
          placeholder: "ascii_letters+digits / digits / abc123",
        },
        { name: "max_attempts", label: t("ntlmcrack_max_attempts"), type: "number",
          value: 200000 },
        { name: "timeout", label: t("ntlmcrack_timeout"), type: "number",
          value: 300 },
      ],
      okText: t("ntlmcrack_start"),
    });
    if (!values) return;
    try {
      const data = await api("/api/ntlmcrack", {
        method: "POST",
        body: {
          job,
          seq: item.seq,
          candidates: values.candidates || "",
          min_len: Number(values.min_len) || 1,
          max_len: Number(values.max_len) || 4,
          alphabet: values.alphabet || "",
          max_attempts: Number(values.max_attempts) || 200000,
          timeout: Number(values.timeout) || 300,
        },
      });
      showNtlmCrackProgress(data.task);
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  function showNtlmCrackProgress(task) {
    const running = !task.finished;
    openModal({
      title: `${t("ntlmcrack_title")} · ${ntlmcrackStatusLabel(task.status)}`,
      text: "",
      hideCancel: true,
      okText: t("ntlmcrack_close"),
      extraButtons: running
        ? [{
            name: "stop", label: t("ntlmcrack_stop"),
            onClick: (button) => { button.disabled = true; cancelNtlmCrack(task.id); },
          }]
        : [],
    });
    state.ntlm.id = task.id;
    state.ntlm.password = "";
    renderNtlmCrackProgress(task);
    if (!running) return;
    state.ntlm.timer = setInterval(async () => {
      if (state.ntlm.id !== task.id) return;
      try {
        const data = await api(`/api/ntlmcrack?id=${encodeURIComponent(task.id)}`);
        if (state.ntlm.id !== task.id) return;
        renderNtlmCrackProgress(data.task);
      } catch (error) {
        stopNtlmCrackPoll();
        renderNtlmCrackProgress({ ...task, status: "error", error: error.message,
                                  finished: true });
      }
    }, 1000);
  }

  function renderNtlmCrackProgress(task) {
    const body = $("#modal-body");
    const nearBottom = !body
      || body.scrollHeight - body.scrollTop - body.clientHeight < 60;
    let pre = $("#modal-body pre");
    if (!pre) {
      pre = document.createElement("pre");
      $("#modal-body").appendChild(pre);
    }
    const parts = [];
    if (task.log) parts.push(task.log.trim());
    parts.push(`${t("ntlmcrack_attempts")}: ${task.attempts ?? 0}`
      + ` / ${task.max_attempts ?? "?"}`);
    if (task.password) parts.push(`${t("ntlmcrack_password")}: ${task.password}`);
    if (task.error) parts.push(task.error);
    pre.textContent = parts.join("\n\n");
    if (nearBottom && body) body.scrollTop = body.scrollHeight;
    setText("#modal-title",
      `${t("ntlmcrack_title")} · ${ntlmcrackStatusLabel(task.status)}`);
    const foot = $("#modal-ok").parentElement;
    const stop = foot && foot.querySelector(".modal-extra");
    if (stop) {
      stop.disabled = Boolean(task.finished);
      stop.style.display = task.finished ? "none" : "";
    }
    if (task.password && foot && !foot.querySelector(".modal-ntlm-copy")) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "ghost modal-extra modal-ntlm-copy";
      button.textContent = `${t("ntlmcrack_password")} ⧉`;
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(task.password);
          toast(t("ntlmcrack_copied"), "good", 1800);
        } catch (error) {
          toast(task.password, "info", 8000);
        }
      });
      foot.insertBefore(button, $("#modal-cancel"));
    }
    if (task.password && state.ntlm.password !== task.password) {
      state.ntlm.password = task.password;
      toast(`${t("ntlmcrack_cracked")}: ${task.password}`, "good", 10000);
    }
    if (task.finished) stopNtlmCrackPoll();
  }

  async function cancelNtlmCrack(id) {
    try {
      const data = await api("/api/ntlmcrack/cancel", {
        method: "POST", body: { id },
      });
      toast(data.text || t("ntlmcrack_cancelled"), "good", 2000);
    } catch (error) {
      toast(error.message, "error", 6000);
    }
  }

  /* ------------------------------------------------------------ packets */
  const packetState = { job: null, frame: 0, wireshark: false, range: [1, 1], stream: null, streamFormat: "ascii" };

  function packetJob() {
    return state.jobId || state.findingsJob || "";
  }

  let packetReturnFocus = null;
  let packetRequestSeq = 0;
  let packetStreamSeq = 0;

  function closePacket() {
    const modal = $("#packet-modal");
    if (!modal || modal.classList.contains("hidden")) return;
    packetStreamSeq += 1;
    packetState.stream = null;
    packetState.streamFormat = "ascii";
    renderPacketStream();
    modal.classList.add("hidden");
    syncBackgroundInert();
    const restore = packetReturnFocus;
    packetReturnFocus = null;
    if (restore && restore.focus && document.contains(restore)) {
      restore.focus({ preventScroll: true });
    }
  }

  async function openPacket(frame) {
    const job = packetJob();
    const number = Number(frame);
    if (!job) { toast(msg("请先运行或选择一个分析任务", "Run or select an analysis job first"), "warn"); return; }
    if (!number) return;
    const requestSeq = ++packetRequestSeq;
    packetStreamSeq += 1;
    packetState.stream = null;
    packetState.streamFormat = "ascii";
    renderPacketStream();
    try {
      const data = await api(
        `/api/packet?job=${encodeURIComponent(job)}&frame=${number}&context=2`);
      if (requestSeq !== packetRequestSeq) return;
      packetState.job = job;
      packetState.frame = number;
      packetState.range = data.range || [number, number];
      packetState.wireshark = !!(data.tools && data.tools.wireshark);
      const packet = data.packet || {};
      setText("#packet-title",
        `${t("packet_title")} · ${t("packet_col_frame")} ${number}${packet.protocol ? ` · ${packet.protocol}` : ""}`);
      const rows = (data.neighbors || []).map((item) => {
        const active = String(item.frame) === String(number);
        return `<tr class="clickable${active ? " active" : ""}" tabindex="0"${active ? ' aria-current="true"' : ""} data-frame="${esc(item.frame)}" title="${esc(t("view_packet").replace("{frame}", String(item.frame)))}"><td class="mono">${esc(item.frame)}</td>` +
          `<td class="mono">${esc(item.time)}</td><td>${esc(item.protocol)}</td>` +
          `<td>${esc(item.info)}</td><td class="mono">${esc(item.length)}</td></tr>`;
      }).join("");
      $("#packet-body").innerHTML = `
        <div class="packet-summary"><strong>${esc(packet.protocol || "")}</strong>
          ${esc(packet.info || "")}</div>
        <table class="packet-neighbors">
          <thead><tr><th scope="col">${esc(t("packet_col_frame"))}</th><th scope="col">${esc(t("packet_col_time"))}</th><th scope="col">${esc(t("packet_col_protocol"))}</th><th scope="col">${esc(t("packet_col_summary"))}</th><th scope="col">${esc(t("packet_col_length"))}</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="5" class="muted">${esc(t("packet_no_neighbors"))}</td></tr>`}</tbody>
        </table>
        <pre class="packet-detail">${esc(data.detail || t("packet_no_detail"))}</pre>`;
      const wireshark = $("#packet-wireshark");
      wireshark.disabled = !packetState.wireshark;
      wireshark.title = packetState.wireshark ? ""
        : msg("未检测到 Wireshark", "Wireshark not detected");
      const modal = $("#packet-modal");
      if (modal.classList.contains("hidden")) packetReturnFocus = document.activeElement;
      modal.classList.remove("hidden");
      syncBackgroundInert();
      const focusTarget = $("#packet-close");
      if (focusTarget) focusTarget.focus();
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  async function downloadPacketClip() {
    if (!packetState.job || !packetState.frame) return;
    const url = `/api/packet?job=${encodeURIComponent(packetState.job)}` +
      `&frame=${packetState.frame}&context=2&format=pcap` +
      `&token=${encodeURIComponent(TOKEN)}`;
    try {
      const response = await fetch(url);
      const type = response.headers.get("content-type") || "";
      if (!response.ok) {
        let message = `HTTP ${response.status}`;
        if (type.includes("application/json")) {
          const data = await response.json();
          message = data.error || message;
        }
        throw new Error(message);
      }
      const blob = await response.blob();
      const href = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = href;
      link.download = `fnet-frame-${packetState.frame}.pcapng`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(href), 4000);
      toast(msg(`已导出帧 ${packetState.range[0]}-${packetState.range[1]} 的抓包片段`,
        `Exported capture slice for frames ${packetState.range[0]}-${packetState.range[1]}`), "good");
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  async function openInWireshark() {
    if (!packetState.job || !packetState.frame) return;
    try {
      const data = await api("/api/action", {
        method: "POST",
        body: {
          action: "open_wireshark", job: packetState.job,
          frame: packetState.frame,
        },
      });
      toast(data.text || msg("已交给 Wireshark 打开", "Opened in Wireshark"), "good");
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  async function replayPacketSession() {
    if (!packetState.job || !packetState.frame) return;
    toast(t("replay_running"), "info", 2400);
    try {
      const data = await api("/api/replay", {
        method: "POST",
        body: { job: packetState.job, frame: packetState.frame },
      });
      const script = data.script || "";
      try {
        await navigator.clipboard.writeText(script);
        toast(t("replay_copied"), "good", 2600);
      } catch (error) { /* clipboard denied; the script is still shown */ }
      closePacket();
      await openModal({
        title: `${t("replay_title")} · ${data.kind === "http" ? "requests" : "socket"}`,
        text: script || data.text || "", hideCancel: true,
        okText: t("replay_close"),
      });
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  function packetStreamFormat() {
    const stream = packetState.stream;
    if (stream && (stream.format === "raw" || stream.format === "ascii")) {
      return stream.format;
    }
    return packetState.streamFormat === "raw" ? "raw" : "ascii";
  }

  async function followPacketStream(format) {
    const job = packetState.job || packetJob();
    const frame = packetState.frame;
    if (!job || !frame) return;
    const chosen = format === "raw" || format === "ascii" ? format : packetStreamFormat();
    packetState.streamFormat = chosen;
    const seq = ++packetStreamSeq;
    packetState.stream = { status: "loading", format: chosen };
    renderPacketStream();
    try {
      const data = await api(
        `/api/stream?job=${encodeURIComponent(job)}&frame=${frame}&format=${chosen}`);
      if (seq !== packetStreamSeq) return;
      packetState.stream = { status: "ready", format: chosen, data };
    } catch (error) {
      if (seq !== packetStreamSeq) return;
      packetState.stream = { status: "error", format: chosen, message: error.message || "" };
    }
    renderPacketStream();
  }

  function streamFormatToggle(current) {
    const option = (value, key) =>
      `<button type="button" class="ghost small stream-format-btn" data-stream-format="${value}" aria-pressed="${current === value ? "true" : "false"}">${esc(t(key))}</button>`;
    return `<div class="stream-formats" role="group" aria-label="${esc(t("packet_stream_format_label"))}">`
      + option("ascii", "packet_stream_ascii")
      + option("raw", "packet_stream_raw")
      + `</div>`;
  }

  function renderPacketStream() {
    const body = $("#packet-body");
    if (!body) return;
    let panel = $("#packet-stream-panel", body);
    const stream = packetState.stream;
    if (!stream) {
      if (panel) panel.remove();
      return;
    }
    const active = document.activeElement;
    const hadFocus = !!(panel && active && panel.contains(active));
    const focusFormat = hadFocus && active.dataset ? (active.dataset.streamFormat || "") : "";
    const focusAction = hadFocus && active.dataset ? (active.dataset.streamAction || "") : "";
    const focusPre = hadFocus && active.id === "packet-stream-pre";
    if (!panel) {
      panel = document.createElement("section");
      panel.id = "packet-stream-panel";
      panel.className = "stream-panel";
      panel.tabIndex = -1;
      body.appendChild(panel);
    }
    panel.setAttribute("aria-label", t("packet_stream_title"));
    const currentFormat = stream.format === "raw" ? "raw" : "ascii";
    const currentLabel = currentFormat === "raw" ? t("packet_stream_raw") : t("packet_stream_ascii");
    const head = (meta) => `<div class="stream-head"><strong>${esc(t("packet_stream_title"))}</strong>`
      + (meta ? `<span class="stream-meta">${esc(meta)}</span>` : "") + `</div>`;
    if (stream.status === "loading") {
      panel.setAttribute("aria-busy", "true");
      panel.innerHTML = head(currentLabel)
        + streamFormatToggle(currentFormat)
        + `<div class="stream-status" role="status">${esc(t("packet_stream_loading"))}</div>`;
    } else if (stream.status === "error") {
      panel.removeAttribute("aria-busy");
      panel.innerHTML = head(currentLabel)
        + streamFormatToggle(currentFormat)
        + `<div class="stream-error" role="alert">${esc(t("packet_stream_failed"))}${esc(msg("：", ": "))}${esc(stream.message || "")}</div>`
        + `<div class="stream-actions"><button type="button" class="ghost small" data-stream-action="retry">${esc(t("packet_stream_retry"))}</button></div>`;
    } else {
      panel.removeAttribute("aria-busy");
      const data = stream.data || {};
      const protocol = String(data.protocol || "").toUpperCase() || "TCP/UDP";
      const streamNo = data.stream ?? "";
      const dataFormat = data.format === "raw" ? "raw" : "ascii";
      const formatLabel = dataFormat === "raw" ? t("packet_stream_raw") : t("packet_stream_ascii");
      const bytes = Number(data.bytes) || 0;
      const limit = Number(data.limit) || 0;
      const heading = `${t("packet_stream_title")} · ${protocol} · ${t("packet_stream_number")} ${streamNo}`;
      const meta = [
        formatLabel,
        t("packet_stream_bytes").replace("{bytes}", String(bytes)),
      ].join(" · ");
      const truncated = data.truncated
        ? `<div class="stream-warn" role="status">${esc(t("packet_stream_truncated").replace("{limit}", fmtSize(limit) || String(limit)))}</div>`
        : "";
      panel.innerHTML = `<div class="stream-head"><strong>${esc(heading)}</strong>`
        + `<span class="stream-meta">${esc(meta)}</span></div>`
        + streamFormatToggle(dataFormat)
        + truncated
        + `<div class="stream-actions">`
        + `<button type="button" class="ghost small" data-stream-action="copy">${esc(t("packet_stream_copy"))}</button>`
        + `<button type="button" class="ghost small" data-stream-action="download">${esc(t("packet_stream_download"))}</button>`
        + `</div>`
        + `<pre id="packet-stream-pre" class="stream-pre" tabindex="0"></pre>`;
      const pre = $("#packet-stream-pre", panel);
      if (pre) {
        pre.setAttribute("aria-label", t("packet_stream_content_label"));
        const text = String(data.text || "");
        pre.textContent = text || t("packet_stream_empty");
        if (!text) pre.classList.add("muted");
      }
    }
    if (hadFocus) {
      let target = null;
      if (focusFormat) {
        target = panel.querySelector(`[data-stream-format="${focusFormat}"]`);
      }
      if (!target && focusAction) {
        target = panel.querySelector(`[data-stream-action="${focusAction}"]`);
      }
      if (!target && focusPre) target = $("#packet-stream-pre", panel);
      if (!target) {
        target = panel.querySelector(`[data-stream-format="${currentFormat}"]`)
          || panel.querySelector("button, [tabindex='0']") || panel;
      }
      target.focus({ preventScroll: true });
    }
  }

  async function copyPacketStream() {
    const stream = packetState.stream;
    if (!stream || stream.status !== "ready") return;
    const text = (stream.data && stream.data.text) || "";
    try {
      await navigator.clipboard.writeText(text);
      toast(t("packet_stream_copied"), "good", 2000);
    } catch (error) {
      toast(t("packet_stream_copy_failed"), "warn", 5000);
      const pre = $("#packet-stream-pre");
      if (pre) {
        try {
          const range = document.createRange();
          range.selectNodeContents(pre);
          const selection = window.getSelection();
          if (selection) {
            selection.removeAllRanges();
            selection.addRange(range);
          }
        } catch (selectError) { /* selection is best effort */ }
        pre.focus({ preventScroll: true });
      }
    }
  }

  function downloadPacketStream() {
    const stream = packetState.stream;
    if (!stream || stream.status !== "ready") return;
    const data = stream.data || {};
    const protocol = String(data.protocol || "stream").toLowerCase();
    const streamNo = data.stream ?? "0";
    const frame = data.frame || packetState.frame;
    const format = data.format === "raw" ? "raw" : "ascii";
    const suffix = format === "raw" ? "-raw" : "";
    downloadText(
      `fnet-stream-${protocol}-${streamNo}-frame-${frame}${suffix}.txt`,
      data.text || "");
    toast(t("packet_stream_downloaded"), "good", 2000);
  }

  function bindPacket() {
    $("#packet-close").addEventListener("click", closePacket);
    $("#packet-ok").addEventListener("click", closePacket);
    $("#packet-stream").addEventListener("click", () => {
      followPacketStream().catch((error) => toast(error.message, "error", 7000));
    });
    $("#packet-body").addEventListener("click", (event) => {
      const formatButton = event.target.closest("[data-stream-format]");
      if (formatButton) {
        const format = formatButton.dataset.streamFormat === "raw" ? "raw" : "ascii";
        const stream = packetState.stream;
        if (format === packetStreamFormat() && (!stream || stream.status !== "error")) return;
        followPacketStream(format).catch((error) => toast(error.message, "error", 7000));
        return;
      }
      const streamAction = event.target.closest("[data-stream-action]");
      if (streamAction) {
        const action = streamAction.dataset.streamAction;
        if (action === "copy") copyPacketStream();
        else if (action === "download") downloadPacketStream();
        else if (action === "retry") {
          followPacketStream(packetStreamFormat())
            .catch((error) => toast(error.message, "error", 7000));
        }
        return;
      }
      const row = event.target.closest("tr[data-frame]");
      if (!row) return;
      const frame = Number(row.dataset.frame);
      if (frame && frame !== packetState.frame) openPacket(frame);
    });
    $("#packet-body").addEventListener("keydown", (event) => {
      const formatButton = event.target.closest("[data-stream-format]");
      if (formatButton && ["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) {
        event.preventDefault();
        const buttons = Array.from($("#packet-body").querySelectorAll("[data-stream-format]"));
        if (!buttons.length) return;
        let index = buttons.indexOf(formatButton);
        if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
          const step = event.key === "ArrowRight" ? 1 : -1;
          index = (index + step + buttons.length) % buttons.length;
        } else {
          index = event.key === "Home" ? 0 : buttons.length - 1;
        }
        const next = buttons[index];
        const format = next.dataset.streamFormat === "raw" ? "raw" : "ascii";
        next.focus({ preventScroll: true });
        const stream = packetState.stream;
        if (format !== packetStreamFormat() || (stream && stream.status === "error")) {
          followPacketStream(format).catch((error) => toast(error.message, "error", 7000));
        }
        return;
      }
      if (event.key !== "Enter" && event.key !== " ") return;
      const row = event.target.closest("tr[data-frame]");
      if (!row || event.target.closest("button, a, input, select")) return;
      event.preventDefault();
      const frame = Number(row.dataset.frame);
      if (frame && frame !== packetState.frame) openPacket(frame);
    });
    $("#packet-clip").addEventListener("click", downloadPacketClip);
    $("#packet-wireshark").addEventListener("click", openInWireshark);
    $("#packet-replay").addEventListener("click", () => {
      replayPacketSession().catch((error) => toast(error.message, "error", 8000));
    });
    $("#packet-modal").addEventListener("click", (event) => {
      if (event.target === $("#packet-modal")) closePacket();
    });
  }

  async function loadFindings(jobId, options = {}) {
    const id = jobId || state.jobId;
    if (!id) return;
    const box = $("#findings");
    if (box && !options.quiet) {
      const skeleton = Array.from({ length: 6 }, () =>
        '<div class="skeleton-row"><span class="skeleton"></span>'
        + '<span class="skeleton"></span><span class="skeleton"></span>'
        + '<span class="skeleton"></span></div>').join("");
      box.innerHTML = `<div class="skeleton-wrap" role="status" aria-label="${esc(t("findings_loading"))}"><span class="sr-only">${esc(t("findings_loading"))}</span>${skeleton}</div>`;
    }
    try {
      const data = await api(`/api/findings?job=${encodeURIComponent(id)}`);
      if (state.jobId !== id && state.findingsJob !== id) return;
      const sameJob = state.findingsJob === id;
      state.findingsJob = id;
      state.findings = data.findings || [];
      state.findingsDerived = !!data.derived;
      state.findingsTruncated = !!data.truncated;
      state.findingsVirtual = null;
      if (!sameJob) {
        state.findingsPage = 1;
        state.findingsSelected = new Set();
        resetFindingsScroll();
      } else {
        const known = new Set(state.findings.map((item) => String(item.seq)));
        state.findingsSelected = new Set(
          Array.from(state.findingsSelected).filter((seq) => known.has(seq)));
      }
      setText("#findings-count", String(data.total ?? state.findings.length));
      const csv = $("#findings-csv");
      csv.href = `/api/findings?job=${encodeURIComponent(id)}&format=csv&token=${
        encodeURIComponent(TOKEN)}`;
      setLinkDisabled(csv, false);
      const jsonButton = $("#findings-json");
      if (jsonButton) jsonButton.disabled = false;
      renderFindings();
    } catch (error) {
      if (!options.quiet) {
        renderFindings();
        toast(`${msg("获取分析结果失败", "Failed to load findings")}${msg("：", ": ")}${error.message}`, "error", 7000);
      }
    }
  }

  function resetFindings() {
    state.findings = [];
    state.findingsVisible = [];
    state.findingsJob = null;
    state.findingsDerived = false;
    state.findingsTruncated = false;
    state.findingsSort = null;
    state.findingsPage = 1;
    state.findingsSelected = new Set();
    state.findingsVirtual = null;
    state.findingsVisibleText = "";
    setText("#findings-count", "0");
    setText("#findings-visible", "");
    setText("#findings-summary", "");
    renderFindingsAnnotationOptions();
    setLinkDisabled($("#findings-csv"), true);
    const jsonButton = $("#findings-json");
    if (jsonButton) jsonButton.disabled = true;
    const box = $("#findings");
    if (box) {
      box.scrollTop = 0;
      box.innerHTML = emptyState(t("findings_empty_title"), t("findings_empty_hint"), "inbox");
    }
    renderFlagBar();
    updateSelectionIndicators();
  }

  function restoreFindingsColumns() {
    try {
      const saved = JSON.parse(localStorage.getItem("fnet.findings.columns") || "[]");
      state.findingsHidden = new Set(Array.isArray(saved) ? saved : []);
    } catch (error) {
      state.findingsHidden = new Set();
    }
  }

  function saveFindingsColumns() {
    try {
      localStorage.setItem("fnet.findings.columns",
        JSON.stringify(Array.from(state.findingsHidden)));
    } catch (error) {}
    renderFindings();
  }

  function updateBatchAnnotationControls() {
    const count = state.findingsSelected.size;
    const busy = Boolean(state.findingsBatchBusy);
    const hasJob = Boolean(state.findingsJob || state.jobId);
    const bar = $("#findings-batch-bar");
    if (bar) {
      if (busy) bar.setAttribute("aria-busy", "true");
      else bar.removeAttribute("aria-busy");
    }
    const countNode = $("#findings-batch-count");
    if (countNode) {
      countNode.textContent = count
        ? t("ann_batch_selected").replace("{count}", String(count))
        : t("ann_batch_none");
    }
    $$("#findings-batch-bar [data-ann-batch]").forEach((button) => {
      button.disabled = busy || count === 0 || !hasJob;
    });
  }

  async function batchAnnotate(status, button) {
    if (state.findingsBatchBusy) return;
    const items = selectedFindingItems();
    if (!items.length) {
      toast(t("ann_batch_no_selection"), "warn");
      return;
    }
    const job = state.findingsJob || state.jobId || packetJob();
    if (!job) {
      toast(t("ann_batch_no_job"), "warn");
      return;
    }
    const seqs = items
      .map((item) => Number(item.seq))
      .filter((seq) => Number.isInteger(seq) && seq > 0);
    if (!seqs.length) {
      toast(t("ann_batch_no_selection"), "warn");
      return;
    }
    const restoreFocus = Boolean(button) && document.activeElement === button;
    state.findingsBatchBusy = true;
    if (button) button.setAttribute("aria-busy", "true");
    updateBatchAnnotationControls();
    try {
      const result = await api("/api/annotations/batch", {
        method: "POST",
        body: { job, seqs, status },
      });
      const updated = new Set((Array.isArray(result.updated) ? result.updated : seqs)
        .map((seq) => String(seq)));
      const annotations = result.annotations && typeof result.annotations === "object"
        && !Array.isArray(result.annotations) ? result.annotations : {};
      if ((state.findingsJob || state.jobId || "") === job) {
        state.findings = state.findings.map((item) => {
          const seq = String(item.seq);
          if (!updated.has(seq)) return item;
          const next = { ...item };
          const record = annotations[seq];
          if (record && typeof record === "object" && !Array.isArray(record)) {
            next.annotation = record;
          } else if (status) {
            next.annotation = { status, note: "" };
          } else {
            delete next.annotation;
          }
          return next;
        });
        renderFindings();
      }
      const count = Number.isFinite(Number(result.count)) ? Number(result.count) : seqs.length;
      const message = (status ? t("ann_batch_saved") : t("ann_batch_cleared"))
        .replace("{count}", String(count));
      toast(message, "good", 2000);
    } catch (error) {
      const detail = (error && error.message) || String(error);
      toast(t("ann_batch_failed").replace("{error}", () => detail), "error", 7000);
    } finally {
      state.findingsBatchBusy = false;
      if (button) button.removeAttribute("aria-busy");
      updateBatchAnnotationControls();
      if (restoreFocus && button && !button.disabled
          && (document.activeElement === document.body || document.activeElement === null)) {
        button.focus({ preventScroll: true });
      }
    }
  }

  function selectedFindingItems() {
    return state.findings.filter((item) =>
      state.findingsSelected.has(String(item.seq)));
  }

  async function copyFindings(mode = "page") {
    const items = mode === "selected"
      ? selectedFindingItems()
      : pageSlice(state.findingsVisible).items;
    if (!items.length) {
      toast(mode === "selected"
        ? msg("请先勾选要复制的结果", "Select findings to copy first")
        : msg("当前没有可复制的结果", "Nothing to copy right now"), "warn");
      return;
    }
    const columns = visibleFindingColumns();
    const rows = [columns.map(([, labelKey]) => t(labelKey))];
    items.forEach((item) => {
      rows.push(columns.map(([key]) => findingValue(item, key)));
    });
    const text = rows.map((row) =>
      row.map((cell) => String(cell).replace(/\t/g, " ").replace(/\n/g, " ")).join("\t"))
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      toast(msg(`已复制 ${items.length} 条结果`, `Copied ${items.length} finding(s)`), "good", 1800);
    } catch (error) {
      toast(msg("复制失败，请改用“导出 CSV”", "Copy failed; use Export CSV instead"), "warn");
    }
  }

  async function downloadFindingsJson(button) {
    const job = state.findingsJob || state.jobId || "";
    if (!job) {
      toast(msg("还没有分析任务", "No analysis job yet"), "warn");
      return;
    }
    if (button && button.disabled) return;
    const restoreFocus = !!button && document.activeElement === button;
    if (button) {
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    }
    try {
      // Same scope as the CSV export: the whole job, independent of the
      // current table filter/sort/page.
      const response = await fetch(
        `/api/findings?job=${encodeURIComponent(job)}&format=json`,
        { headers: { "X-Fnet-Token": TOKEN } });
      const type = response.headers.get("content-type") || "";
      if (!response.ok) {
        let message = `HTTP ${response.status}`;
        if (type.includes("application/json")) {
          try {
            const data = await response.json();
            message = data.error || message;
          } catch (error) {}
        }
        throw new Error(message);
      }
      const blob = await response.blob();
      downloadBlob(`fnet-findings-${exportFileTag(job)}.json`, blob);
      toast(t("findings_json_downloaded"), "good", 2000);
    } catch (error) {
      const detail = (error && error.message) || String(error);
      toast(t("findings_json_failed").replace("{error}", () => detail), "error", 7000);
    } finally {
      if (button) {
        button.disabled = !state.findingsJob;
        button.removeAttribute("aria-busy");
        if (restoreFocus && !button.disabled
            && (document.activeElement === document.body || document.activeElement === null)) {
          button.focus({ preventScroll: true });
        }
      }
    }
  }

  /* ------------------------------------------------------- compare / rules */
  let activeCompare = null;
  const COMPARE_FILTERS = [
    { key: "all", i18n: "compare_filter_all", emptyKey: "compare_empty_all" },
    { key: "added", i18n: "compare_filter_added", emptyKey: "compare_empty_added" },
    { key: "removed", i18n: "compare_filter_removed", emptyKey: "compare_empty_removed" },
    { key: "common", i18n: "compare_filter_common", emptyKey: "compare_empty_common" },
  ];
  const COMPARE_GROUPS = [
    { key: "added", labelKey: "compare_added" },
    { key: "removed", labelKey: "compare_removed" },
    { key: "common", labelKey: "compare_common" },
  ];

  function buildCompareSummaryHeader(data) {
    const counts = data.counts || {};
    const baseId = String(data.base || "");
    const targetId = String(data.target || "");
    const baseName = data.base_name || baseId;
    const targetName = data.target_name || targetId;
    const lines = [];
    lines.push(`${t("compare_base")}: ${baseName} (${baseId.slice(0, 8)})`);
    lines.push(`${t("compare_target")}: ${targetName} (${targetId.slice(0, 8)})`);
    lines.push(t("compare_summary_counts")
      .replace("{base}", String(counts.base || 0))
      .replace("{target}", String(counts.target || 0))
      .replace("{added}", String(counts.added || 0))
      .replace("{removed}", String(counts.removed || 0))
      .replace("{common}", String(counts.common || 0)));
    if (data.truncated) lines.push(t("compare_truncated_note"));
    return lines.join("\n");
  }

  function buildCompareSummary(data) {
    const lines = buildCompareSummaryHeader(data).split("\n");
    const section = (labelKey, items) => {
      const list = Array.isArray(items) ? items : [];
      lines.push("", `== ${t(labelKey)} (${list.length}) ==`);
      if (!list.length) {
        lines.push(`  ${t("compare_none")}`);
        return;
      }
      list.forEach((item) => {
        lines.push(`  [${item.kind || "other"}] ${item.summary || ""}`);
      });
    };
    section("compare_added", data.added);
    section("compare_removed", data.removed);
    section("compare_common", data.common);
    return lines.join("\n");
  }

  function compareItemsOf(data, key) {
    return data && Array.isArray(data[key]) ? data[key] : [];
  }

  function compareTotalItems(data) {
    return COMPARE_GROUPS.reduce(
      (total, group) => total + compareItemsOf(data, group.key).length, 0);
  }

  function compareFilterEntry(filter) {
    return COMPARE_FILTERS.find((entry) => entry.key === filter) || COMPARE_FILTERS[0];
  }

  function compareVisibleItems(data, filter) {
    if (filter === "all") return compareTotalItems(data);
    return compareItemsOf(data, filter).length;
  }

  function compareGroupsHtml(data) {
    return COMPARE_GROUPS.map((group) => {
      const items = compareItemsOf(data, group.key);
      const rows = items.length
        ? `<ul class="compare-item-list">${items.map((item) => {
            const kind = (item && item.kind) || "other";
            const summary = (item && item.summary) || "";
            return `<li class="compare-item"><span class="compare-kind">${esc(kind)}</span>`
              + `<span class="compare-item-summary">${esc(summary)}</span></li>`;
          }).join("")}</ul>`
        : `<p class="compare-group-empty muted small" data-i18n="compare_none">`
          + `${esc(t("compare_none"))}</p>`;
      return `<section class="compare-group" data-compare-group="${group.key}"`
        + ` aria-labelledby="compare-group-${group.key}">`
        + `<h4 id="compare-group-${group.key}" class="compare-group-title">`
        + `<span data-i18n="${group.labelKey}">${esc(t(group.labelKey))}</span>`
        + ` <span class="compare-group-count">(${items.length})</span></h4>${rows}</section>`;
    }).join("");
  }

  function syncCompareSwapState() {
    const ctx = activeCompare;
    const baseSel = $("#modal-field-base");
    const targetSel = $("#modal-field-target");
    const swap = $("#compare-swap");
    const hint = $("#compare-swap-hint");
    if (!baseSel || !targetSel || !swap) return;
    const base = baseSel.value;
    const target = targetSel.value;
    const valid = Boolean(base && target && base !== target);
    const busy = Boolean(ctx && ctx.busy);
    swap.disabled = busy || !valid;
    if (hint) {
      hint.hidden = valid;
      if (!valid) hint.textContent = t("compare_swap_hint");
    }
    if (valid) swap.removeAttribute("aria-describedby");
    else swap.setAttribute("aria-describedby", "compare-swap-hint");
  }

  function applyCompareFilter(filter) {
    const ctx = activeCompare;
    if (!ctx || !ctx.data) return;
    const root = $("#compare-results");
    if (!root) return;
    const next = COMPARE_FILTERS.some((entry) => entry.key === filter) ? filter : "all";
    ctx.filter = next;
    $$(".compare-filter-btn", root).forEach((button) => {
      button.setAttribute("aria-pressed",
        button.dataset.compareFilter === next ? "true" : "false");
    });
    $$(".compare-group", root).forEach((section) => {
      section.hidden = next !== "all" && section.dataset.compareGroup !== next;
    });
    const shown = compareVisibleItems(ctx.data, next);
    const total = compareTotalItems(ctx.data);
    const count = $("#compare-match-count");
    if (count) {
      count.textContent = t("compare_match_count")
        .replace("{shown}", () => String(shown))
        .replace("{total}", () => String(total));
    }
    const empty = $("#compare-empty");
    if (empty) {
      const key = compareFilterEntry(next).emptyKey;
      empty.dataset.i18n = key;
      empty.textContent = t(key);
      empty.hidden = shown > 0;
    }
  }

  function setCompareBusy(busy) {
    const active = document.activeElement;
    if (busy && activeCompare) {
      activeCompare.focusField = active
        && (active.id === "modal-field-base" || active.id === "modal-field-target")
        ? active.id : "";
    }
    if (activeCompare) activeCompare.busy = Boolean(busy);
    const swap = $("#compare-swap");
    if (swap) {
      if (busy) {
        swap.disabled = true;
        swap.setAttribute("aria-busy", "true");
      } else {
        swap.removeAttribute("aria-busy");
      }
    }
    const ok = $("#modal-ok");
    if (ok) ok.disabled = Boolean(busy);
    [$("#modal-field-base"), $("#modal-field-target")].forEach((field) => {
      if (field) field.disabled = Boolean(busy);
    });
    const results = $("#compare-results");
    if (results) {
      if (busy) results.setAttribute("aria-busy", "true");
      else results.removeAttribute("aria-busy");
    }
    if (!busy) {
      const restoreId = activeCompare && activeCompare.focusField;
      if (activeCompare) activeCompare.focusField = "";
      if (restoreId) {
        const field = $("#" + restoreId);
        if (field && !field.disabled
            && (document.activeElement === document.body || document.activeElement === null)) {
          field.focus({ preventScroll: true });
        }
      }
      syncCompareSwapState();
    }
  }

  function renderCompareResult() {
    const ctx = activeCompare;
    if (!ctx || !ctx.data) return;
    const results = $("#compare-results");
    if (!results) return;
    const summaryPre = $("#compare-summary-text");
    if (summaryPre) summaryPre.textContent = buildCompareSummaryHeader(ctx.data);
    const groups = $("#compare-groups");
    if (groups) groups.innerHTML = compareGroupsHtml(ctx.data);
    results.hidden = false;
    $$(".compare-export-btn", $("#modal")).forEach((button) => { button.hidden = false; });
    const title = $("#modal-title");
    if (title) title.textContent = t("compare_result_title");
    const ok = $("#modal-ok");
    if (ok) {
      ok.textContent = t("close");
      ok.dataset.customLabel = "1";
    }
    const cancel = $("#modal-cancel");
    if (cancel) cancel.style.display = "none";
    applyCompareFilter("all");
  }

  function refreshCompareLanguage() {
    const ctx = activeCompare;
    const modal = $("#modal");
    if (!ctx || !modal || modal.classList.contains("hidden")) return;
    const title = $("#modal-title");
    if (title) title.textContent = t(ctx.resultShown ? "compare_result_title" : "compare_title");
    if (ctx.resultShown && ctx.data) {
      const summaryPre = $("#compare-summary-text");
      if (summaryPre) summaryPre.textContent = buildCompareSummaryHeader(ctx.data);
      applyCompareFilter(ctx.filter);
      const ok = $("#modal-ok");
      if (ok && ok.dataset.customLabel) ok.textContent = t("close");
    }
    syncCompareSwapState();
  }

  function closeCompareDialogState() {
    if (!activeCompare) return;
    activeCompare.closed = true;
    activeCompare.requestSeq += 1;
    activeCompare.filter = "all";
    activeCompare = null;
    const ok = $("#modal-ok");
    if (ok) ok.disabled = false;
    const swap = $("#compare-swap");
    if (swap) swap.removeAttribute("aria-busy");
    const results = $("#compare-results");
    if (results) results.removeAttribute("aria-busy");
  }

  async function runCompare(base, target, options = {}) {
    const ctx = activeCompare;
    const modal = $("#modal");
    if (!ctx || !modal || modal.classList.contains("hidden")) return false;
    const seq = ++ctx.requestSeq;
    setCompareBusy(true);
    try {
      const data = await api(`/api/compare?base=${encodeURIComponent(base)}`
        + `&target=${encodeURIComponent(target)}`);
      if (ctx.closed || seq !== ctx.requestSeq) return false;
      ctx.base = base;
      ctx.target = target;
      ctx.data = data;
      ctx.summary = buildCompareSummary(data);
      ctx.resultShown = true;
      ctx.filter = "all";
      if (typeof ctx.syncLocals === "function") ctx.syncLocals();
      renderCompareResult();
      setCompareBusy(false);
      if (options.restoreFocus && !ctx.closed
          && (document.activeElement === document.body || document.activeElement === null)) {
        const swap = $("#compare-swap");
        if (swap && !swap.disabled) swap.focus({ preventScroll: true });
      }
      return true;
    } catch (error) {
      if (ctx.closed || seq !== ctx.requestSeq) return false;
      setCompareBusy(false);
      const baseSel = $("#modal-field-base");
      const targetSel = $("#modal-field-target");
      if (options.revert) {
        if (baseSel) baseSel.value = options.revert.base;
        if (targetSel) targetSel.value = options.revert.target;
      } else if (ctx.resultShown) {
        if (baseSel) baseSel.value = ctx.base;
        if (targetSel) targetSel.value = ctx.target;
      }
      syncCompareSwapState();
      const detail = (error && error.message) || String(error);
      toast(detail, "error", 8000);
      if (options.restoreFocus && !ctx.closed
          && (document.activeElement === document.body || document.activeElement === null)) {
        const swap = $("#compare-swap");
        if (swap && !swap.disabled) swap.focus({ preventScroll: true });
      }
      return false;
    }
  }

  function handleCompareSwap() {
    const ctx = activeCompare;
    const swap = $("#compare-swap");
    const baseSel = $("#modal-field-base");
    const targetSel = $("#modal-field-target");
    if (!ctx || !swap || !baseSel || !targetSel || swap.disabled || ctx.busy) return;
    const base = baseSel.value;
    const target = targetSel.value;
    if (!base || !target || base === target) {
      toast(msg("请选择两个不同任务", "Pick two different jobs"), "warn");
      syncCompareSwapState();
      return;
    }
    baseSel.value = target;
    targetSel.value = base;
    syncCompareSwapState();
    runCompare(target, base, {
      restoreFocus: swap,
      revert: { base, target },
    }).catch(() => {});
  }

  function handleCompareSelectChange() {
    const ctx = activeCompare;
    if (!ctx) return;
    syncCompareSwapState();
    if (!ctx.resultShown) return;
    const baseSel = $("#modal-field-base");
    const targetSel = $("#modal-field-target");
    if (!baseSel || !targetSel) return;
    const base = baseSel.value;
    const target = targetSel.value;
    if (!base || !target || base === target) return;
    if (base === ctx.base && target === ctx.target) return;
    runCompare(base, target, {
      revert: { base: ctx.base, target: ctx.target },
    }).catch(() => {});
  }

  function compareDownloadFilename(header, base, target, format) {
    const suffix = format === "markdown" || format === "md" ? "md" : format;
    return dispositionFilename(header, `fnet-compare-${base}-${target}.${suffix}`);
  }

  function downloadBlob(filename, blob) {
    const href = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = href;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(href), 4000);
  }

  async function copyCompareSummary(text) {
    if (!text) {
      toast(msg("没有可复制的对比摘要", "No comparison summary to copy"), "warn");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      toast(t("compare_copied"), "good", 1800);
    } catch (error) {
      toast(t("compare_copy_failed"), "warn");
    }
  }

  async function downloadCompareExport(base, target, format, button) {
    if (button && button.disabled) return;
    const restoreFocus = !!button && document.activeElement === button;
    if (button) {
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    }
    try {
      const url = `/api/compare?base=${encodeURIComponent(base)}`
        + `&target=${encodeURIComponent(target)}&format=${encodeURIComponent(format)}`;
      const response = await fetch(url, { headers: { "X-Fnet-Token": TOKEN } });
      const type = response.headers.get("content-type") || "";
      if (!response.ok) {
        let message = `HTTP ${response.status}`;
        if (type.includes("application/json")) {
          try {
            const data = await response.json();
            message = data.error || message;
          } catch (error) {}
        }
        throw new Error(message);
      }
      const blob = await response.blob();
      const filename = compareDownloadFilename(
        response.headers.get("content-disposition"), base, target, format);
      downloadBlob(filename, blob);
      const toastKey = format === "csv"
        ? "compare_csv_downloaded"
        : (format === "markdown" || format === "md")
          ? "compare_markdown_downloaded"
          : "compare_html_downloaded";
      toast(t(toastKey), "good", 2000);
    } catch (error) {
      const detail = (error && error.message) || String(error);
      toast(t("compare_download_failed").replace("{error}", () => detail), "error", 7000);
    } finally {
      if (button) {
        button.disabled = false;
        button.removeAttribute("aria-busy");
        if (restoreFocus
            && (document.activeElement === document.body || document.activeElement === null)) {
          button.focus({ preventScroll: true });
        }
      }
    }
  }

  async function openCompareDialog() {
    let jobs = state.history || [];
    if (jobs.length < 2) {
      try {
        const data = await api("/api/history");
        jobs = data.jobs || [];
      } catch (error) {
        jobs = [];
      }
    }
    if (jobs.length < 2) {
      toast(msg("至少需要两个历史任务才能对比", "At least two history jobs are required"), "warn");
      return;
    }
    const options = jobs.slice(0, 50).map((job) => ({
      value: job.id,
      label: `${job.pcap_name || job.pcap || "capture"} · ${
        job.finished || job.started || job.created || ""} · ${
        String(job.id).slice(0, 8)}`,
    }));
    let base = options[1].value;
    let target = options[0].value;
    let summary = "";
    let resultShown = false;
    const pending = openModal({
      title: t("compare_title"),
      fields: [
        { name: "base", label: t("compare_base"),
          type: "select", options, value: base },
        { name: "target", label: t("compare_target"),
          type: "select", options, value: target },
      ],
      extraButtons: [
        {
          name: "compare-copy", id: "compare-copy", i18n: "compare_copy",
          ariaLabelI18n: "compare_copy", titleI18n: "compare_copy",
          className: "compare-export-btn",
          onClick: () => copyCompareSummary(summary),
        },
        {
          name: "compare-csv", id: "compare-csv", i18n: "compare_csv",
          ariaLabelI18n: "compare_csv", titleI18n: "compare_csv",
          className: "compare-export-btn",
          onClick: (button) => downloadCompareExport(base, target, "csv", button),
        },
        {
          name: "compare-html", id: "compare-html", i18n: "compare_html",
          ariaLabelI18n: "compare_html", titleI18n: "compare_html",
          className: "compare-export-btn",
          onClick: (button) => downloadCompareExport(base, target, "html", button),
        },
        {
          name: "compare-markdown", id: "compare-markdown", i18n: "compare_markdown",
          ariaLabelI18n: "compare_markdown", titleI18n: "compare_markdown",
          className: "compare-export-btn",
          onClick: (button) => downloadCompareExport(base, target, "markdown", button),
        },
      ],
      onConfirm: async () => {
        if (resultShown) return true;
        const baseSel = $("#modal-field-base");
        const targetSel = $("#modal-field-target");
        const nextBase = baseSel ? baseSel.value : "";
        const nextTarget = targetSel ? targetSel.value : "";
        if (!nextBase || !nextTarget) {
          toast(msg("请选择两个任务", "Pick two jobs"), "warn");
          return false;
        }
        if (nextBase === nextTarget) {
          toast(msg("请选择两个不同任务", "Pick two different jobs"), "warn");
          return false;
        }
        await runCompare(nextBase, nextTarget, {});
        resultShown = Boolean(activeCompare && activeCompare.resultShown);
        return false;
      },
    });
    const baseSelect = $("#modal-field-base");
    const targetSelect = $("#modal-field-target");
    if (!baseSelect || !targetSelect) {
      await pending;
      return;
    }
    const baseLabel = $('label[for="modal-field-base"]', $("#modal-body"));
    const targetLabel = $('label[for="modal-field-target"]', $("#modal-body"));
    if (baseLabel) baseLabel.dataset.i18n = "compare_base";
    if (targetLabel) targetLabel.dataset.i18n = "compare_target";
    const ctx = {
      base, target, summary, data: null, filter: "all",
      resultShown: false, busy: false, requestSeq: 0, closed: false,
    };
    ctx.syncLocals = () => {
      base = ctx.base;
      target = ctx.target;
      summary = ctx.summary;
      resultShown = ctx.resultShown;
    };
    activeCompare = ctx;
    const swapRow = document.createElement("div");
    swapRow.className = "compare-swap-row";
    swapRow.innerHTML = `<button id="compare-swap" class="ghost small compare-swap-btn"`
      + ` type="button" data-i18n="compare_swap" data-i18n-aria-label="compare_swap"`
      + ` data-i18n-title="compare_swap" aria-controls="compare-results"`
      + ` aria-label="${esc(t("compare_swap"))}" title="${esc(t("compare_swap"))}">`
      + `${esc(t("compare_swap"))}</button>`
      + `<span id="compare-swap-hint" class="compare-swap-hint muted small"`
      + ` data-i18n="compare_swap_hint">${esc(t("compare_swap_hint"))}</span>`;
    const targetField = targetSelect.closest(".field");
    if (targetField) targetField.after(swapRow);
    else $("#modal-body").appendChild(swapRow);
    const results = document.createElement("div");
    results.id = "compare-results";
    results.className = "compare-results";
    results.hidden = true;
    results.innerHTML = `<pre id="compare-summary-text" class="compare-summary"`
      + ` aria-label="${esc(t("compare_summary_label"))}"`
      + ` data-i18n-aria-label="compare_summary_label"></pre>`
      + `<div class="compare-filter-bar" role="group"`
      + ` aria-label="${esc(t("compare_filter_label"))}"`
      + ` data-i18n-aria-label="compare_filter_label">`
      + COMPARE_FILTERS.map((entry) => `<button type="button"`
        + ` class="ghost small compare-filter-btn"`
        + ` data-compare-filter="${entry.key}" aria-controls="compare-groups"`
        + ` aria-pressed="${entry.key === "all" ? "true" : "false"}"`
        + ` data-i18n="${entry.i18n}">${esc(t(entry.i18n))}</button>`).join("")
      + `</div>`
      + `<div class="compare-result-meta"><span id="compare-match-count"`
      + ` class="compare-match-count muted small" role="status"`
      + ` aria-live="polite" aria-atomic="true"></span></div>`
      + `<div id="compare-groups" class="compare-groups"></div>`
      + `<p id="compare-empty" class="compare-empty" hidden`
      + ` data-i18n="compare_empty_all"></p>`;
    swapRow.after(results);
    $$(".compare-export-btn", $("#modal")).forEach((button) => { button.hidden = true; });
    $("#compare-swap").addEventListener("click", handleCompareSwap);
    baseSelect.addEventListener("change", handleCompareSelectChange);
    targetSelect.addEventListener("change", handleCompareSelectChange);
    $$(".compare-filter-btn", results).forEach((button) => {
      button.addEventListener("click", () => {
        applyCompareFilter(button.dataset.compareFilter || "all");
      });
    });
    syncCompareSwapState();
    await pending;
  }

  async function openRulesDialog() {
    let info = { file: "", count: 0, names: [], error: "" };
    try {
      info = await api("/api/rules");
    } catch (error) {
      toast(error.message, "error", 7000);
    }
    const lines = [];
    lines.push(state.language === "en"
      ? `Loaded rules: ${info.count || 0}`
      : `已加载规则: ${info.count || 0} 条`);
    if (info.names && info.names.length) {
      lines.push(info.names.slice(0, 30).join(", "));
    }
    if (info.error) lines.push(`${state.language === "en" ? "Error" : "错误"}: ${info.error}`);
    lines.push(state.language === "en"
      ? "Leave the path empty to disable custom rules."
      : "将路径留空可关闭自定义规则。");
    const values = await openModal({
      title: state.language === "en" ? "Custom rules" : "自定义规则",
      text: lines.join("\n"),
      fields: [{
        name: "file", label: state.language === "en" ? "Rule file" : "规则文件路径",
        value: info.file || "", placeholder: "/path/to/rules.yar",
      }],
    });
    if (!values) return;
    try {
      const data = await api("/api/rules", {
        method: "POST", body: { file: values.file },
      });
      toast(state.language === "en"
        ? `Rules: ${data.count || 0}` : `规则已更新: ${data.count || 0} 条`,
        "good");
      state.meta.rules = { file: data.file || "", count: data.count || 0 };
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  async function uploadRulesFile(file) {
    if (!file) return;
    try {
      const data = await uploadFile(file, { kind: "rules" });
      toast(data.text || (state.language === "en"
        ? "Rules imported" : "规则文件已导入"), "good", 6000);
      await refreshMeta();
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  /* --------------------------------------------------------- live capture */
  let liveReturnFocus = null;

  function closeLiveDialog() {
    const modal = $("#live-modal");
    if (!modal || modal.classList.contains("hidden")) return;
    modal.classList.add("hidden");
    if (state.liveTimer) {
      clearInterval(state.liveTimer);
      state.liveTimer = null;
    }
    syncBackgroundInert();
    const restore = liveReturnFocus;
    liveReturnFocus = null;
    if (restore && restore.focus && document.contains(restore)) {
      restore.focus({ preventScroll: true });
    }
  }

  async function openLiveDialog() {
    if (!(state.meta.live && state.meta.live.available)) {
      toast(msg("实时抓包需要 tshark", "Live capture needs tshark"), "warn");
      return;
    }
    const modal = $("#live-modal");
    if (modal.classList.contains("hidden")) liveReturnFocus = document.activeElement;
    modal.classList.remove("hidden");
    syncBackgroundInert();
    const select = $("#live-interface");
    select.innerHTML = `<option value="">${esc(t("loading"))}</option>`;
    if (select) select.focus();
    try {
      const data = await api("/api/capture/interfaces");
      const interfaces = data.interfaces || [];
      select.innerHTML = interfaces.length
        ? interfaces.map((item) =>
          `<option value="${esc(item.name)}">${esc(item.name)}${
            item.description ? ` — ${esc(item.description)}` : ""}</option>`).join("")
        : `<option value="">${esc(msg("未找到可用网卡（需要抓包权限）", "No capture interface available (check permissions)"))}</option>`;
    } catch (error) {
      select.innerHTML = `<option value="">${esc(error.message)}</option>`;
    }
    await refreshLiveStatus();
    if (state.liveTimer) clearInterval(state.liveTimer);
    state.liveTimer = setInterval(refreshLiveStatus, 1200);
    if (select && !modal.contains(document.activeElement)) select.focus();
  }

  async function refreshLiveStatus() {
    const box = $("#live-status");
    if (!box || $("#live-modal").classList.contains("hidden")) return;
    try {
      const data = await api("/api/capture/status");
      const capture = data.capture || {};
      const running = !!capture.running;
      $("#live-start").disabled = running;
      $("#live-stop").disabled = !running;
      const lines = [];
      lines.push(msg(
        `状态: ${running ? "抓包中" : "已停止"}`,
        `Status: ${running ? "capturing" : "stopped"}`));
      if (capture.interface) {
        lines.push(`${msg("网卡", "Interface")}: ${capture.interface}`);
      }
      if (capture.filter) {
        lines.push(`${msg("过滤器", "Filter")}: ${capture.filter}`);
      }
      if (capture.path) {
        lines.push(`${msg("文件", "File")}: ${capture.path}`);
      }
      if (running) {
        lines.push(`${msg("已抓包", "Elapsed")}: ${
          capture.elapsed || 0}s · ${fmtSize(capture.size || 0)}`);
      } else if (capture.size) {
        lines.push(`${msg("大小", "Size")}: ${fmtSize(capture.size)}`);
      }
      if (capture.output) lines.push(capture.output.trim().slice(-800));
      box.textContent = lines.join("\n");
    } catch (error) {
      box.textContent = error.message;
    }
  }

  async function startLiveCapture() {
    const interfaceName = val("live-interface");
    if (!interfaceName) {
      toast(msg("请选择网卡", "Pick an interface"), "warn");
      return;
    }
    try {
      await api("/api/capture/start", {
        method: "POST",
        body: {
          interface: interfaceName,
          filter: val("live-filter"),
          name: val("live-name"),
        },
      });
      toast(msg("已开始抓包", "Capture started"), "good");
      await refreshLiveStatus();
    } catch (error) {
      setText("#live-status", error.message);
      toast(error.message, "error", 8000);
    }
  }

  async function stopLiveCapture() {
    try {
      const analyze = checked("live-analyze");
      const data = await api("/api/capture/stop", {
        method: "POST",
        body: {
          analyze,
          features: selectedFeatures(),
          params: collectParams(),
        },
      });
      const capture = data.capture || {};
      if (capture.path) setPcap(capture.path);
      toast(msg("抓包已停止", "Capture stopped"), "good");
      await refreshLiveStatus();
      if (analyze && data.job) {
        closeLiveDialog();
        attachJob(data.job, t("status_running"));
      }
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  /* --------------------------------------------------------------- menus */
  function closeMenus(restoreFocus = false) {
    $$(".menu.open").forEach((item) => {
      const button = item.querySelector(".menu-btn");
      if (restoreFocus && button) button.focus();
      item.classList.remove("open");
      if (button) button.setAttribute("aria-expanded", "false");
    });
  }

  function menuItems(dropdown) {
    return $$("button", dropdown).filter((button) => !button.disabled);
  }

  function openMenu(menu, focusFirst = false, focusLast = false) {
    closeMenus();
    const button = menu.querySelector(".menu-btn");
    menu.classList.add("open");
    if (button) button.setAttribute("aria-expanded", "true");
    const dropdown = menu.querySelector(".dropdown");
    if (!dropdown) return;
    const items = menuItems(dropdown);
    if (!items.length) return;
    if (focusFirst) items[0].focus();
    else if (focusLast) items[items.length - 1].focus();
  }

  function bindMenus() {
    $$(".menu-btn").forEach((button) => {
      const menu = button.parentElement;
      const dropdown = menu.querySelector(".dropdown");
      button.addEventListener("click", (event) => {
        event.stopPropagation();
        const open = menu.classList.contains("open");
        closeMenus();
        if (!open) openMenu(menu, event.detail === 0);
      });
      button.addEventListener("keydown", (event) => {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          openMenu(menu, true);
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          openMenu(menu, false, true);
        } else if (event.key === "Escape" && menu.classList.contains("open")) {
          event.preventDefault();
          closeMenus(true);
        }
      });
      if (!dropdown) return;
      dropdown.addEventListener("keydown", (event) => {
        const items = menuItems(dropdown);
        if (!items.length) return;
        const index = items.indexOf(document.activeElement);
        if (event.key === "ArrowDown") {
          event.preventDefault();
          items[(index + 1) % items.length].focus();
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          items[(index - 1 + items.length) % items.length].focus();
        } else if (event.key === "Home") {
          event.preventDefault();
          items[0].focus();
        } else if (event.key === "End") {
          event.preventDefault();
          items[items.length - 1].focus();
        } else if (event.key === "Escape") {
          event.preventDefault();
          closeMenus(true);
        } else if (event.key === "Tab") {
          closeMenus();
        }
      });
    });
    document.addEventListener("click", () => closeMenus());
    $$(".dropdown").forEach((dropdown) => {
      dropdown.addEventListener("click", (event) => event.stopPropagation());
    });
  }

  const MOBILE_QUERY = window.matchMedia("(max-width: 960px)");

  function isMobileLayout() {
    return MOBILE_QUERY.matches;
  }

  function syncSidebarAccessibility() {
    const sidebar = $("#sidebar");
    const app = $("#app");
    if (!sidebar) return;
    const mobile = isMobileLayout();
    const drawerOpen = sidebar.classList.contains("open");
    const collapsed = !!(app && app.classList.contains("sidebar-collapsed"));
    const hidden = mobile ? !drawerOpen : collapsed;
    sidebar.inert = hidden;
    if (hidden) sidebar.setAttribute("aria-hidden", "true");
    else sidebar.removeAttribute("aria-hidden");
    const toggle = $("#sidebar-toggle");
    if (toggle) {
      toggle.setAttribute("aria-expanded", String(mobile ? drawerOpen : !collapsed));
    }
  }

  function setSidebarDrawer(open) {
    const sidebar = $("#sidebar");
    const backdrop = $("#sidebar-backdrop");
    if (!sidebar) return;
    const mobile = isMobileLayout();
    const wasOpen = sidebar.classList.contains("open");
    if (!open && mobile && wasOpen) {
      const active = document.activeElement;
      if (sidebar.contains(active) || active === document.body || active === backdrop) {
        const toggle = $("#sidebar-toggle");
        if (toggle) toggle.focus();
      }
    }
    sidebar.classList.toggle("open", open);
    if (backdrop) backdrop.classList.toggle("hidden", !open);
    syncSidebarAccessibility();
    if (open && mobile && !wasOpen) {
      const target = sidebar.querySelector("#sidebar-close") || focusableIn(sidebar)[0];
      if (target) target.focus({ preventScroll: true });
    }
  }

  function closeSidebarDrawer() {
    setSidebarDrawer(false);
  }

  function toggleSidebar() {
    const sidebar = $("#sidebar");
    if (!sidebar) return;
    if (isMobileLayout()) {
      setSidebarDrawer(!sidebar.classList.contains("open"));
      return;
    }
    const app = $("#app");
    app.classList.toggle("sidebar-collapsed");
    syncSidebarAccessibility();
  }

  function bindEvents() {
    bindMenus();
    bindCommandPalette();
    $("#theme-select").addEventListener("change", (event) => {
      applyTheme(event.target.value, true);
      toast(`${msg("主题已切换", "Theme changed")}${msg("：", ": ")}${event.target.selectedOptions[0].textContent}`, "info", 1800);
    });
    const langSelect = $("#lang-select");
    if (langSelect) {
      langSelect.addEventListener("change", (event) => {
        applyLanguage(event.target.value, true);
        toast(state.language === "en" ? "Language: English" : "界面语言：中文",
          "info", 1800);
      });
    }
    $("#pause-btn").addEventListener("click", togglePause);
    $("#history-compare").addEventListener("click", () => {
      openCompareDialog().catch((error) => toast(error.message, "error", 8000));
    });
    $("#rules-input").addEventListener("change", (event) => {
      uploadRulesFile(event.target.files[0]);
      event.target.value = "";
    });
    $("#config-import-input").addEventListener("change", (event) => {
      const file = event.target.files && event.target.files[0];
      event.target.value = "";
      if (file) {
        importConfigFile(file).catch((error) => {
          const detail = (error && error.message) || String(error);
          toast(t("config_import_failed").replace("{error}", () => detail), "error", 8000);
        });
      }
    });
    $("#live-btn").addEventListener("click", () => {
      openLiveDialog().catch((error) => toast(error.message, "error", 8000));
    });
    $("#live-close").addEventListener("click", closeLiveDialog);
    $("#live-ok").addEventListener("click", closeLiveDialog);
    $("#live-start").addEventListener("click", startLiveCapture);
    $("#live-stop").addEventListener("click", stopLiveCapture);
    $("#live-modal").addEventListener("click", (event) => {
      if (event.target === $("#live-modal")) closeLiveDialog();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && state.upload) {
        cancelUpload();
        toast(msg("上传已取消", "Upload cancelled"), "warn");
      }
    });

    $("#file-input").addEventListener("change", (event) => {
      uploadFiles(event.target.files);
      event.target.value = "";
    });
    $("#drop-zone").addEventListener("click", (event) => {
      if (event.target === $("#file-input")) return;
      $("#file-input").click();
    });
    $("#drop-zone").addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      $("#file-input").click();
    });
    let dragDepth = 0;
    const isFileDrag = (event) => {
      const types = event.dataTransfer && event.dataTransfer.types;
      return !!types && Array.from(types).includes("Files");
    };
    const clearFileDrag = () => {
      dragDepth = 0;
      document.body.classList.remove("dragging-files");
      $("#drop-zone").classList.remove("drag");
    };
    window.addEventListener("dragenter", (event) => {
      if (!isFileDrag(event)) return;
      event.preventDefault();
      dragDepth += 1;
      document.body.classList.add("dragging-files");
      $("#drop-zone").classList.add("drag");
    });
    window.addEventListener("dragover", (event) => {
      if (!isFileDrag(event)) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
    });
    window.addEventListener("dragleave", (event) => {
      if (!isFileDrag(event)) return;
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) clearFileDrag();
    });
    window.addEventListener("drop", (event) => {
      if (!isFileDrag(event)) return;
      event.preventDefault();
      clearFileDrag();
      const files = Array.from(event.dataTransfer.files || []);
      if (files.length) uploadFiles(files);
    });

    $("#use-path").addEventListener("click", () => {
      const path = val("pcap-path");
      if (!path) { toast(msg("请输入服务器本地路径", "Enter a server-local path"), "warn"); return; }
      setPcap(path);
      toast(msg("已使用本地路径", "Using local path"), "good", 1600);
    });
    const samplesRoot = $("#feature-samples");
    if (samplesRoot) {
      samplesRoot.addEventListener("click", (event) => {
        const button = event.target.closest("button[data-sample-id]");
        if (!button) return;
        runSample(button.dataset.sampleId)
          .catch((error) => toast(error.message || String(error), "error", 8000));
      });
    }
    $("#pcap-path").addEventListener("keydown", (event) => {
      if (event.key === "Enter") $("#use-path").click();
    });

    $("#toggle-all").addEventListener("click", () => {
      const boxes = $$("#features input[type=checkbox]");
      const all = boxes.every((box) => box.checked);
      boxes.forEach((box) => { box.checked = !all; });
      refreshSelected();
      renderRecentFeatures();
    });
    const globalSearch = $("#global-search");
    if (globalSearch) {
      globalSearch.addEventListener("input", () => {
        state.featureSearch = globalSearch.value;
        filterFeatures();
      });
      globalSearch.addEventListener("keydown", (event) => {
        if (event.key !== "Escape") return;
        globalSearch.value = "";
        state.featureSearch = "";
        filterFeatures();
        globalSearch.blur();
      });
    }
    document.addEventListener("keydown", (event) => {
      if (event.key === "/" && !event.ctrlKey && !event.metaKey
          && !event.altKey && !visibleModal()
          && !isEditableTarget(event.target)) {
        event.preventDefault();
        if (!globalSearch) return;
        globalSearch.focus();
        globalSearch.select?.();
      }
    });
    $("#history-refresh").addEventListener("click", () => {
      loadHistory().then(() => toast(msg("任务历史已刷新", "History refreshed"), "good", 1400))
        .catch((error) => toast(error.message, "error", 7000));
    });
    const historySearch = $("#history-search");
    if (historySearch) {
      historySearch.addEventListener("input", () => {
        state.historyQuery = historySearch.value;
        renderHistory();
      });
      historySearch.addEventListener("keydown", (event) => {
        if (event.key !== "Escape" || !historySearch.value) return;
        event.preventDefault();
        clearHistorySearch(true);
      });
    }
    const historySearchClear = $("#history-search-clear");
    if (historySearchClear) {
      historySearchClear.addEventListener("click", () => clearHistorySearch(true));
    }
    const historyFeature = $("#history-feature");
    if (historyFeature) {
      historyFeature.addEventListener("change", () => {
        state.historyFeature = historyFeature.value;
        renderHistory();
      });
    }
    const historyStatus = $("#history-status");
    if (historyStatus) {
      historyStatus.addEventListener("change", () => {
        state.historyStatus = historyStatus.value;
        renderHistory();
      });
    }
    const historySort = $("#history-sort");
    if (historySort) {
      historySort.addEventListener("change", () => {
        state.historySort = historySort.value;
        renderHistory();
      });
    }
    const historyClear = $("#history-clear");
    if (historyClear) {
      historyClear.addEventListener("click", () => clearHistoryFilters(true));
    }
    $("#history").addEventListener("click", (event) => {
      if (event.target.closest("[data-history-clear]")) {
        clearHistoryFilters(true);
        return;
      }
      const button = event.target.closest("button[data-history]");
      if (!button) return;
      const id = button.dataset.id;
      const action = button.dataset.history;
      const task = action === "view" ? viewHistory(id)
        : action === "rerun" ? rerunHistory(id)
          : action === "delete" ? deleteHistory(id) : Promise.resolve();
      task.catch((error) => toast(error.message, "error", 8000));
    });
    $("#start-btn").addEventListener("click", () => {
      startJob(selectedFeatures(), collectParams());
      if (isMobileLayout()) closeSidebarDrawer();
    });
    $("#cancel-btn").addEventListener("click", cancelJob);
    $("#sidebar-toggle").addEventListener("click", toggleSidebar);
    const sidebarClose = $("#sidebar-close");
    if (sidebarClose) sidebarClose.addEventListener("click", closeSidebarDrawer);
    const sidebarBackdrop = $("#sidebar-backdrop");
    if (sidebarBackdrop) sidebarBackdrop.addEventListener("click", closeSidebarDrawer);
    if (MOBILE_QUERY.addEventListener) {
      MOBILE_QUERY.addEventListener("change", () => setSidebarDrawer(false));
    }

    $("#batch-refresh").addEventListener("click", () => {
      pollBatch();
      toast(msg("批量队列已刷新", "Batch queue refreshed"), "good", 1400);
    });
    $("#batch-clear").addEventListener("click", clearBatch);
    $("#batch-pause").addEventListener("click", toggleBatchPause);
    $("#batch-merge").addEventListener("click", () => {
      mergeBatchReport().catch((error) => toast(error.message, "error", 7000));
    });
    $("#batch-concurrency").addEventListener("change", (event) => {
      batchControl("concurrency", { concurrency: Number(event.target.value) || 1 });
    });
    $("#batch").addEventListener("click", (event) => {
      const button = event.target.closest("button[data-batch]");
      if (!button) return;
      const id = button.dataset.id;
      const task = button.dataset.batch === "view" ? Promise.resolve(viewBatchJob(id))
        : button.dataset.batch === "cancel" ? cancelBatchJob(id) : Promise.resolve();
      task.catch((error) => toast(error.message, "error", 7000));
    });
    $("#batch").addEventListener("dragstart", (event) => {
      const row = event.target.closest("tr[draggable=true]");
      if (!row) return;
      state.batch.drag = row.dataset.id;
      try {
        if (event.dataTransfer) {
          event.dataTransfer.effectAllowed = "move";
          event.dataTransfer.setData("text/plain", row.dataset.id);
        }
      } catch (error) { /* older browsers reject custom drag data */ }
      row.classList.add("dragging");
    });
    $("#batch").addEventListener("dragend", () => {
      state.batch.drag = null;
      $$("#batch tr.dragging, #batch tr.drag-over").forEach((row) =>
        row.classList.remove("dragging", "drag-over"));
    });
    $("#batch").addEventListener("dragover", (event) => {
      const row = event.target.closest("tr[draggable=true]");
      if (!row || !state.batch.drag || row.dataset.id === state.batch.drag) return;
      event.preventDefault();
      $$("#batch tr.drag-over").forEach((item) => item.classList.remove("drag-over"));
      row.classList.add("drag-over");
    });
    $("#batch").addEventListener("drop", (event) => {
      const row = event.target.closest("tr[draggable=true]");
      if (!row || !state.batch.drag) return;
      event.preventDefault();
      const ids = batchPendingIds();
      const from = ids.indexOf(state.batch.drag);
      const to = ids.indexOf(row.dataset.id);
      if (from >= 0 && to >= 0) {
        ids.splice(from, 1);
        ids.splice(to, 0, state.batch.drag);
        reorderBatch(ids).catch((error) => toast(error.message, "error", 7000));
      } else {
        toast(msg("只能调整排队中的任务顺序", "Only queued jobs can be reordered"), "warn");
      }
    });
    $("#batch").addEventListener("keydown", (event) => {
      const grip = event.target.closest(".batch-grip");
      if (!grip || (event.key !== "ArrowUp" && event.key !== "ArrowDown")) return;
      event.preventDefault();
      const id = grip.dataset.batchGrip;
      const ids = batchPendingIds();
      const from = ids.indexOf(id);
      if (from < 0) {
        toast(msg("只能调整排队中的任务顺序", "Only queued jobs can be reordered"), "warn");
        return;
      }
      const to = event.key === "ArrowUp" ? from - 1 : from + 1;
      if (to < 0 || to >= ids.length) return;
      [ids[from], ids[to]] = [ids[to], ids[from]];
      reorderBatch(ids).then(() => {
        requestAnimationFrame(() => {
          const next = Array.from(document.querySelectorAll("#batch .batch-grip"))
            .find((node) => node.dataset.batchGrip === id);
          if (next) next.focus();
        });
      }).catch((error) => toast(error.message, "error", 7000));
    });
    $("#tls-key-input").addEventListener("change", (event) => {
      uploadTlsKey(event.target.files[0]);
      event.target.value = "";
    });
    $("#viz-refresh").addEventListener("click", () => {
      loadViz().catch((error) => toast(error.message, "error", 7000));
    });
    $("#viz-buckets").addEventListener("change", () => {
      loadViz().catch((error) => toast(error.message, "error", 7000));
    });
    $("#viz-metric").addEventListener("change", renderViz);
    $("#viz-zoom-reset").addEventListener("click", () => {
      state.viz.zoom = null;
      renderTimeline();
    });
    $("#viz-export-svg").addEventListener("click", downloadSvg);
    $("#viz-export-csv").addEventListener("click", downloadTimelineCsv);
    $("#viz-export-png").addEventListener("click", () => {
      downloadPng().catch((error) => toast(error.message, "error", 7000));
    });
    $("#viz-protocols").addEventListener("click", (event) => {
      const row = event.target.closest("[data-protocol]");
      if (!row) return;
      row.focus({ preventScroll: true });
      openProtocolDetail(row.dataset.protocol);
    });
    $("#viz-protocols").addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      const row = event.target.closest("[data-protocol]");
      if (!row) return;
      event.preventDefault();
      openProtocolDetail(row.dataset.protocol);
    });
    $("#viz-topology").addEventListener("click", (event) => {
      const node = event.target.closest(".topo-node");
      if (node) filterFindingsByEndpoint(node.dataset.node);
    });
    $("#viz-topology").addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      const node = event.target.closest(".topo-node");
      if (!node) return;
      event.preventDefault();
      filterFindingsByEndpoint(node.dataset.node);
    });

    $("#log-search").addEventListener("input", debounce(reRenderLog, 180));
    $("#log-filter").addEventListener("change", reRenderLog);
    $("#log-level").addEventListener("change", reRenderLog);
    $("#auto-scroll").addEventListener("change", () => {
      const view = state.logView;
      const log = $("#log");
      if (!view || !log) return;
      if (checked("auto-scroll")) {
        if (view.pagedEnd != null) {
          view.pagedEnd = null;
          renderLogWindow({ scroll: "bottom" });
          updateLogMeta();
          return;
        }
        flushPendingLogs();
        if (view.visible.length) log.scrollTop = log.scrollHeight;
        return;
      }
      if (view.pagedEnd != null) {
        updateLogMeta();
        return;
      }
      const pending = view.rendering ? 0 : view.visible.length - view.domEnd;
      if (pending > 0) {
        if (pending > LOG_APPEND_SYNC_MAX) {
          renderLogWindow({ scroll: "keep" });
        } else {
          appendLogTail(view, { follow: false });
          updateLogMeta();
        }
      } else {
        updateLogMeta();
      }
    });
    $("#log").addEventListener("scroll", () => {
      const view = state.logView;
      if (!view) return;
      const log = $("#log");
      if (view.rendering) {
        if (view.scrollMode === "bottom" && view.autoFollow && !isLogNearBottom(log)) {
          view.autoFollow = false;
        }
        return;
      }
      if (view.pagedEnd != null) return;
      if (view.visible.length <= view.domEnd) return;
      if (!isLogNearBottom(log)) return;
      flushPendingLogs();
    });
    $("#log").addEventListener("click", (event) => {
      const link = event.target.closest(".frame-link");
      if (link) openPacket(link.dataset.frame);
    });
    $("#log-load-earlier").addEventListener("click", () => {
      const view = state.logView;
      if (!view || view.domStart <= 0) return;
      view.pagedEnd = view.domStart;
      renderLogWindow({ scroll: "bottom" });
      updateLogMeta();
    });
    $("#log-latest").addEventListener("click", () => {
      const view = state.logView;
      if (!view) return;
      view.pagedEnd = null;
      renderLogWindow({ scroll: "bottom" });
      updateLogMeta();
    });
    $("#log-new-logs").addEventListener("click", () => {
      flushPendingLogs();
    });
    $("#clear-log").addEventListener("click", () => {
      state.logs = [];
      resetLogView();
      showLogEmpty("log_cleared");
      updateLogMeta();
    });
    $("#copy-log").addEventListener("click", async () => {
      const text = logExportText();
      try {
        await navigator.clipboard.writeText(text || msg("（无日志）", "(no logs)"));
        toast(t("log_copied"), "good", 1600);
      } catch (error) {
        toast(t("log_copy_failed"), "warn");
      }
    });
    $("#download-log").addEventListener("click", () => {
      const text = logExportText();
      downloadText(`fnet-log-${Date.now()}.txt`, text || msg("（无日志）", "(no logs)"));
    });
    for (const [id, handler] of [
      ["diagnostics-copy", copyDiagnostics],
      ["diagnostics-json", downloadDiagnosticsJson],
      ["diagnostics-csv", downloadDiagnosticsCsv],
    ]) {
      const button = $("#" + id);
      if (button) button.addEventListener("click", () => handler(button));
    }

    const tabs = $$(".tab");
    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => activateTab(tab));
      tab.addEventListener("keydown", (event) => {
        let next = -1;
        if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
        else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
        else if (event.key === "Home") next = 0;
        else if (event.key === "End") next = tabs.length - 1;
        else return;
        event.preventDefault();
        const target = tabs[next];
        target.focus();
        activateTab(target);
      });
    });

    $("#findings-search").addEventListener("input", debounce(() => {
      state.findingsPage = 1;
      resetFindingsScroll();
      renderFindings();
    }, 120));
    $("#findings-kind").addEventListener("change", () => {
      state.findingsPage = 1;
      resetFindingsScroll();
      renderFindings();
    });
    $("#findings-level").addEventListener("change", () => {
      state.findingsPage = 1;
      resetFindingsScroll();
      renderFindings();
    });
    $("#findings-annotation").addEventListener("change", () => {
      state.findingsPage = 1;
      resetFindingsScroll();
      renderFindings();
    });
    $("#findings-page-size").addEventListener("change", (event) => {
      state.findingsPageSize = Number(event.target.value) || 100;
      state.findingsPage = 1;
      resetFindingsScroll();
      renderFindings();
    });
    $("#findings-refresh").addEventListener("click", () => {
      const job = packetJob();
      if (!job) { toast(msg("还没有分析任务", "No analysis job yet"), "warn"); return; }
      loadFindings(job)
        .then(() => toast(msg("分析结果已刷新", "Findings refreshed"), "good", 1400))
        .catch((error) => toast(error.message, "error", 7000));
    });
    $("#findings-copy").addEventListener("click", () => copyFindings("page"));
    $("#findings-copy-selected").addEventListener("click",
      () => copyFindings("selected"));
    const batchBar = $("#findings-batch-bar");
    if (batchBar) {
      batchBar.addEventListener("click", (event) => {
        const button = event.target.closest("[data-ann-batch]");
        if (!button || button.disabled) return;
        const action = button.dataset.annBatch || "";
        batchAnnotate(action === "clear" ? "" : action, button);
      });
    }
    const findingsJson = $("#findings-json");
    if (findingsJson) {
      findingsJson.addEventListener("click", () => {
        downloadFindingsJson(findingsJson);
      });
    }
    const columnsBtn = $("#findings-columns-btn");
    if (columnsBtn) {
      columnsBtn.addEventListener("click", () => {
        const panel = $("#findings-columns");
        const hidden = panel.classList.toggle("hidden");
        columnsBtn.setAttribute("aria-expanded", String(!hidden));
      });
    }
    $("#findings-columns").addEventListener("change", (event) => {
      const box = event.target.closest("input[data-column]");
      if (!box) return;
      if (box.checked) state.findingsHidden.delete(box.dataset.column);
      else state.findingsHidden.add(box.dataset.column);
      saveFindingsColumns();
    });
    $("#findings-jump").addEventListener("click", () => {
      const frame = Number(val("findings-frame-jump"));
      if (!frame) { toast(msg("请输入帧号", "Enter a frame number"), "warn"); return; }
      openPacket(frame);
    });
    $("#findings-frame-jump").addEventListener("keydown", (event) => {
      if (event.key === "Enter") $("#findings-jump").click();
    });
    $("#findings-pager").addEventListener("click", (event) => {
      const button = event.target.closest("button[data-page]");
      if (!button || button.disabled) return;
      const action = button.dataset.pagerAction || "";
      state.findingsPage = Number(button.dataset.page) || 1;
      resetFindingsScroll();
      renderFindings();
      restorePagerFocus(action);
    });
    const findingsBox = $("#findings");
    if (findingsBox) {
      findingsBox.addEventListener("scroll", () => {
        if (!state.findingsVirtual || findingsScrollRaf) return;
        findingsScrollRaf = requestAnimationFrame(() => {
          findingsScrollRaf = null;
          renderVirtualRows();
        });
      }, { passive: true });
    }
    window.addEventListener("resize", debounce(() => {
      if (state.findingsVirtual) renderVirtualRows(true);
    }, 120));
    $("#findings").addEventListener("click", (event) => {
      const frame = event.target.closest(".frame-link");
      if (frame) {
        event.stopPropagation();
        openPacket(frame.dataset.frame);
        return;
      }
      const selectPage = event.target.closest("#findings-select-page");
      if (selectPage) {
        pageSlice(state.findingsVisible).items.forEach((item) => {
          if (selectPage.checked) state.findingsSelected.add(String(item.seq));
          else state.findingsSelected.delete(String(item.seq));
        });
        applySelectionToRenderedRows();
        updateSelectionIndicators();
        return;
      }
      const select = event.target.closest(".finding-select");
      if (select) {
        const seq = String(select.dataset.seq);
        if (select.checked) state.findingsSelected.add(seq);
        else state.findingsSelected.delete(seq);
        select.closest("tr").classList.toggle("selected", select.checked);
        updateSelectionIndicators();
        return;
      }
      const selectCell = event.target.closest("td.select-cell");
      if (selectCell) {
        const box = selectCell.querySelector(".finding-select");
        if (box) {
          box.checked = !box.checked;
          const seq = String(box.dataset.seq);
          if (box.checked) state.findingsSelected.add(seq);
          else state.findingsSelected.delete(seq);
          box.closest("tr").classList.toggle("selected", box.checked);
          updateSelectionIndicators();
        }
        return;
      }
      const header = event.target.closest("th[data-sort]");
      if (header) {
        const key = header.dataset.sort;
        const sort = state.findingsSort;
        // 三态循环：升序 → 降序 → 回到默认时间排序（null）。
        state.findingsSort = !sort || sort.key !== key
          ? { key, dir: 1 }
          : sort.dir === 1 ? { key, dir: -1 } : null;
        state.findingsPage = 1;
        resetFindingsScroll();
        renderFindings();
        return;
      }
      const row = event.target.closest("tr[data-seq]");
      if (row) showFinding(row.dataset.seq);
    });
    $("#findings").addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      const header = event.target.closest("th[data-sort]");
      if (header) {
        event.preventDefault();
        header.click();
        return;
      }
      if (event.target.closest(".frame-link, input, button, a")) return;
      const row = event.target.closest("tr[data-seq]");
      if (!row) return;
      event.preventDefault();
      showFinding(row.dataset.seq);
    });
    // Flag 汇总条：复制按钮优先，其次点击 chip 打开对应 finding；
    // 只有 extra.flags 兜底出来的 chip 没有 seq，点击时退化为复制。
    const flagBar = $("#flag-bar");
    if (flagBar) {
      flagBar.addEventListener("click", (event) => {
        const copy = event.target.closest("[data-flag-copy]");
        if (copy) {
          copyFlagText(copy.dataset.flagCopy);
          return;
        }
        const chip = event.target.closest(".flag-chip");
        if (!chip) return;
        if (chip.dataset.flagSeq) showFinding(chip.dataset.flagSeq);
        else copyFlagText(chip.textContent || "");
      });
    }

    $("#decode-btn").addEventListener("click", runDecode);
    $("#copy-decode").addEventListener("click", async () => {
      if (!state.decodeText) {
        toast(msg("请先解码", "Decode some text first"), "warn", 2000);
        return;
      }
      try {
        await navigator.clipboard.writeText(state.decodeText);
        toast(msg("解码结果已复制", "Decoded result copied"), "good", 1600);
      } catch (error) {
        toast(msg("复制失败，请手动选择文本", "Copy failed; select the text manually"), "warn");
      }
    });
    bindTextTools();

    // Settings persistence.
    ["webshell_mode", "webshell_password", "webshell_filter", "shiro_mode",
      "shiro_remember", "shiro_key", "shiro_enctype", "winrm_auth",
      "winrm_ntlm", "winrm_password", "winrm_port", "sql_regex",
      "sql_success", "sql_compare", "sql_time_threshold", "sql_char",
      "sql_reverse", "sql_post_only", "sql_log", "keywords", "auto_regex", "post_only",
      "decode_aux", "wordlist"].forEach((id) => {
      const el = $("#" + id);
      if (!el) return;
      el.addEventListener("change", saveLocalSettings);
    });

    document.addEventListener("keydown", (event) => {
      const activeModal = visibleModal();
      if (event.key === "Escape") {
        if (activeModal) {
          if (activeModal.id === "modal") closeModal();
          else if (activeModal.id === "packet-modal") closePacket();
          else if (activeModal.id === "live-modal") closeLiveDialog();
          else if (activeModal.id === "command-palette") closeCommandPalette();
          return;
        }
        if (state.viz.cancelDrag) { state.viz.cancelDrag(); return; }
        if ($(".menu.open")) { closeMenus(true); return; }
        if (isMobileLayout() && $("#sidebar")?.classList.contains("open")) {
          closeSidebarDrawer();
        }
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.shiftKey && !event.altKey
          && !event.isComposing
          && (event.key.toLowerCase() === "p" || event.code === "KeyP")) {
        event.preventDefault();
        if (!activeModal) openCommandPalette();
        else if (activeModal.id === "command-palette") {
          const input = $("#command-input");
          if (input) { input.focus(); input.select?.(); }
        }
        return;
      }
      if (activeModal) return;
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "enter") {
        event.preventDefault();
        $("#start-btn").click();
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        if (globalSearch) {
          globalSearch.focus();
          globalSearch.select?.();
        }
        return;
      }
      if (event.key === "?" && !event.ctrlKey && !event.metaKey && !event.altKey
          && !event.isComposing && !isEditableTarget(event.target)) {
        event.preventDefault();
        openShortcutsHelp();
      }
    });

    $$(".dropdown button[data-action]").forEach((button) => {
      button.addEventListener("click", () => {
        closeMenus(true);
        handleAction(button.dataset.action, button.dataset, button);
      });
    });
    $$(".dropdown button[data-setting]").forEach((button) => {
      button.addEventListener("click", () => {
        closeMenus(true);
        openSettingDialog(button.dataset.setting);
      });
    });
    $$(".dropdown button[data-plugin]").forEach((button) => {
      button.addEventListener("click", () => {
        closeMenus(true);
        runPlugin(button.dataset.plugin);
      });
    });
  }

  function debounce(fn, delay) {
    let timer = null;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), delay);
    };
  }

  function switchTab(name) {
    let activeTab = null;
    $$(".tab").forEach((tab) => {
      const active = tab.dataset.tab === name;
      if (active) activeTab = tab;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
    });
    $$(".tab-panel").forEach((panel) => {
      const active = panel.id === `tab-${name}`;
      panel.classList.toggle("active", active);
      panel.hidden = !active;
    });
    const strip = activeTab && activeTab.parentElement;
    if (strip && strip.scrollWidth > strip.clientWidth) {
      const tabRect = activeTab.getBoundingClientRect();
      const stripRect = strip.getBoundingClientRect();
      if (tabRect.left < stripRect.left + 4) {
        strip.scrollLeft -= stripRect.left + 4 - tabRect.left;
      } else if (tabRect.right > stripRect.right - 4) {
        strip.scrollLeft += tabRect.right - stripRect.right + 4;
      }
    }
  }

  function activateTab(tab) {
    if (!tab) return;
    switchTab(tab.dataset.tab);
    if (isMobileLayout()) closeSidebarDrawer();
    if (tab.dataset.tab === "history") {
      loadHistory().catch((error) => toast(error.message, "error", 7000));
    }
    if (tab.dataset.tab === "findings") {
      if (state.jobId && state.findingsJob !== state.jobId) {
        loadFindings(state.jobId, { quiet: true });
      } else if (state.findingsVirtual) {
        requestAnimationFrame(() => {
          if (state.findingsVirtual) renderVirtualRows(true);
        });
      }
    }
    if (tab.dataset.tab === "batch") {
      pollBatch();
    }
    if (tab.dataset.tab === "viz") {
      loadViz().catch((error) => toast(error.message, "error", 7000));
    }
  }

  /* ------------------------------------------------------------- actions */
  async function handleAction(action, dataset = {}, trigger = null) {
    try {
      if (action === "pick-file") { $("#file-input").click(); return; }
      if (action === "export_config") { await exportConfig(); return; }
      if (action === "import_config") {
        configImportReturnFocus = trigger || document.activeElement;
        const input = $("#config-import-input");
        if (input) {
          input.value = "";
          input.click();
        }
        return;
      }
      if (action === "shutdown") {
        if (!confirm(msg("确定要停止 Fnet WebUI 服务吗？", "Stop the Fnet WebUI service?"))) return;
        await api("/api/shutdown", { method: "POST", body: {} });
        document.body.innerHTML =
          '<div style="padding:40px;font-family:system-ui;color:#ccc;background:#1e2228;min-height:100vh">' +
          `<h2>${esc(msg("Fnet 服务已停止", "Fnet service stopped"))}</h2>` +
          `<p>${esc(msg("可以关闭此页面，或在终端重新运行 fnet。", "You can close this page, or run fnet in a terminal again."))}</p></div>`;
        return;
      }
      if (action === "about") { switchTab("about"); return; }
      if (action === "command-palette") { openCommandPalette(); return; }
      if (action === "shortcuts") { openShortcutsHelp(); return; }
      if (action === "open-source") { switchTab("about"); return; }
      if (action === "github" || action === "open-url") {
        const url = dataset.url || "https://github.com/fyfhcgch/Fnet";
        await api("/api/action", { method: "POST", body: { action: "open_url", url } });
        toast(msg("已在浏览器中打开项目仓库", "Opened the project repository in your browser"), "good");
        return;
      }
      if (action === "report-view") {
        if (!state.jobId) { toast(msg("还没有分析任务", "No analysis job yet"), "warn"); return; }
        window.open(reportUrl(state.jobId, "html", true), "_blank", "noopener");
        return;
      }
      if (action === "report-export") {
        if (!state.jobId) { toast(msg("还没有分析任务", "No analysis job yet"), "warn"); return; }
        const catalog = reportCatalog();
        if (!catalog.length) {
          toast(msg("当前版本没有可导出的报告章节", "No report sections available in this build"), "warn");
          return;
        }
        const values = await openModal({
          title: msg("导出分析报告", "Export analysis report"),
          fields: [
            {
              name: "format", label: msg("格式", "Format"), type: "select", value: "html",
              options: [
                { value: "html", label: msg("HTML（可直接打印为 PDF）", "HTML (printable to PDF)") },
                { value: "markdown", label: "Markdown" },
              ],
            },
            {
              name: "sections", label: msg("包含章节", "Sections"), type: "checkboxes",
              value: state.reportSections,
              options: catalog.map((item) => ({ value: item.key, label: item.title })),
            },
          ],
          okText: msg("导出", "Export"),
        });
        if (!values) return;
        const sections = Array.isArray(values.sections) ? values.sections : [];
        if (!sections.length) {
          toast(msg("请至少选择一个报告章节", "Select at least one report section"), "warn");
          return;
        }
        saveReportSections(sections);
        window.location.href = reportUrl(state.jobId, values.format || "html");
        toast(msg("报告已开始下载", "Report download started"), "good", 2400);
        return;
      }
      if (action === "download-report") {
        if (!state.jobId) { toast(msg("还没有分析任务", "No analysis job yet"), "warn"); return; }
        const url = `/api/download?job=${encodeURIComponent(state.jobId)}&path=report.txt&token=${encodeURIComponent(TOKEN)}`;
        window.location.href = url;
        return;
      }
      if (action === "save_config") {
        const data = await api("/api/action", { method: "POST", body: { action } });
        toast(data.text || msg("配置已保存", "Configuration saved"), "good");
        return;
      }
      if (action === "reload_config") {
        const data = await api("/api/action", { method: "POST", body: { action } });
        toast(data.text || msg("配置已重载", "Configuration reloaded"), "good");
        state.meta.config = data.config || state.meta.config;
        return;
      }
      if (action === "open_log") {
        const data = await api("/api/action", { method: "POST", body: { action } });
        toast(data.text || msg("已打开日志目录", "Opened log directory"), "info");
        return;
      }
      if (action === "maintenance") {
        await openMaintenanceDialog(trigger);
        return;
      }
      if (action === "plugin_add") {
        const values = await openModal({
          title: msg("添加自定义工具", "Add custom tool"),
          fields: [
            { name: "name", label: msg("工具名称", "Tool name"), placeholder: msg("例如 mytool", "e.g. mytool") },
            { name: "command", label: msg("命令", "Command"), placeholder: msg("例如 /usr/bin/mytool --arg", "e.g. /usr/bin/mytool --arg") },
          ],
        });
        if (!values) return;
        const data = await api("/api/action", {
          method: "POST",
          body: { action: "plugin_add", ...values },
        });
        toast(data.text || msg("已添加工具", "Tool added"), "good");
        await refreshMeta();
        return;
      }
      if (action === "plugin_manage") {
        const userTools = (state.plugins || []).filter((item) => item.source === "user");
        if (!userTools.length) { toast(msg("还没有自定义工具", "No custom tools yet"), "info"); return; }
        const values = await openModal({
          title: msg("管理自定义工具", "Manage custom tools"),
          fields: [{
            name: "name", label: msg("选择要移除的工具", "Tool to remove"), type: "select",
            options: userTools.map((item) => ({ value: item.key, label: `${item.name} — ${item.target}` })),
          }],
          okText: msg("移除", "Remove"),
        });
        if (!values) return;
        const data = await api("/api/action", {
          method: "POST", body: { action: "plugin_remove", name: values.name },
        });
        toast(data.ok ? msg("已移除", "Removed") : msg("未找到工具", "Tool not found"), data.ok ? "good" : "warn");
        await refreshMeta();
        return;
      }
      if (action === "update_check") {
        const data = await api("/api/action", { method: "POST", body: { action } });
        await openModal({ title: msg("检查更新", "Check for updates"), text: data.text, hideCancel: true });
        return;
      }
      if (action === "run_webshell") {
        await startJob(["webshell.decrypt"], collectParams(), msg("Webshell 解密", "Webshell decrypt"));
        return;
      }
      if (action === "http_login") {
        if (!state.pcap) { toast(msg("请先选择抓包文件", "Choose a capture file first"), "warn"); return; }
        const data = await api("/api/action", {
          method: "POST", body: { action, pcap: state.pcap },
        });
        attachJob(data.job, msg("HTTP 登录识别", "HTTP login detection"));
        return;
      }
      if (action === "protocol_credentials" || action === "protocol_smb2") {
        const handler = action === "protocol_smb2"
          ? "protocols.smb2" : "protocols.credentials";
        const label = action === "protocol_smb2"
          ? msg("SMB2 文件与 NTLM 认证", "SMB2 files and NTLM auth")
          : msg("多协议凭据提取", "Multi-protocol credential extraction");
        await startJob([handler], collectParams(), label);
        return;
      }
      if (action === "protocol_detect") {
        await startJob(["protocols.detect"], collectParams(),
          msg("协议自动识别", "Automatic protocol detection"));
        return;
      }
      if (action === "flag_deep") {
        await startJob(["text_scan.deep"], collectParams(),
          msg("深度 flag 扫描", "Deep flag scan"));
        return;
      }
      if (action === "forensics_correlate") {
        await startJob(["forensics.correlate"], collectParams(),
          msg("跨协议凭据关联", "Cross-protocol credential correlation"));
        return;
      }
      if (action === "forensics_timeline") {
        await startJob(["forensics.timeline"], collectParams(),
          msg("认证时间线", "Authentication timeline"));
        return;
      }
      if (action === "upload-tls-keylog" || action === "upload-tls-key") {
        state.tlsKeyKind = action === "upload-tls-key" ? "key" : "keylog";
        $("#tls-key-input").accept = state.tlsKeyKind === "key"
          ? ".key,.pem,.crt,.txt" : ".log,.txt,.key,.pem";
        $("#tls-key-input").click();
        return;
      }
      if (action === "rules_settings") {
        await openRulesDialog();
        return;
      }
      if (action === "upload-rules") {
        $("#rules-input").click();
        return;
      }
      if (["export_objects", "carve", "repair", "etl"].includes(action)) {
        if (!state.pcap) { toast(msg("请先选择抓包文件", "Choose a capture file first"), "warn"); return; }
        toast(msg("正在执行，请稍候…", "Running, please wait…"), "info");
        const body = { action, pcap: state.pcap };
        if (action === "etl") body.pcap = state.pcap;
        const data = await api("/api/action", { method: "POST", body });
        appendSystem(data.text || msg("操作完成", "Operation completed"), data.ok ? "good" : "error");
        switchTab("log");
        toast(data.ok ? msg("操作完成", "Operation completed")
          : msg("操作失败", "Operation failed"), data.ok ? "good" : "error");
        return;
      }
      if (action === "stats") {
        if (!state.pcap) { toast(msg("请先选择抓包文件", "Choose a capture file first"), "warn"); return; }
        toast(msg("正在统计…", "Computing statistics…"), "info");
        const data = await api("/api/action", {
          method: "POST", body: { action: "stats", sub: dataset.sub, pcap: state.pcap },
        });
        appendSystem(data.text || msg("统计完成", "Statistics completed"), data.ok ? "good" : "error");
        switchTab("log");
        return;
      }
      toast(msg(`未知操作：${action}`, `Unknown action: ${action}`), "warn");
    } catch (error) {
      toast(error.message, "error", 8000);
    }
  }

  async function refreshMeta() {
    const meta = await api("/api/meta");
    state.meta.plugins = meta.plugins;
    state.plugins = meta.plugins;
    state.meta.tools = meta.tools;
    renderTools(meta.tools);
  }

  async function runPlugin(key) {
    try {
      if (!state.pcap && !["cyberchef"].includes(key)) {
        toast(msg("请先选择抓包文件", "Choose a capture file first"), "warn");
        return;
      }
      toast(msg(`正在运行 ${key}…`, `Running ${key}…`), "info");
      const data = await api("/api/action", {
        method: "POST",
        body: { action: "plugin_run", key, target: state.pcap },
      });
      appendSystem(data.text || msg("工具执行完成", "Tool finished"), "good");
      switchTab("log");
      if (key === "cyberchef") toast(msg("已在浏览器中打开 CyberChef", "Opened CyberChef in your browser"), "good");
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  /* ------------------------------------------------------------ settings */
  const SETTING_META = {
    tls_keylog: { section: "paths", label: ["TLS keylog 文件路径", "TLS keylog file path"], placeholder: "/path/to/sslkeylog.log" },
    cobaltstrike_keys: { section: "paths", label: ["Cobalt Strike beacon keys / minidump 路径", "Cobalt Strike beacon keys / minidump path"], placeholder: "/path/to/.cobaltstrike.beacon_keys" },
    rdp_private_key: { section: "paths", label: ["RDP 私钥或 Key log 路径", "RDP private key or key log path"], placeholder: "/path/to/rdp.key" },
    antsword_rsa_public_key: { section: "paths", label: ["AntSword RSA 公钥路径", "AntSword RSA public key path"], placeholder: "/path/to/public.pem" },
    passwddir: { section: "config", label: ["暴力破解字典路径", "Brute-force wordlist path"], placeholder: "/usr/share/wordlists/rockyou.txt" },
    javapath: { section: "config", label: ["Java 可执行文件路径", "Java executable path"], placeholder: "/usr/bin/java" },
    tshark: { section: "config", label: ["tshark 路径", "tshark path"], placeholder: "/usr/bin/tshark" },
  };

  async function openSettingDialog(key) {
    const meta = SETTING_META[key];
    if (!meta) return;
    const snapshot = state.meta.config || {};
    const current = (snapshot[meta.section] || {})[key] || "";
    const label = msg(meta.label[0], meta.label[1]);
    const values = await openModal({
      title: label,
      fields: [{ name: "value", label, value: current, placeholder: meta.placeholder }],
    });
    if (!values) return;
    await saveConfig(meta.section, { [key]: values.value });
    state.meta.config[meta.section] = state.meta.config[meta.section] || {};
    state.meta.config[meta.section][key] = values.value;
    toast(msg("设置已保存", "Setting saved"), "good");
    if (key === "tshark") await refreshMeta();
  }

  async function saveConfig(section, values) {
    const data = await api("/api/config", {
      method: "POST", body: { section, values },
    });
    if (data.config) state.meta.config = data.config;
  }

  /* ------------------------------------------------------ config transfer */
  const CONFIG_EXPORT_FORMAT = "fnet-config";
  const CONFIG_EXPORT_FORMAT_VERSION = 1;
  const CONFIG_SECTIONS = ["config", "paths", "plugins"];
  const CONFIG_EXPORT_META_KEYS = ["format", "format_version", "exported_at", "version"];
  const CONFIG_IMPORT_MAX_BYTES = 1024 * 1024;
  let configImportReturnFocus = null;

  function isPlainObject(value) {
    return !!value && typeof value === "object" && !Array.isArray(value);
  }

  function configExportTimestamp(date = new Date()) {
    const pad = (value) => String(value).padStart(2, "0");
    return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}`
      + `-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
  }

  function buildConfigExport(snapshot) {
    const data = isPlainObject(snapshot) ? snapshot : {};
    return {
      format: CONFIG_EXPORT_FORMAT,
      format_version: CONFIG_EXPORT_FORMAT_VERSION,
      exported_at: new Date().toISOString(),
      version: String((state.meta && state.meta.version) || window.FNET_VERSION || ""),
      config: isPlainObject(data.config) ? data.config : {},
      paths: isPlainObject(data.paths) ? data.paths : {},
      plugins: isPlainObject(data.plugins) ? data.plugins : {},
    };
  }

  function downloadConfigExport(payload) {
    const json = JSON.stringify(payload, null, 2) + "\n";
    downloadText(`fnet-config-${configExportTimestamp()}.json`, json,
      "application/json;charset=utf-8");
  }

  function configExportHtml() {
    const rows = CONFIG_SECTIONS.map((section) => `<li class="config-transfer-section">
      <span class="config-transfer-section-name">${esc(section)}</span>
    </li>`).join("");
    return `<div class="config-transfer" role="group"
      aria-label="${esc(t("config_export_title"))}">
      <p class="config-transfer-warning" role="note">${esc(t("config_export_warning"))}</p>
      <ul class="config-transfer-sections"
          aria-label="${esc(t("config_export_sections_aria"))}">${rows}</ul>
    </div>`;
  }

  async function exportConfig() {
    let exported = false;
    await openModal({
      title: t("config_export_title"),
      html: configExportHtml(),
      okText: t("config_export_confirm"),
      onConfirm: async (values, okButton) => {
        const idleLabel = t("config_export_confirm");
        okButton.textContent = t("config_export_busy");
        try {
          const snapshot = await api("/api/config");
          const payload = buildConfigExport(snapshot);
          downloadConfigExport(payload);
          exported = true;
          return true;
        } catch (error) {
          const detail = (error && error.message) || String(error);
          toast(t("config_export_failed").replace("{error}", () => detail), "error", 8000);
          return false;
        } finally {
          okButton.textContent = idleLabel;
        }
      },
    });
    if (exported) toast(t("config_export_done"), "good", 6000);
  }

  function configImportErrorText(result) {
    const section = () => result.detail || "";
    const key = () => result.detail || "";
    if (result.code === "not_object") return t("config_import_err_not_object");
    if (result.code === "unknown_section") {
      return t("config_import_err_unknown_section").replace("{section}", section);
    }
    if (result.code === "section_not_object") {
      return t("config_import_err_section_object").replace("{section}", section);
    }
    if (result.code === "empty_key") {
      return t("config_import_err_empty_key").replace("{section}", section);
    }
    if (result.code === "invalid_value") {
      return t("config_import_err_value").replace("{key}", key);
    }
    if (result.code === "no_sections") return t("config_import_err_no_sections");
    if (result.code === "no_keys") return t("config_import_err_no_keys");
    return t("config_import_err_invalid");
  }

  function validateConfigImport(data) {
    if (!isPlainObject(data)) return { ok: false, code: "not_object" };
    const sections = [];
    let totalKeys = 0;
    for (const name of Object.keys(data)) {
      if (CONFIG_EXPORT_META_KEYS.includes(name)) continue;
      if (!CONFIG_SECTIONS.includes(name)) {
        return { ok: false, code: "unknown_section", detail: name };
      }
      const raw = data[name];
      if (!isPlainObject(raw)) {
        return { ok: false, code: "section_not_object", detail: name };
      }
      const values = {};
      for (const [key, value] of Object.entries(raw)) {
        if (!key.trim()) {
          return { ok: false, code: "empty_key", detail: name };
        }
        if (typeof value === "string") values[key] = value;
        else if (typeof value === "boolean") values[key] = value ? "true" : "false";
        else if (typeof value === "number" && Number.isFinite(value)) values[key] = String(value);
        else {
          return { ok: false, code: "invalid_value", detail: `${name}.${key}` };
        }
      }
      const count = Object.keys(values).length;
      sections.push({ name, values, count });
      totalKeys += count;
    }
    if (!sections.length) return { ok: false, code: "no_sections" };
    if (!totalKeys) return { ok: false, code: "no_keys" };
    sections.sort((a, b) => CONFIG_SECTIONS.indexOf(a.name) - CONFIG_SECTIONS.indexOf(b.name));
    return { ok: true, sections, totalKeys };
  }

  function configImportPreviewHtml(validation, fileName) {
    const rows = validation.sections.map((section) => `<li class="config-transfer-section">
      <span class="config-transfer-section-name">${esc(section.name)}</span>
      <span class="config-transfer-section-count">${esc(t("config_import_keys").replace("{count}", () => String(section.count)))}</span>
    </li>`).join("");
    const total = t("config_import_total")
      .replace("{sections}", () => String(validation.sections.length))
      .replace("{keys}", () => String(validation.totalKeys));
    return `<div class="config-transfer" role="group"
      aria-label="${esc(t("config_import_preview_aria"))}">
      <p class="config-transfer-warning" role="note">${esc(t("config_import_warning"))}</p>
      <p class="config-transfer-meta">${esc(t("config_import_file").replace("{file}", () => fileName || ""))}</p>
      <ul class="config-transfer-sections"
          aria-label="${esc(t("config_import_sections_aria"))}">${rows}</ul>
      <p class="config-transfer-total">${esc(total)}</p>
    </div>`;
  }

  async function saveConfigSections(sections) {
    let okCount = 0;
    const failures = [];
    for (const section of sections) {
      try {
        const data = await api("/api/config", {
          method: "POST",
          body: { section: section.name, values: section.values },
        });
        if (data.config && state.meta) state.meta.config = data.config;
        okCount += 1;
      } catch (error) {
        failures.push({
          section: section.name,
          error: (error && error.message) || String(error),
        });
      }
    }
    if (!failures.length) {
      return { ok: true, okCount, total: sections.length };
    }
    const detail = failures.map((item) =>
      t("config_import_failure_item")
        .replace("{section}", () => item.section)
        .replace("{error}", () => item.error))
      .join(t("config_import_failure_sep"));
    const message = t("config_import_partial")
      .replace("{ok}", () => String(okCount))
      .replace("{total}", () => String(sections.length))
      .replace("{detail}", () => detail);
    return { ok: false, okCount, total: sections.length, message };
  }

  function syncConfigSettingsInputs(snapshot) {
    const cfg = (snapshot && snapshot.config) || {};
    LOCAL_IDS.forEach((id) => {
      if (!(id in cfg)) return;
      const el = $("#" + id);
      if (!el) return;
      const value = String(cfg[id] ?? "");
      if (el.type === "checkbox") el.checked = /^(1|true|yes|on)$/i.test(value.trim());
      else el.value = value;
    });
  }

  async function refreshConfigAfterImport() {
    const meta = await api("/api/meta");
    state.meta = { ...(state.meta || {}), ...meta };
    state.plugins = meta.plugins;
    renderTools(meta.tools);
    applyMeta(state.meta);
    syncConfigSettingsInputs(meta.config);
    if (meta.language) applyLanguage(meta.language);
    if (meta.theme) applyTheme(meta.theme);
    setText("#user-dir", (meta.paths && meta.paths.user) || "");
    updateStatusBar();
    renderRuntime();
  }

  function restoreConfigTransferFocus() {
    const active = document.activeElement;
    if (active && active !== document.body && active !== document.documentElement) return;
    const trigger = configImportReturnFocus;
    const menuButton = trigger && trigger.closest
      ? trigger.closest(".menu")?.querySelector(".menu-btn") : null;
    const target = menuButton
      || (trigger && trigger.focus ? trigger : $("#menu-settings .menu-btn"));
    if (target && target.focus) target.focus({ preventScroll: true });
  }

  async function importConfigFile(file) {
    if (!file) return;
    if (file.size > CONFIG_IMPORT_MAX_BYTES) {
      restoreConfigTransferFocus();
      toast(t("config_import_too_large"), "error", 7000);
      return;
    }
    let text;
    try {
      text = await file.text();
    } catch (error) {
      restoreConfigTransferFocus();
      const detail = (error && error.message) || String(error);
      toast(t("config_import_read_failed").replace("{error}", () => detail), "error", 8000);
      return;
    }
    if (new Blob([text]).size > CONFIG_IMPORT_MAX_BYTES) {
      restoreConfigTransferFocus();
      toast(t("config_import_too_large"), "error", 7000);
      return;
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (error) {
      restoreConfigTransferFocus();
      const detail = (error && error.message) || String(error);
      toast(t("config_import_invalid_json").replace("{error}", () => detail), "error", 9000);
      return;
    }
    const validation = validateConfigImport(parsed);
    if (!validation.ok) {
      restoreConfigTransferFocus();
      toast(configImportErrorText(validation), "error", 9000);
      return;
    }
    let outcome = null;
    await openModal({
      title: t("config_import_title"),
      html: configImportPreviewHtml(validation, file.name || "config.json"),
      okText: t("config_import_confirm"),
      returnFocus: configImportReturnFocus || $("#menu-settings .menu-btn"),
      onConfirm: async (values, okButton) => {
        const idleLabel = t("config_import_confirm");
        okButton.textContent = t("config_import_busy");
        try {
          outcome = await saveConfigSections(validation.sections);
          return true;
        } finally {
          okButton.textContent = idleLabel;
        }
      },
    });
    if (!outcome) return;
    if (outcome.ok) {
      try {
        await refreshConfigAfterImport();
        toast(t("config_import_done")
          .replace("{sections}", () => String(validation.sections.length))
          .replace("{keys}", () => String(validation.totalKeys)), "good", 6000);
      } catch (error) {
        const detail = (error && error.message) || String(error);
        toast(t("config_refresh_failed").replace("{error}", () => detail), "warn", 8000);
      }
    } else {
      if (outcome.okCount > 0) {
        try { await refreshConfigAfterImport(); } catch (error) {}
      }
      toast(outcome.message, "error", 10000);
    }
  }

  /* --------------------------------------------------------------- modal */
  let modalResolve = null;
  let modalReturnFocus = null;
  let modalConfirmHandler = null;
  let modalBusy = false;

  function visibleModal() {
    return ["#modal", "#packet-modal", "#live-modal", "#command-palette"]
      .map((selector) => $(selector))
      .find((node) => node && !node.classList.contains("hidden")) || null;
  }

  function focusableIn(root) {
    if (!root) return [];
    return $$('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])', root)
      .filter((node) => !node.disabled && !node.hidden
        && node.getAttribute("aria-hidden") !== "true"
        && getComputedStyle(node).visibility !== "hidden"
        && node.getClientRects().length > 0);
  }

  function syncBackgroundInert() {
    const app = $("#app");
    if (!app) return;
    const modal = visibleModal();
    app.inert = !!modal;
    if (modal) app.setAttribute("aria-hidden", "true");
    else app.removeAttribute("aria-hidden");
  }

  function trapFocus(container, event) {
    const focusables = focusableIn(container);
    if (!focusables.length) {
      event.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (!container.contains(active) || !focusables.includes(active)) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
      return;
    }
    if (event.shiftKey && active === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && active === last) {
      event.preventDefault();
      first.focus();
    }
  }

  const SHORTCUT_GROUPS = [
    {
      id: "shortcuts-group-global",
      titleKey: "shortcuts_group_global",
      rows: [
        { keys: "Ctrl / Cmd + K", descKey: "shortcuts_global_search" },
        { keys: "/", descKey: "shortcuts_global_search_slash" },
        { keys: "Ctrl / Cmd + Shift + P", descKey: "shortcuts_global_command_palette" },
        { keys: "Ctrl / Cmd + Enter", descKey: "shortcuts_global_run" },
        { keys: "?", descKey: "shortcuts_global_help" },
        { keys: "Esc", descKey: "shortcuts_global_escape" },
      ],
    },
    {
      id: "shortcuts-group-findings",
      titleKey: "shortcuts_group_findings",
      rows: [
        { keys: "Enter / Space", descKey: "shortcuts_findings_sort" },
        { keys: "Enter / Space", descKey: "shortcuts_findings_open" },
        { keys: "Enter", descKey: "shortcuts_findings_frame" },
      ],
    },
    {
      id: "shortcuts-group-timeline",
      titleKey: "shortcuts_group_timeline",
      rows: [
        { keys: "← / →", descKey: "shortcuts_timeline_select" },
        { keys: "Shift + ← / →", descKey: "shortcuts_timeline_shift" },
        { keys: "Enter / Space", descKey: "shortcuts_timeline_drill" },
        { keys: "+ / -", descKey: "shortcuts_timeline_zoom" },
        { keys: "0 / Home", descKey: "shortcuts_timeline_reset" },
        { keys: "Esc", descKey: "shortcuts_timeline_cancel" },
        { keysKey: "shortcuts_key_mouse", descKey: "shortcuts_timeline_mouse" },
      ],
    },
    {
      id: "shortcuts-group-text",
      titleKey: "shortcuts_group_text",
      rows: [
        { keys: "Ctrl / Cmd + Enter", descKey: "shortcuts_text_run" },
        { keysKey: "shortcuts_key_text_buttons", descKey: "shortcuts_text_buttons" },
      ],
    },
    {
      id: "shortcuts-group-nav",
      titleKey: "shortcuts_group_nav",
      rows: [
        { keys: "↑ / ↓ / Home / End", descKey: "shortcuts_nav_menu" },
        { keys: "← / → / Home / End", descKey: "shortcuts_nav_tabs" },
        { keys: "↑ / ↓", descKey: "shortcuts_nav_batch" },
        { keys: "Esc", descKey: "shortcuts_nav_clear_search" },
        { keys: "Enter / Space", descKey: "shortcuts_nav_drop" },
        { keys: "Enter", descKey: "shortcuts_nav_path" },
      ],
    },
  ];

  function shortcutKeyHtml(keys) {
    return String(keys).split(" + ").map((part) => `<kbd>${esc(part)}</kbd>`).join(" + ");
  }

  function shortcutsHelpHtml() {
    const groups = SHORTCUT_GROUPS.map((group) => {
      const rows = group.rows.map((row) => {
        const keys = row.keysKey ? t(row.keysKey) : row.keys;
        return `<div class="shortcuts-row">
          <dt class="shortcuts-keys">${shortcutKeyHtml(keys)}</dt>
          <dd class="shortcuts-desc">${esc(t(row.descKey))}</dd>
        </div>`;
      }).join("");
      return `<section class="shortcuts-group" aria-labelledby="${group.id}">
        <h4 id="${group.id}">${esc(t(group.titleKey))}</h4>
        <dl class="shortcuts-list">${rows}</dl>
      </section>`;
    }).join("");
    return `<div id="shortcuts-help" class="shortcuts-help" role="group"
      aria-label="${esc(t("shortcuts_title"))}">${groups}</div>`;
  }

  function openShortcutsHelp() {
    closeMenus();
    return openModal({
      title: t("shortcuts_title"),
      html: shortcutsHelpHtml(),
      hideCancel: true,
      okText: t("close"),
    });
  }

  function openModal({ title, fields = [], text = "", html = "",
                       okText = t("modal_ok"), hideCancel = false,
                       extraButtons = [], onConfirm = null, returnFocus = null }) {
    // A new dialog supersedes any crack log that was being polled.
    stopCrackPoll();
    stopNtlmCrackPoll();
    closeCompareDialogState();
    const modal = $("#modal");
    if (modal.classList.contains("hidden")) {
      modalReturnFocus = returnFocus && returnFocus.focus
        ? returnFocus : document.activeElement;
    }
    modalConfirmHandler = typeof onConfirm === "function" ? onConfirm : null;
    modalBusy = false;
    modal.removeAttribute("aria-busy");
    setText("#modal-title", title);
    const body = $("#modal-body");
    body.innerHTML = "";
    const foot = $("#modal-ok").parentElement;
    $$(".modal-extra", foot).forEach((node) => node.remove());
    extraButtons.forEach((spec) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "ghost modal-extra";
      if (spec.id) button.id = spec.id;
      if (spec.className) button.className += ` ${spec.className}`;
      if (spec.i18n) {
        button.dataset.i18n = spec.i18n;
        button.textContent = t(spec.i18n);
      } else {
        button.textContent = spec.label || spec.name;
      }
      if (spec.ariaLabelI18n) {
        button.dataset.i18nAriaLabel = spec.ariaLabelI18n;
        button.setAttribute("aria-label", t(spec.ariaLabelI18n));
      } else if (spec.ariaLabel) {
        button.setAttribute("aria-label", spec.ariaLabel);
      }
      if (spec.titleI18n) {
        button.dataset.i18nTitle = spec.titleI18n;
        button.title = t(spec.titleI18n);
      }
      if (spec.disabled) button.disabled = true;
      button.addEventListener("click", () => {
        if (typeof spec.onClick === "function") spec.onClick(button);
        else closeModal({ __action: spec.name });
      });
      foot.insertBefore(button, $("#modal-cancel"));
    });
    if (text) {
      const pre = document.createElement("pre");
      pre.textContent = text;
      body.appendChild(pre);
    }
    if (html) {
      const block = document.createElement("div");
      block.className = "modal-detail";
      block.innerHTML = html;
      body.appendChild(block);
    }
    fields.forEach((field) => {
      const wrap = document.createElement("div");
      wrap.className = "field";
      if (field.type === "checkbox") {
        const item = document.createElement("label");
        item.className = "inline";
        const box = document.createElement("input");
        box.type = "checkbox";
        box.id = `modal-field-${field.name}`;
        box.checked = Boolean(field.value);
        item.appendChild(box);
        item.appendChild(document.createTextNode(` ${field.label || field.name}`));
        wrap.appendChild(item);
        body.appendChild(wrap);
        return;
      }
      const label = document.createElement("label");
      label.textContent = field.label || field.name;
      if (field.type === "checkboxes") {
        label.id = `modal-field-label-${field.name}`;
      } else {
        label.htmlFor = `modal-field-${field.name}`;
      }
      wrap.appendChild(label);
      if (field.type === "checkboxes") {
        const group = document.createElement("div");
        group.className = "check-list";
        group.id = `modal-field-${field.name}`;
        group.setAttribute("role", "group");
        group.setAttribute("aria-labelledby", label.id);
        const selected = new Set(Array.isArray(field.value) ? field.value : []);
        (field.options || []).forEach((option) => {
          const item = document.createElement("label");
          item.className = "inline";
          const box = document.createElement("input");
          box.type = "checkbox";
          box.value = option.value;
          box.checked = selected.has(option.value);
          item.appendChild(box);
          item.appendChild(document.createTextNode(` ${option.label}`));
          group.appendChild(item);
        });
        wrap.appendChild(group);
        body.appendChild(wrap);
        return;
      }
      let input;
      if (field.type === "select") {
        input = document.createElement("select");
        (field.options || []).forEach((option) => {
          const node = document.createElement("option");
          node.value = option.value;
          node.textContent = option.label;
          input.appendChild(node);
        });
      } else if (field.type === "textarea") {
        input = document.createElement("textarea");
        input.rows = 6;
      } else {
        input = document.createElement("input");
        input.type = field.type || "text";
      }
      input.id = `modal-field-${field.name}`;
      if (input.type === "checkbox") input.checked = Boolean(field.value);
      else input.value = field.value ?? "";
      if (field.placeholder) input.placeholder = field.placeholder;
      if (field.readonly) input.readOnly = true;
      wrap.appendChild(input);
      body.appendChild(wrap);
    });
    modal.classList.remove("hidden");
    syncBackgroundInert();
    const cancel = $("#modal-cancel");
    if (cancel) {
      cancel.style.display = hideCancel ? "none" : "";
      cancel.textContent = t("modal_cancel");
    }
    const ok = $("#modal-ok");
    ok.textContent = okText || t("modal_ok");
    ok.dataset.customLabel = okText === t("modal_ok") ? "" : "1";
    const firstField = $("#modal-body input:not([type=hidden]):not([disabled]), " +
      "#modal-body select:not([disabled]), #modal-body textarea:not([disabled])");
    (firstField || ok).focus();
    return new Promise((resolve) => { modalResolve = resolve; });
  }

  function closeModal(result = null) {
    const modal = $("#modal");
    if (!modal || modal.classList.contains("hidden") || modalBusy) return;
    stopCrackPoll();
    stopNtlmCrackPoll();
    modalConfirmHandler = null;
    closeCompareDialogState();
    modal.classList.add("hidden");
    modal.removeAttribute("aria-busy");
    syncBackgroundInert();
    const resolve = modalResolve;
    modalResolve = null;
    if (resolve) resolve(result);
    const restore = modalReturnFocus;
    modalReturnFocus = null;
    if (restore && restore.focus && document.contains(restore)
        && !restore.disabled && restore.getClientRects().length > 0) {
      restore.focus({ preventScroll: true });
    } else if (restore && restore.closest) {
      const menuButton = restore.closest(".menu")?.querySelector(".menu-btn");
      const timelineSvg = restore.id === "viz-timeline-svg"
        ? $("#viz-timeline-svg") : null;
      const protocolRow = restore.dataset && restore.dataset.protocol
        ? $$("#viz-protocols [data-protocol]").find(
          (node) => node.dataset.protocol === restore.dataset.protocol) : null;
      if (menuButton) menuButton.focus({ preventScroll: true });
      else if (timelineSvg) timelineSvg.focus({ preventScroll: true });
      else if (protocolRow) protocolRow.focus({ preventScroll: true });
    }
  }

  function collectModalValues() {
    const values = {};
    $$("#modal-body [id^=modal-field-]").forEach((input) => {
      const name = input.id.replace("modal-field-", "");
      if (input.classList.contains("check-list")) {
        values[name] = $$("input[type=checkbox]:checked", input).map((box) => box.value);
      } else if (input.type === "checkbox") {
        values[name] = input.checked;
      } else {
        values[name] = input.value;
      }
    });
    return values;
  }

  function bindModal() {
    $("#modal-close").addEventListener("click", () => closeModal(null));
    $("#modal-cancel").addEventListener("click", () => closeModal(null));
    $("#modal-ok").addEventListener("click", async () => {
      const ok = $("#modal-ok");
      if (ok.disabled) return;
      const values = collectModalValues();
      if (!modalConfirmHandler) {
        closeModal(values);
        return;
      }
      const handler = modalConfirmHandler;
      const modal = $("#modal");
      const cancel = $("#modal-cancel");
      const close = $("#modal-close");
      modalBusy = true;
      ok.disabled = true;
      ok.setAttribute("aria-busy", "true");
      if (modal) modal.setAttribute("aria-busy", "true");
      if (cancel) cancel.disabled = true;
      if (close) close.disabled = true;
      let closeAfter = false;
      try {
        closeAfter = await handler(values, ok) !== false;
      } catch (error) {
        const detail = (error && error.message) || String(error);
        toast(detail, "error", 8000);
        closeAfter = false;
      } finally {
        modalBusy = false;
        ok.disabled = false;
        ok.removeAttribute("aria-busy");
        if (modal) modal.removeAttribute("aria-busy");
        if (cancel) cancel.disabled = false;
        if (close) close.disabled = false;
      }
      if (closeAfter) {
        closeModal(values);
      } else if (modal && !modal.contains(document.activeElement)) {
        ok.focus({ preventScroll: true });
      }
    });
    $("#modal").addEventListener("click", (event) => {
      if (event.target === $("#modal")) closeModal(null);
    });
    // 结果详情弹窗的“一键解码”/载荷面板：按钮是动态注入的，走事件委托。
    $("#modal-body").addEventListener("click", (event) => {
      const copyFlag = event.target.closest("[data-flag-copy]");
      if (copyFlag) {
        event.preventDefault();
        copyFlagText(copyFlag.dataset.flagCopy);
        return;
      }
      const payloadButton = event.target.closest("[data-payload-action]");
      if (payloadButton) {
        event.preventDefault();
        handlePayloadAction(payloadButton);
        return;
      }
      const button = event.target.closest("[data-decode-action]");
      if (button) handleDecodeAction(button);
    });
    $("#modal-body").addEventListener("keydown", (event) => {
      if (event.isComposing || event.keyCode === 229) return;
      if (event.key !== "Enter" || event.shiftKey || event.ctrlKey
          || event.metaKey || event.altKey) return;
      const target = event.target;
      if (!target || target.tagName !== "INPUT" || target.type === "checkbox"
          || target.type === "radio") return;
      event.preventDefault();
      const ok = $("#modal-ok");
      if (ok && !ok.disabled) ok.click();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Tab") return;
      const modal = visibleModal();
      if (modal) {
        trapFocus(modal, event);
        return;
      }
      if (isMobileLayout()) {
        const sidebar = $("#sidebar");
        if (sidebar && sidebar.classList.contains("open")) trapFocus(sidebar, event);
      }
    });
  }

  /* ------------------------------------------------------ command palette */
  const COMMAND_MAX_RESULTS = 60;
  const COMMAND_RECENT_KEY = "fnet.commands.recent";
  const COMMAND_RECENT_LIMIT = 5;
  const COMMAND_PAGE_SIZE = 8;
  let commandPaletteReturnFocus = null;

  function prefersReducedMotion() {
    return !!(window.matchMedia
      && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  function restoreRecentCommands() {
    try {
      const raw = JSON.parse(localStorage.getItem(COMMAND_RECENT_KEY) || "[]");
      state.commandPalette.recent = Array.isArray(raw)
        ? raw.filter((item) => typeof item === "string" && item)
          .slice(0, COMMAND_RECENT_LIMIT)
        : [];
    } catch (error) {
      state.commandPalette.recent = [];
    }
  }

  function rememberCommand(id) {
    if (!id) return;
    const recent = state.commandPalette.recent || [];
    state.commandPalette.recent = [id, ...recent.filter((item) => item !== id)]
      .slice(0, COMMAND_RECENT_LIMIT);
    try {
      localStorage.setItem(COMMAND_RECENT_KEY,
        JSON.stringify(state.commandPalette.recent));
    } catch (error) {}
  }

  function currentThemeKey() {
    return document.documentElement.dataset.theme
      || ($("#theme-select") && $("#theme-select").value)
      || (state.meta && state.meta.theme) || "dark";
  }

  function commandIconHtml(item) {
    const body = item.group === "features"
      ? (CATEGORY_ICONS[item.category] || CATEGORY_ICONS.misc)
      : (UI_ICONS[item.icon] || UI_ICONS.info);
    return `<span class="command-icon" aria-hidden="true"><svg viewBox="0 0 24 24"
      fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"
      stroke-linejoin="round">${body}</svg></span>`;
  }

  function buildCommandGroups() {
    const english = state.language === "en";
    const actions = [];
    const addAction = (id, label, iconName, run, options = {}) => {
      actions.push({
        id: `action:${id}`,
        group: "actions",
        label,
        meta: options.meta || "",
        icon: iconName,
        shortcut: options.shortcut || "",
        keywords: options.keywords || "",
        current: !!options.current,
        checked: false,
        run,
      });
    };

    addAction("pick-file", t("menu_open_file"), "upload", () => {
      const input = $("#file-input");
      if (input) input.click();
    }, { keywords: "open file upload choose pcap 打开 文件 上传 选择" });

    addAction("start", t("start"), "play", () => {
      const button = $("#start-btn");
      if (!button || button.disabled) {
        toast(t("command_start_unavailable"), "warn");
        return;
      }
      button.click();
    }, {
      shortcut: "Ctrl+Enter",
      keywords: "start run analyze analysis 开始 分析 运行",
    });

    const paused = state.paused || state.jobStatus === "paused";
    addAction("pause", paused ? t("command_resume") : t("pause"),
      "pause", () => {
        const button = $("#pause-btn");
        if (!button || button.disabled) {
          toast(t("command_no_active_job"), "warn");
          return;
        }
        button.click();
      }, { keywords: "pause resume continue 暂停 继续 恢复" });

    addAction("cancel", t("cancel"), "stop", () => {
      const button = $("#cancel-btn");
      if (!button || button.disabled) {
        toast(t("command_no_active_job"), "warn");
        return;
      }
      button.click();
    }, { keywords: "cancel stop abort 取消 停止" });

    addAction("report-view", t("menu_view_report"), "file",
      () => handleAction("report-view"),
      { keywords: "view open html report 查看 报告" });

    addAction("report-export", t("menu_export_report"), "download",
      () => handleAction("report-export"),
      { keywords: "export download analysis report markdown 导出 报告" });

    addAction("download-report", t("menu_download_report"), "download",
      () => handleAction("download-report"),
      { keywords: "download report text txt 下载 报告 纯文本" });

    addAction("export-objects", t("menu_export_objects"), "download",
      () => handleAction("export_objects"),
      { keywords: "export all files objects artifacts 导出 所有 文件" });

    addAction("carve", t("menu_carve"), "folder",
      () => handleAction("carve"),
      { keywords: "carve extract files all 分离 提取 所有 文件" });

    addAction("repair", t("menu_repair"), "refresh",
      () => handleAction("repair"),
      { keywords: "repair fix pcap capture 修复 流量包" });

    addAction("etl", t("menu_etl"), "file",
      () => handleAction("etl"),
      { keywords: "etl convert pcapng 转换 流量包" });

    addAction("rules", t("menu_rules_settings"), "note",
      () => handleAction("rules_settings"),
      { keywords: "custom rules yara 自定义 规则" });

    addAction("upload-rules", t("menu_upload_rules"), "upload",
      () => handleAction("upload-rules"),
      { keywords: "upload import rules yara file 导入 规则 文件" });

    addAction("live", t("live"), "broadcast", () => {
      const button = $("#live-btn");
      if (button) button.click();
      else openLiveDialog().catch((error) => toast(error.message, "error", 8000));
    }, { keywords: "live capture tshark interface 实时 抓包" });

    addAction("shortcuts", t("menu_help_shortcuts"), "keyboard",
      () => openShortcutsHelp(),
      { shortcut: "?", keywords: "shortcuts keyboard help 快捷键 帮助" });

    addAction("about", t("menu_help_about"), "info",
      () => handleAction("about"),
      { keywords: "about fnet version 关于 版本" });

    addAction("open-source", t("menu_help_oss"), "note",
      () => handleAction("open-source"),
      { keywords: "open source oss license 开源 说明 许可" });

    addAction("github", t("menu_help_repo"), "note",
      () => handleAction("github"),
      { keywords: "github repository repo source 项目 仓库 源码" });

    addAction("update-check", t("menu_help_update"), "refresh",
      () => handleAction("update_check"),
      { keywords: "check update updates version 检查 更新" });

    const activeTheme = currentThemeKey();
    ((state.meta && state.meta.themes) || []).forEach((theme) => {
      const name = themeLabel(theme);
      addAction(`theme-${theme.key}`,
        t("command_theme_item").replace("{name}", name), "theme", () => {
          const select = $("#theme-select");
          if (select) {
            select.value = theme.key;
            select.dispatchEvent(new Event("change"));
          } else {
            applyTheme(theme.key, true);
          }
        }, {
          current: theme.key === activeTheme,
          keywords: `${theme.key} ${theme.name || ""} ${
            THEME_NAMES_EN[theme.key] || ""} theme 主题 外观 配色`,
        });
    });

    [["zh", t("command_lang_zh")], ["en", t("command_lang_en")]]
      .forEach(([code, name]) => {
        addAction(`lang-${code}`,
          t("command_lang_item").replace("{name}", name), "language", () => {
            const select = $("#lang-select");
            if (select) {
              select.value = code;
              select.dispatchEvent(new Event("change"));
            } else {
              applyLanguage(code, true);
            }
          }, {
            current: state.language === code,
            keywords: `${code} language lang ${
              code === "zh" ? "chinese 中文 汉语" : "english 英文"} 语言`,
          });
      });

    addAction("config-export", t("menu_export_config"), "download",
      () => handleAction("export_config"),
      { keywords: "export config configuration json 导出 配置" });

    addAction("config-import", t("menu_import_config"), "upload",
      () => handleAction("import_config"),
      { keywords: "import config configuration json 导入 配置" });

    addAction("save-config", t("menu_save_config"), "note",
      () => handleAction("save_config"),
      { keywords: "save config configuration 保存 配置" });

    addAction("reload-config", t("menu_reload_config"), "refresh",
      () => handleAction("reload_config"),
      { keywords: "reload config configuration 重新加载 重载 配置" });

    addAction("upload-tls-keylog", t("menu_upload_tls_keylog"), "upload",
      () => handleAction("upload-tls-keylog"),
      { keywords: "tls keylog upload import ssl decrypt 上传 导入 密钥 日志 解密" });

    addAction("upload-tls-key", t("menu_upload_tls_key"), "upload",
      () => handleAction("upload-tls-key"),
      { keywords: "tls key private key upload import pem decrypt 上传 导入 私钥 解密" });

    addAction("open-log", t("menu_open_log"), "folder",
      () => handleAction("open_log"),
      { keywords: "open log logs directory folder 打开 日志 目录" });

    addAction("maintenance", t("menu_maintenance"), "trash",
      () => handleAction("maintenance", {}, document.activeElement),
      { keywords: "storage cleanup cache jobs maintenance clean disk 存储 清理 缓存 任务 空间" });

    const tabIcons = {
      log: "file", findings: "search", artifacts: "folder", batch: "inbox",
      viz: "chart", history: "history", text: "code", about: "info",
    };
    const nav = ["log", "findings", "artifacts", "batch", "viz", "history",
      "text", "about"].map((name) => {
      const tabName = t(`tab_${name}`);
      const zhTab = I18N.zh[`tab_${name}`] || "";
      const enTab = I18N.en[`tab_${name}`] || "";
      return {
        id: `nav:${name}`,
        group: "nav",
        label: t("command_nav_item").replace("{name}", tabName),
        meta: "",
        icon: tabIcons[name] || "info",
        shortcut: "",
        keywords: `${zhTab} ${enTab} tab panel ${name} 标签页 面板`,
        current: false,
        checked: false,
        run: () => {
          const tab = $(`.tab[data-tab="${name}"]`);
          if (tab) activateTab(tab);
          else switchTab(name);
        },
      };
    });

    const presets = (state.meta && state.meta.presets) || state.presets || [];
    const presetItems = presets.map((preset) => {
      const title = presetTitle(preset);
      const description = presetDescription(preset);
      return {
        id: `preset:${preset.id}`,
        group: "presets",
        label: t("command_preset_item").replace("{title}", title),
        meta: description,
        icon: "star",
        shortcut: "",
        keywords: [preset.id, preset.title, preset.title_en || "",
          preset.description || "", preset.description_en || "",
          "preset scene 预设 场景"].join(" "),
        current: false,
        checked: false,
        run: () => applyPreset(preset.id),
      };
    });

    const categories = new Map(((state.meta && state.meta.categories) || [])
      .map((category) => [category.key, category]));
    const features = state.features || ((state.meta && state.meta.features) || []);
    const featureItems = features.map((feature) => {
      const category = categories.get(feature.category) || {};
      const categoryLabel = english
        ? (category.name_en || category.name || "")
        : (category.name || category.name_en || "");
      const title = english && feature.title_en ? feature.title_en : feature.title;
      const description = english && feature.description_en
        ? feature.description_en : (feature.description || feature.title || "");
      const input = state.featureInputs.get(feature.checkbox);
      return {
        id: `feature:${feature.checkbox}`,
        group: "features",
        label: title,
        meta: [categoryLabel, feature.checkbox].filter(Boolean).join(" · "),
        title: description,
        icon: "",
        category: feature.category,
        shortcut: "",
        keywords: [feature.title, feature.title_en || "",
          feature.description || "", feature.description_en || "",
          feature.handler || "", feature.checkbox || "",
          category.name || "", category.name_en || "", "feature 功能"].join(" "),
        current: false,
        checked: !!(input && input.checked),
        run: () => toggleFeatureFromCommand(feature.checkbox),
      };
    });

    const groups = [
      { key: "actions", title: t("command_group_actions"), items: actions },
      { key: "nav", title: t("command_group_nav"), items: nav },
      { key: "presets", title: t("command_group_presets"), items: presetItems },
      { key: "features", title: t("command_group_features"), items: featureItems },
    ];
    groups.forEach((group) => {
      group.items.forEach((item) => {
        item.searchText = [item.label, item.meta, item.keywords, item.shortcut]
          .join(" ").toLowerCase();
      });
    });
    return groups;
  }

  function commandMatchScore(item, query) {
    const label = item.label.toLowerCase();
    if (label === query) return 0;
    if (label.startsWith(query)) return 1;
    if (label.split(/\s+/).some((word) => word.startsWith(query))) return 2;
    if (label.includes(query)) return 3;
    const text = item.searchText || label;
    const tokens = query.split(/\s+/).filter(Boolean);
    if (!tokens.every((token) => text.includes(token))) return -1;
    if (text.startsWith(query)) return 4;
    if (text.split(/\s+/).some((word) => word.startsWith(query))) return 5;
    return 6;
  }

  function commandHighlightHtml(text, query) {
    const source = String(text ?? "");
    const tokens = String(query || "").trim().toLowerCase()
      .split(/\s+/).filter(Boolean);
    if (!source || !tokens.length) return esc(source);
    const pattern = tokens
      .filter((token, index) => tokens.indexOf(token) === index)
      .sort((a, b) => b.length - a.length)
      .map((token) => token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("|");
    if (!pattern) return esc(source);
    let ranges = [];
    try {
      const regex = new RegExp(pattern, "gi");
      let match;
      while ((match = regex.exec(source)) !== null) {
        if (!match[0]) {
          regex.lastIndex += 1;
          continue;
        }
        ranges.push([match.index, match.index + match[0].length]);
      }
    } catch (error) {
      return esc(source);
    }
    if (!ranges.length) return esc(source);
    ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    const merged = [];
    ranges.forEach((range) => {
      const last = merged[merged.length - 1];
      if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]);
      else merged.push([range[0], range[1]]);
    });
    let html = "";
    let cursor = 0;
    merged.forEach(([start, end]) => {
      if (start > cursor) html += esc(source.slice(cursor, start));
      html += `<mark class="command-highlight">${esc(source.slice(start, end))}</mark>`;
      cursor = end;
    });
    if (cursor < source.length) html += esc(source.slice(cursor));
    return html;
  }

  function setCommandOverflow(count) {
    const node = $("#command-overflow");
    if (!node) return;
    if (count > 0) {
      node.textContent = t("command_overflow").replace("{count}", String(count));
      node.classList.remove("hidden");
    } else {
      node.textContent = "";
      node.classList.add("hidden");
    }
  }

  function renderCommandPalette() {
    const modal = $("#command-palette");
    const list = $("#command-list");
    const input = $("#command-input");
    if (!modal || !list || modal.classList.contains("hidden")) return;
    const query = (state.commandPalette.query || "").trim().toLowerCase();
    const catalogGroups = buildCommandGroups();
    const byId = new Map();
    catalogGroups.forEach((group) => {
      group.items.forEach((item) => byId.set(item.id, item));
    });
    const groups = [];
    if (!query) {
      const recent = [];
      const recentIds = new Set();
      (state.commandPalette.recent || [])
        .slice(0, COMMAND_RECENT_LIMIT).forEach((id) => {
          const item = byId.get(id);
          if (item && !recentIds.has(id)) {
            recentIds.add(id);
            recent.push(item);
          }
        });
      if (recent.length) {
        groups.push({
          key: "recent",
          title: t("command_group_recent"),
          items: recent,
        });
      }
      catalogGroups.forEach((group) => {
        const items = group.items.filter((item) => !recentIds.has(item.id));
        if (items.length) groups.push({ ...group, items });
      });
    } else {
      catalogGroups.forEach((group) => {
        const scored = [];
        group.items.forEach((item, index) => {
          const score = commandMatchScore(item, query);
          if (score >= 0) scored.push({ item, score, index });
        });
        scored.sort((a, b) => a.score - b.score || a.index - b.index);
        if (scored.length) {
          groups.push({
            ...group,
            items: scored.map((entry) => entry.item),
          });
        }
      });
    }
    const total = groups.reduce((sum, group) => sum + group.items.length, 0);
    const shownGroups = [];
    const shown = [];
    groups.forEach((group) => {
      if (shown.length >= COMMAND_MAX_RESULTS) return;
      const items = group.items.slice(0, COMMAND_MAX_RESULTS - shown.length);
      if (!items.length) return;
      shownGroups.push({ ...group, items });
      items.forEach((item) => shown.push(item));
    });
    state.commandPalette.shown = shown;
    const empty = $("#command-empty");
    if (!shown.length) {
      state.commandPalette.activeIndex = -1;
      list.innerHTML = "";
      list.classList.add("hidden");
      if (empty) empty.classList.remove("hidden");
      if (input) {
        input.removeAttribute("aria-activedescendant");
        input.setAttribute("aria-expanded", "false");
      }
      setCommandOverflow(0);
      setText("#command-status",
        t("command_result_count").replace("{count}", "0"));
      return;
    }
    if (empty) empty.classList.add("hidden");
    list.classList.remove("hidden");
    if (state.commandPalette.activeIndex < 0
        || state.commandPalette.activeIndex >= shown.length) {
      state.commandPalette.activeIndex = 0;
    }
    let index = 0;
    list.innerHTML = shownGroups.map((group) => {
      const groupId = `command-group-${group.key}`;
      const options = group.items.map((item) => {
        const currentIndex = index++;
        const active = currentIndex === state.commandPalette.activeIndex;
        const optionId = `command-option-${currentIndex}`;
        const trailing = [];
        if (item.current) {
          trailing.push(`<span class="command-check" title="${
            esc(t("command_current"))}">${icon("check")}<span class="sr-only">${
            esc(t("command_current"))}</span></span>`);
        } else if (item.checked) {
          trailing.push(`<span class="command-check">${icon("check")}<span class="sr-only">${
            esc(t("command_feature_checked"))}</span></span>`);
        }
        if (item.shortcut) {
          trailing.push(`<kbd class="command-shortcut">${esc(item.shortcut)}</kbd>`);
        }
        const meta = item.meta
          ? `<span class="command-meta">${commandHighlightHtml(item.meta, query)}</span>` : "";
        const titleAttr = item.title ? ` title="${esc(item.title)}"` : "";
        const currentAttr = item.current ? ' aria-current="true"' : "";
        return `<div class="command-option${active ? " active" : ""}" id="${optionId}"
          role="option" aria-selected="${active}"${currentAttr} data-command-index="${currentIndex}"${titleAttr}>
          ${commandIconHtml(item)}
          <span class="command-text">
            <span class="command-label">${commandHighlightHtml(item.label, query)}</span>
            ${meta}
          </span>
          <span class="command-trailing">${trailing.join("")}</span>
        </div>`;
      }).join("");
      return `<div class="command-group" role="group" aria-labelledby="${groupId}">
        <div class="command-group-title" id="${groupId}">${esc(group.title)}</div>
        ${options}
      </div>`;
    }).join("");
    if (input) {
      input.setAttribute("aria-expanded", "true");
      input.setAttribute("aria-activedescendant",
        `command-option-${state.commandPalette.activeIndex}`);
    }
    const overflow = total - shown.length;
    setCommandOverflow(overflow);
    const countText = t("command_result_count").replace("{count}", String(total));
    const overflowText = overflow > 0
      ? t("command_overflow").replace("{count}", String(overflow)) : "";
    setText("#command-status",
      overflowText ? `${countText} · ${overflowText}` : countText);
    const activeNode = $(`#command-option-${state.commandPalette.activeIndex}`);
    if (activeNode) activeNode.scrollIntoView({ block: "nearest" });
  }

  function setCommandActive(index, scroll = true) {
    const shown = state.commandPalette.shown || [];
    if (!shown.length) return;
    const next = ((index % shown.length) + shown.length) % shown.length;
    state.commandPalette.activeIndex = next;
    $$("#command-list .command-option").forEach((node) => {
      const active = Number(node.dataset.commandIndex) === next;
      node.classList.toggle("active", active);
      node.setAttribute("aria-selected", String(active));
    });
    const input = $("#command-input");
    if (input) input.setAttribute("aria-activedescendant", `command-option-${next}`);
    if (scroll) {
      const node = $(`#command-option-${next}`);
      if (node) node.scrollIntoView({ block: "nearest" });
    }
  }

  function moveCommandSelection(delta) {
    const shown = state.commandPalette.shown || [];
    if (!shown.length) return;
    setCommandActive(state.commandPalette.activeIndex + delta, true);
  }

  function toggleFeatureFromCommand(checkbox) {
    const input = state.featureInputs.get(checkbox)
      || $$("#features input[type=checkbox]").find((box) => box.value === checkbox);
    if (!input) return;
    input.checked = !input.checked;
    input.dispatchEvent(new Event("change", { bubbles: true }));
    const group = input.closest(".feature-group");
    if (group) group.open = true;
    const app = $("#app");
    if (app && app.classList.contains("sidebar-collapsed")) {
      app.classList.remove("sidebar-collapsed");
      syncSidebarAccessibility();
    }
    if (isMobileLayout()) {
      const sidebar = $("#sidebar");
      if (sidebar && !sidebar.classList.contains("open")) setSidebarDrawer(true);
    }
    rememberFeatures([checkbox]);
    const item = input.closest(".feature-item");
    if (!item) return;
    requestAnimationFrame(() => {
      item.scrollIntoView({
        block: "center",
        behavior: prefersReducedMotion() ? "auto" : "smooth",
      });
      item.classList.add("command-target");
      clearTimeout(item._commandTargetTimer);
      item._commandTargetTimer = setTimeout(
        () => item.classList.remove("command-target"), 1400);
    });
  }

  function executeCommandIndex(index) {
    const item = (state.commandPalette.shown || [])[index];
    if (!item) return;
    rememberCommand(item.id);
    closeCommandPalette();
    try {
      const result = item.run();
      if (result && typeof result.catch === "function") {
        result.catch((error) => toast(error.message || String(error), "error", 8000));
      }
    } catch (error) {
      toast(error.message || String(error), "error", 8000);
    }
  }

  function openCommandPalette() {
    const modal = $("#command-palette");
    if (!modal) return;
    closeMenus();
    if (modal.classList.contains("hidden")) {
      commandPaletteReturnFocus = document.activeElement;
    }
    state.commandPalette.query = "";
    state.commandPalette.activeIndex = 0;
    const input = $("#command-input");
    if (input) input.value = "";
    modal.classList.remove("hidden");
    syncBackgroundInert();
    renderCommandPalette();
    if (input) {
      input.focus();
      input.select?.();
    }
  }

  function closeCommandPalette({ restoreFocus = true } = {}) {
    const modal = $("#command-palette");
    if (!modal || modal.classList.contains("hidden")) return;
    modal.classList.add("hidden");
    state.commandPalette.query = "";
    state.commandPalette.shown = [];
    state.commandPalette.activeIndex = -1;
    const input = $("#command-input");
    if (input) input.removeAttribute("aria-activedescendant");
    syncBackgroundInert();
    const restore = commandPaletteReturnFocus;
    commandPaletteReturnFocus = null;
    if (!restoreFocus || !restore) return;
    if (restore.focus && document.contains(restore) && !restore.disabled
        && restore.getClientRects().length > 0) {
      restore.focus({ preventScroll: true });
      return;
    }
    const menuButton = restore.closest
      ? restore.closest(".menu")?.querySelector(".menu-btn") : null;
    if (menuButton) menuButton.focus({ preventScroll: true });
  }

  function bindCommandPalette() {
    const button = $("#command-palette-btn");
    if (button) button.addEventListener("click", () => openCommandPalette());
    const close = $("#command-close");
    if (close) close.addEventListener("click", () => closeCommandPalette());
    const modal = $("#command-palette");
    if (modal) {
      modal.addEventListener("click", (event) => {
        if (event.target === modal) closeCommandPalette();
      });
    }
    const input = $("#command-input");
    if (input) {
      input.addEventListener("input", () => {
        state.commandPalette.query = input.value;
        state.commandPalette.activeIndex = 0;
        renderCommandPalette();
      });
      input.addEventListener("keydown", (event) => {
        if (event.isComposing || event.keyCode === 229) return;
        const plainKey = !event.ctrlKey && !event.metaKey
          && !event.altKey && !event.shiftKey;
        if (plainKey && event.key === "Home") {
          event.preventDefault();
          setCommandActive(0, true);
        } else if (plainKey && event.key === "End") {
          event.preventDefault();
          setCommandActive((state.commandPalette.shown || []).length - 1, true);
        } else if (plainKey && event.key === "PageUp") {
          event.preventDefault();
          moveCommandSelection(-COMMAND_PAGE_SIZE);
        } else if (plainKey && event.key === "PageDown") {
          event.preventDefault();
          moveCommandSelection(COMMAND_PAGE_SIZE);
        } else if (event.key === "ArrowDown") {
          event.preventDefault();
          moveCommandSelection(1);
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          moveCommandSelection(-1);
        } else if (event.key === "Enter") {
          event.preventDefault();
          executeCommandIndex(state.commandPalette.activeIndex);
        } else if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          closeCommandPalette();
        }
      });
    }
    const list = $("#command-list");
    if (list) {
      list.addEventListener("mousemove", (event) => {
        const option = event.target && event.target.closest
          ? event.target.closest(".command-option") : null;
        if (!option) return;
        const index = Number(option.dataset.commandIndex);
        if (Number.isFinite(index) && index !== state.commandPalette.activeIndex) {
          setCommandActive(index, false);
        }
      });
      list.addEventListener("click", (event) => {
        const option = event.target && event.target.closest
          ? event.target.closest(".command-option") : null;
        if (!option) return;
        const index = Number(option.dataset.commandIndex);
        if (Number.isFinite(index)) executeCommandIndex(index);
      });
    }
  }

  /* ----------------------------------------------------------- maintenance */
  let activeMaintenance = null;

  function maintenanceConfirmKey(target) {
    if (target === "tshark_cache") return "maintenance_confirm_tshark";
    if (target === "uploads") return "maintenance_confirm_uploads";
    return "maintenance_confirm_jobs";
  }

  function refreshMaintenanceLanguage() {
    if (!activeMaintenance) return;
    activeMaintenance.render();
    setText("#modal-title", t("maintenance_title"));
  }

  function maintenancePathFor(usage, target) {
    if (!usage) return "";
    if (target === "tshark_cache") {
      return String((usage.tshark_cache && usage.tshark_cache.path) || "");
    }
    if (target === "completed_jobs") {
      return String((usage.jobs && usage.jobs.path) || "");
    }
    if (target === "uploads") {
      return String((usage.uploads && usage.uploads.path) || "");
    }
    return "";
  }

  async function copyTextWithFallback(text) {
    const value = String(text ?? "");
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(value);
        return true;
      } catch (error) { /* fall back to execCommand below */ }
    }
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.setAttribute("aria-hidden", "true");
    area.style.position = "fixed";
    area.style.top = "-1000px";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (error) {
      ok = false;
    }
    area.remove();
    return ok;
  }

  async function copyMaintenancePath(text, button = null) {
    const value = String(text || "");
    if (!value) {
      toast(t("maintenance_path_empty"), "warn", 3200);
      return false;
    }
    const ok = await copyTextWithFallback(value);
    if (ok) {
      toast(t("maintenance_path_copied"), "good", 2200);
    } else {
      toast(t("maintenance_path_copy_failed"), "warn", 5000);
    }
    if (button && button.isConnected
        && (document.activeElement === document.body || document.activeElement === null)) {
      button.focus({ preventScroll: true });
    }
    return ok;
  }

  function maintenanceCopyPathButton(target, ariaKey) {
    return `<button type="button" class="ghost small maintenance-copy-path-btn"`
      + ` data-maintenance-action="copy-path" data-maintenance-target="${target}"`
      + ` aria-label="${esc(t(ariaKey))}" title="${esc(t("maintenance_copy_path"))}">`
      + `${esc(t("maintenance_copy_path"))}</button>`;
  }

  function maintenanceUsageHtml(usage, ui = {}) {
    const tshark = usage.tshark_cache || {};
    const jobs = usage.jobs || {};
    const uploads = usage.uploads || {};
    const total = Number(usage.total_bytes) || 0;
    const tsharkBytes = Number(tshark.bytes) || 0;
    const tsharkFiles = Number(tshark.files) || 0;
    const jobsCount = Number(jobs.count) || 0;
    const jobsBytes = Number(jobs.bytes) || 0;
    const jobsActive = Number(jobs.active) || 0;
    const jobsDeletable = Number(jobs.deletable) || 0;
    const uploadsBytes = Number(uploads.bytes) || 0;
    const uploadsFiles = Number(uploads.files) || 0;
    const uploadsHasDeletable = uploads.deletable !== undefined && uploads.deletable !== null;
    const uploadsDeletable = Number(uploads.deletable) || 0;
    const uploadsDeletableBytes = Number(uploads.deletable_bytes) || 0;
    const uploadsRecent = Number(uploads.recent) || 0;
    const uploadsRecentBytes = Number(uploads.recent_bytes) || 0;
    const uploadsGraceSecs = uploads.grace_secs === undefined || uploads.grace_secs === null
      ? 600 : Math.max(0, Number(uploads.grace_secs) || 0);
    const busy = ui.busy || "";
    const confirming = ui.confirming || "";
    const error = ui.error || "";
    const tsharkBlocked = jobsActive > 0;
    const tsharkDisabled = busy || tsharkBlocked ? " disabled" : "";
    const jobsDisabled = busy ? " disabled" : "";
    const uploadsOnlyRecent = uploadsHasDeletable && uploadsDeletable === 0 && uploadsRecent > 0;
    const uploadsEmpty = uploadsHasDeletable && uploadsDeletable === 0 && uploadsRecent === 0;
    const uploadsDisabled = busy || uploadsEmpty || uploadsOnlyRecent ? " disabled" : "";
    const uploadsDescribedBy = uploadsEmpty ? "maintenance-uploads-hint"
      : uploadsOnlyRecent ? "maintenance-uploads-recent" : "";
    const uploadsAria = uploadsDescribedBy
      ? ` aria-describedby="${uploadsDescribedBy}"` : "";
    const confirmBlock = (target) => {
      if (confirming !== target || busy) return "";
      const key = maintenanceConfirmKey(target);
      return `<div class="maintenance-confirm" role="group" aria-label="${esc(t(key))}">`
        + `<p class="maintenance-confirm-text">${esc(t(key))}</p>`
        + `<div class="maintenance-confirm-actions">`
        + `<button type="button" class="danger small maintenance-confirm-btn"`
        + ` data-maintenance-action="confirm" data-maintenance-target="${target}">`
        + `${esc(t("maintenance_confirm"))}</button>`
        + `<button type="button" class="ghost small"`
        + ` data-maintenance-action="cancel" data-maintenance-target="${target}">`
        + `${esc(t("maintenance_cancel"))}</button>`
        + `</div></div>`;
    };
    const cleanLabel = (target, key) => busy === target
      ? t("maintenance_busy") : t(key);
    const errorHtml = error
      ? `<p class="maintenance-error" role="alert">${esc(t("maintenance_failed")
        .replace("{error}", () => error))}</p>`
      : "";
    const tsharkHint = tsharkBlocked
      ? `<p id="maintenance-tshark-hint" class="maintenance-hint" role="status"`
        + ` data-i18n="maintenance_active_block">${esc(t("maintenance_active_block"))}</p>`
      : "";
    const uploadsMeta = uploadsHasDeletable
      ? t("maintenance_uploads_meta")
        .replace("{count}", () => String(uploadsFiles))
        .replace("{deletable}", () => String(uploadsDeletable))
        .replace("{size}", () => fmtSize(uploadsDeletableBytes))
      : t("maintenance_files").replace("{count}", () => String(uploadsFiles));
    const uploadsGraceText = uploadsGraceSecs <= 0
      ? t("maintenance_uploads_grace_off")
      : uploadsGraceSecs % 60 === 0
        ? t("maintenance_uploads_grace_minutes")
          .replace("{minutes}", () => String(uploadsGraceSecs / 60))
        : t("maintenance_uploads_grace_seconds")
          .replace("{seconds}", () => String(uploadsGraceSecs));
    const uploadsGrace = `<p id="maintenance-uploads-grace" class="maintenance-grace">`
      + `${esc(uploadsGraceText)}</p>`;
    const uploadsRecentKey = uploadsOnlyRecent
      ? "maintenance_uploads_only_recent" : "maintenance_uploads_recent";
    const uploadsRecentHint = uploadsRecent > 0
      ? `<p id="maintenance-uploads-recent" class="maintenance-hint" role="status"`
        + ` data-i18n="${uploadsRecentKey}">${esc(t(uploadsRecentKey)
          .replace("{count}", () => String(uploadsRecent))
          .replace("{size}", () => fmtSize(uploadsRecentBytes)))}</p>`
      : "";
    const uploadsEmptyHint = uploadsEmpty && !busy
      ? `<p id="maintenance-uploads-hint" class="maintenance-hint" role="status"`
        + ` data-i18n="maintenance_uploads_empty">${esc(t("maintenance_uploads_empty"))}</p>`
      : "";
    const uploadsHint = uploadsRecentHint + uploadsEmptyHint;
    return `<div class="maintenance-summary">`
      + `<span class="maintenance-summary-label" data-i18n="maintenance_total">`
      + `${esc(t("maintenance_total"))}</span>`
      + `<strong id="maintenance-total" class="maintenance-total-value">${esc(fmtSize(total))}</strong>`
      + `</div>`
      + errorHtml
      + `<div class="maintenance-items">`
      + `<section class="maintenance-item" data-maintenance-item="tshark_cache"`
      + ` aria-labelledby="maintenance-tshark-title">`
      + `<div class="maintenance-item-head">`
      + `<h4 id="maintenance-tshark-title" class="maintenance-item-title"`
      + ` data-i18n="maintenance_tshark_cache">${esc(t("maintenance_tshark_cache"))}</h4>`
      + `<span class="maintenance-item-size">${esc(fmtSize(tsharkBytes))}</span>`
      + `</div>`
      + `<div class="maintenance-item-meta">`
      + `<span>${esc(t("maintenance_files").replace("{count}", () => String(tsharkFiles)))}</span>`
      + `<div class="maintenance-path-row">`
      + `<span class="maintenance-path">${esc(t("maintenance_path")
        .replace("{path}", () => String(tshark.path || "")))}</span>`
      + maintenanceCopyPathButton("tshark_cache", "maintenance_copy_path_tshark")
      + `</div>`
      + `</div>`
      + tsharkHint
      + `<div class="maintenance-item-actions">`
      + `<button id="maintenance-clean-tshark" type="button" class="ghost small maintenance-clean-btn"`
      + ` data-maintenance-action="clean" data-maintenance-target="tshark_cache"`
      + `${tsharkBlocked ? ' aria-describedby="maintenance-tshark-hint"' : ""}${tsharkDisabled}>`
      + `${esc(cleanLabel("tshark_cache", "maintenance_clean_tshark"))}</button>`
      + `</div>`
      + confirmBlock("tshark_cache")
      + `</section>`
      + `<section class="maintenance-item" data-maintenance-item="completed_jobs"`
      + ` aria-labelledby="maintenance-jobs-title">`
      + `<div class="maintenance-item-head">`
      + `<h4 id="maintenance-jobs-title" class="maintenance-item-title"`
      + ` data-i18n="maintenance_jobs">${esc(t("maintenance_jobs"))}</h4>`
      + `<span class="maintenance-item-size">${esc(fmtSize(jobsBytes))}</span>`
      + `</div>`
      + `<div class="maintenance-item-meta">`
      + `<span>${esc(t("maintenance_jobs_meta")
        .replace("{count}", () => String(jobsCount))
        .replace("{deletable}", () => String(jobsDeletable))
        .replace("{active}", () => String(jobsActive)))}</span>`
      + `<div class="maintenance-path-row">`
      + `<span class="maintenance-path">${esc(t("maintenance_path")
        .replace("{path}", () => String(jobs.path || "")))}</span>`
      + maintenanceCopyPathButton("completed_jobs", "maintenance_copy_path_jobs")
      + `</div>`
      + `</div>`
      + `<div class="maintenance-item-actions">`
      + `<button id="maintenance-clean-jobs" type="button" class="ghost small maintenance-clean-btn"`
      + ` data-maintenance-action="clean" data-maintenance-target="completed_jobs"${jobsDisabled}>`
      + `${esc(cleanLabel("completed_jobs", "maintenance_clean_jobs"))}</button>`
      + `</div>`
      + confirmBlock("completed_jobs")
      + `</section>`
      + `<section class="maintenance-item" data-maintenance-item="uploads"`
      + ` aria-labelledby="maintenance-uploads-title">`
      + `<div class="maintenance-item-head">`
      + `<h4 id="maintenance-uploads-title" class="maintenance-item-title"`
      + ` data-i18n="maintenance_uploads">${esc(t("maintenance_uploads"))}</h4>`
      + `<span class="maintenance-item-size">${esc(fmtSize(uploadsBytes))}</span>`
      + `</div>`
      + `<div class="maintenance-item-meta">`
      + `<span>${esc(uploadsMeta)}</span>`
      + `<div class="maintenance-path-row">`
      + `<span class="maintenance-path">${esc(t("maintenance_path")
        .replace("{path}", () => String(uploads.path || "")))}</span>`
      + maintenanceCopyPathButton("uploads", "maintenance_copy_path_uploads")
      + `</div>`
      + `</div>`
      + uploadsGrace
      + uploadsHint
      + `<div class="maintenance-item-actions">`
      + `<button id="maintenance-clean-uploads" type="button" class="ghost small maintenance-clean-btn"`
      + ` data-maintenance-action="clean" data-maintenance-target="uploads"`
      + `${uploadsAria}${uploadsDisabled}>`
      + `${esc(cleanLabel("uploads", "maintenance_clean_uploads"))}</button>`
      + `</div>`
      + confirmBlock("uploads")
      + `</section>`
      + `</div>`;
  }

  async function openMaintenanceDialog(trigger = null) {
    const returnFocus = trigger && trigger.focus
      ? trigger
      : (document.querySelector('button[aria-controls="menu-settings"]') || document.activeElement);
    const ctx = {
      usage: null,
      loading: true,
      error: "",
      busy: "",
      confirming: "",
      render: null,
    };
    const pending = openModal({
      title: t("maintenance_title"),
      html: '<div id="maintenance-panel" class="maintenance-panel" aria-live="polite"></div>',
      hideCancel: true,
      okText: t("close"),
      returnFocus,
    });
    activeMaintenance = ctx;
    pending.then(() => {
      if (activeMaintenance === ctx) activeMaintenance = null;
    });
    const panel = () => $("#maintenance-panel");
    const focusButton = (action, target) => {
      const node = panel();
      if (!node) return;
      const buttons = $$("[data-maintenance-action]", node);
      const button = buttons.find((item) =>
        item.dataset.maintenanceAction === action
        && (!target || item.dataset.maintenanceTarget === target));
      if (button && !button.disabled) {
        button.focus({ preventScroll: true });
        return;
      }
      const fallback = buttons.find((item) =>
        !item.disabled && item.dataset.maintenanceAction === "clean")
        || buttons.find((item) => !item.disabled);
      if (fallback) fallback.focus({ preventScroll: true });
    };
    let loadSeq = 0;
    const loadUsage = async () => {
      const seq = ++loadSeq;
      ctx.loading = true;
      ctx.error = "";
      ctx.render();
      try {
        const data = await api("/api/maintenance");
        if (seq !== loadSeq || activeMaintenance !== ctx) return;
        ctx.usage = data.usage || data;
        ctx.loading = false;
        ctx.error = "";
        ctx.render();
        focusButton("clean", "tshark_cache");
      } catch (error) {
        if (seq !== loadSeq || activeMaintenance !== ctx) return;
        ctx.loading = false;
        ctx.error = (error && error.message) || String(error);
        ctx.render();
      }
    };
    const runClean = async (target) => {
      if (ctx.busy) return;
      ctx.busy = target;
      ctx.error = "";
      ctx.confirming = "";
      ctx.render();
      try {
        const data = await api("/api/maintenance/clean", {
          method: "POST",
          body: { targets: [target] },
        });
        if (activeMaintenance !== ctx) return;
        if (data && data.usage) ctx.usage = data.usage;
        else await loadUsage();
        if (activeMaintenance !== ctx) return;
        const cleaned = (data && data.cleaned) || {};
        const freed = Number(cleaned.bytes_freed) || 0;
        const deleted = Number(cleaned.jobs_deleted) || 0;
        const deletedFiles = Number(cleaned.files_deleted) || 0;
        const skippedRecent = Number(cleaned.files_skipped_recent) || 0;
        const size = fmtSize(freed);
        if (target === "completed_jobs") {
          toast(t("maintenance_cleaned_jobs")
            .replace("{count}", () => String(deleted))
            .replace("{size}", () => size), "good", 5000);
          loadHistory().catch(() => {});
        } else if (target === "uploads") {
          if (skippedRecent > 0) {
            toast(t("maintenance_cleaned_uploads_kept")
              .replace("{count}", () => String(deletedFiles))
              .replace("{kept}", () => String(skippedRecent))
              .replace("{size}", () => size), "good", 5000);
          } else {
            toast(t("maintenance_cleaned_uploads")
              .replace("{count}", () => String(deletedFiles))
              .replace("{size}", () => size), "good", 5000);
          }
        } else {
          toast(t("maintenance_cleaned")
            .replace("{size}", () => size), "good", 5000);
        }
        ctx.busy = "";
        ctx.loading = false;
        ctx.error = "";
        ctx.confirming = "";
        ctx.render();
        focusButton("clean", target);
      } catch (error) {
        if (activeMaintenance !== ctx) return;
        const detail = (error && error.message) || String(error);
        ctx.busy = "";
        ctx.loading = false;
        ctx.error = detail;
        ctx.render();
        toast(t("maintenance_failed")
          .replace("{error}", () => detail), "error", 8000);
        focusButton("clean", target);
      }
    };
    const bindActions = () => {
      const node = panel();
      if (!node) return;
      $$("[data-maintenance-action]", node).forEach((button) => {
        button.addEventListener("click", () => {
          const action = button.dataset.maintenanceAction || "";
          const target = button.dataset.maintenanceTarget || "";
          if (action === "retry") {
            loadUsage();
            return;
          }
          if (action === "copy-path") {
            copyMaintenancePath(maintenancePathFor(ctx.usage, target), button);
            return;
          }
          if (ctx.busy) return;
          if (action === "clean") {
            if (target === "tshark_cache"
                && Number(ctx.usage && ctx.usage.jobs && ctx.usage.jobs.active) > 0) {
              toast(t("maintenance_active_block"), "warn", 5000);
              return;
            }
            ctx.confirming = target;
            ctx.render();
            focusButton("confirm", target);
            return;
          }
          if (action === "cancel") {
            ctx.confirming = "";
            ctx.render();
            focusButton("clean", target);
            return;
          }
          if (action === "confirm" && target === ctx.confirming) {
            runClean(target);
          }
        });
      });
    };
    ctx.render = () => {
      const node = panel();
      if (!node) return;
      if (ctx.loading && !ctx.usage) {
        node.innerHTML = `<p class="maintenance-status muted">${esc(t("maintenance_loading"))}</p>`;
        return;
      }
      if (ctx.error && !ctx.usage) {
        node.innerHTML = `<div class="maintenance-error" role="alert">`
          + `<p class="maintenance-error-text">${esc(t("maintenance_load_failed")
            .replace("{error}", () => ctx.error))}</p>`
          + `<button type="button" class="ghost small" data-maintenance-action="retry">`
          + `${esc(t("maintenance_retry"))}</button>`
          + `</div>`;
        bindActions();
        focusButton("retry");
        return;
      }
      node.innerHTML = maintenanceUsageHtml(ctx.usage || {}, {
        busy: ctx.busy,
        confirming: ctx.confirming,
        error: ctx.error,
      });
      bindActions();
    };
    ctx.render();
    loadUsage();
    await pending;
  }

  /* ---------------------------------------------------------- text tools */
  const TEXT_TOOLS = ["base64", "url", "hex", "rot13", "json", "sha1", "sha256", "jwt"];
  const TEXT_TOOL_MAX_FILE_BYTES = 2 * 1024 * 1024;
  const TEXT_TOOL_OPS = {
    base64: ["encode", "decode"],
    url: ["encode", "decode"],
    hex: ["encode", "decode"],
    rot13: [],
    json: ["format", "minify"],
    sha1: [],
    sha256: [],
    jwt: [],
  };
  const TEXT_TOOL_DEFAULT_OP = {
    base64: "encode", url: "encode", hex: "encode",
    rot13: "rot13", json: "format", sha1: "sha1", sha256: "sha256", jwt: "jwt",
  };
  const TEXT_TOOL_HINTS = {
    base64: "text_tool_hint_base64",
    url: "text_tool_hint_url",
    hex: "text_tool_hint_hex",
    rot13: "text_tool_hint_rot13",
    json: "text_tool_hint_json",
    sha1: "text_tool_hint_sha1",
    sha256: "text_tool_hint_sha256",
    jwt: "text_tool_hint_jwt",
  };
  const TEXT_TOOL_ACTIONS = {
    encode: "text_tool_action_encode",
    decode: "text_tool_action_decode",
    format: "text_tool_action_format",
    minify: "text_tool_action_minify",
    rot13: "text_tool_action_rot13",
    sha1: "text_tool_action_hash",
    sha256: "text_tool_action_hash",
    jwt: "text_tool_action_jwt",
  };

  class TextToolError extends Error {
    constructor(key, params = {}) {
      super(key);
      this.name = "TextToolError";
      this.key = key;
      this.params = params;
    }
  }

  function formatMessage(key, params = {}) {
    return t(key).replace(/\{(\w+)\}/g, (match, name) =>
      Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match);
  }

  function textToolErrorMessage(error) {
    const params = { ...((error && error.params) || {}) };
    if (params.reasonKey) {
      params.reason = formatMessage(params.reasonKey, { char: params.char ?? "" });
    }
    return formatMessage((error && error.key) || "text_tool_err_generic", params);
  }

  function utf8Encode(text) {
    return new TextEncoder().encode(String(text));
  }

  function utf8Decode(bytes, errorKey) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (error) {
      throw new TextToolError(errorKey);
    }
  }

  function bytesToBinary(bytes) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return binary;
  }

  function base64Encode(text) {
    return btoa(bytesToBinary(utf8Encode(text)));
  }

  function base64Decode(text) {
    const raw = String(text).replace(/\s+/g, "");
    if (!raw) throw new TextToolError("text_tool_err_empty");
    if (/[^A-Za-z0-9+/=]/.test(raw)) {
      throw new TextToolError("text_tool_err_base64_chars");
    }
    const firstPad = raw.indexOf("=");
    if (firstPad !== -1) {
      if (!/^={1,2}$/.test(raw.slice(firstPad)) || raw.length % 4 !== 0) {
        throw new TextToolError("text_tool_err_base64_padding");
      }
    }
    if (raw.length % 4 === 1) {
      throw new TextToolError("text_tool_err_base64_length");
    }
    const padded = raw.length % 4 === 0
      ? raw : raw + "=".repeat(4 - (raw.length % 4));
    let binary;
    try {
      binary = atob(padded);
    } catch (error) {
      throw new TextToolError("text_tool_err_base64_chars");
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return utf8Decode(bytes, "text_tool_err_base64_utf8");
  }

  function urlEncode(text) {
    try {
      return encodeURIComponent(String(text));
    } catch (error) {
      throw new TextToolError("text_tool_err_url_encode");
    }
  }

  function urlDecode(text) {
    const value = String(text);
    for (let i = 0; i < value.length; i++) {
      if (value[i] !== "%") continue;
      if (!/^[0-9A-Fa-f]{2}$/.test(value.slice(i + 1, i + 3))) {
        throw new TextToolError("text_tool_err_url_percent", { index: i + 1 });
      }
      i += 2;
    }
    try {
      return decodeURIComponent(value);
    } catch (error) {
      throw new TextToolError("text_tool_err_url_utf8");
    }
  }

  function hexEncode(text) {
    const bytes = utf8Encode(text);
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function hexDecode(text) {
    const tokens = String(text).replace(/[\s,;:]+/g, " ").trim().split(" ").filter(Boolean);
    const hex = tokens.map((token) => token.replace(/^0[xX]/, "")).join("");
    if (!hex) throw new TextToolError("text_tool_err_hex_empty");
    for (let i = 0; i < hex.length; i++) {
      if (!/[0-9A-Fa-f]/.test(hex[i])) {
        throw new TextToolError("text_tool_err_hex_chars", { index: i + 1, char: hex[i] });
      }
    }
    if (hex.length % 2 !== 0) throw new TextToolError("text_tool_err_hex_odd");
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return utf8Decode(bytes, "text_tool_err_hex_utf8");
  }

  function rot13(text) {
    return String(text).replace(/[A-Za-z]/g, (ch) => {
      const code = ch.charCodeAt(0);
      const base = code >= 97 ? 97 : 65;
      return String.fromCharCode(base + ((code - base + 13) % 26));
    });
  }

  function scanJsonError(text) {
    const len = text.length;
    let i = 0;
    const isDigit = (ch) => ch >= "0" && ch <= "9";
    const isHex = (ch) => /[0-9A-Fa-f]/.test(ch || "");
    const skipWs = () => {
      while (i < len) {
        const ch = text[i];
        if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") i += 1;
        else break;
      }
    };
    const fail = (reasonKey, index = i, char = "") => ({ index, reasonKey, char });

    function parseString() {
      i += 1;
      while (i < len) {
        const ch = text[i];
        if (ch === '"') { i += 1; return null; }
        if (ch === "\\") {
          i += 1;
          if (i >= len) return fail("text_tool_json_err_escape", i, "\\");
          const esc = text[i];
          if (esc === "u") {
            for (let k = 1; k <= 4; k++) {
              if (i + k >= len || !isHex(text[i + k])) {
                return fail("text_tool_json_err_escape", i + k, text[i + k] || "");
              }
            }
            i += 5;
          } else if ('"\\/bfnrt'.includes(esc)) {
            i += 1;
          } else {
            return fail("text_tool_json_err_escape", i, esc);
          }
          continue;
        }
        if (ch.charCodeAt(0) < 0x20) {
          const shown = ch === "\n" ? "\\n" : ch === "\t" ? "\\t" : ch === "\r" ? "\\r" : ch;
          return fail("text_tool_json_err_control", i, shown);
        }
        i += 1;
      }
      return fail("text_tool_json_err_string", i, "");
    }

    function parseNumber() {
      if (text[i] === "-") i += 1;
      if (i >= len) return fail("text_tool_json_err_number", i, "");
      if (text[i] === "0") {
        i += 1;
        if (i < len && isDigit(text[i])) return fail("text_tool_json_err_number", i, text[i]);
      } else if (text[i] >= "1" && text[i] <= "9") {
        while (i < len && isDigit(text[i])) i += 1;
      } else {
        return fail("text_tool_json_err_number", i, text[i]);
      }
      if (i < len && text[i] === ".") {
        i += 1;
        if (i >= len || !isDigit(text[i])) return fail("text_tool_json_err_number", i, text[i] || "");
        while (i < len && isDigit(text[i])) i += 1;
      }
      if (i < len && (text[i] === "e" || text[i] === "E")) {
        i += 1;
        if (i < len && (text[i] === "+" || text[i] === "-")) i += 1;
        if (i >= len || !isDigit(text[i])) return fail("text_tool_json_err_number", i, text[i] || "");
        while (i < len && isDigit(text[i])) i += 1;
      }
      return null;
    }

    function parseValue() {
      skipWs();
      if (i >= len) return fail("text_tool_json_err_end", i, "");
      const ch = text[i];
      if (ch === "{") return parseObject();
      if (ch === "[") return parseArray();
      if (ch === '"') return parseString();
      if (ch === "-" || isDigit(ch)) return parseNumber();
      if (text.startsWith("true", i)) { i += 4; return null; }
      if (text.startsWith("false", i)) { i += 5; return null; }
      if (text.startsWith("null", i)) { i += 4; return null; }
      return fail("text_tool_json_err_unexpected", i, ch);
    }

    function parseObject() {
      i += 1;
      skipWs();
      if (i < len && text[i] === "}") { i += 1; return null; }
      while (true) {
        skipWs();
        if (i >= len) return fail("text_tool_json_err_end", i, "");
        if (text[i] !== '"') return fail("text_tool_json_err_prop_name", i, text[i]);
        let err = parseString();
        if (err) return err;
        skipWs();
        if (i >= len) return fail("text_tool_json_err_end", i, "");
        if (text[i] !== ":") return fail("text_tool_json_err_colon", i, text[i]);
        i += 1;
        err = parseValue();
        if (err) return err;
        skipWs();
        if (i >= len) return fail("text_tool_json_err_end", i, "");
        if (text[i] === ",") { i += 1; continue; }
        if (text[i] === "}") { i += 1; return null; }
        return fail("text_tool_json_err_comma_obj", i, text[i]);
      }
    }

    function parseArray() {
      i += 1;
      skipWs();
      if (i < len && text[i] === "]") { i += 1; return null; }
      while (true) {
        let err = parseValue();
        if (err) return err;
        skipWs();
        if (i >= len) return fail("text_tool_json_err_end", i, "");
        if (text[i] === ",") { i += 1; continue; }
        if (text[i] === "]") { i += 1; return null; }
        return fail("text_tool_json_err_comma_arr", i, text[i]);
      }
    }

    skipWs();
    if (i >= len) return fail("text_tool_json_err_end", i, "");
    const err = parseValue();
    if (err) return err;
    skipWs();
    if (i < len) return fail("text_tool_json_err_trailing", i, text[i]);
    return null;
  }

  function jsonErrorDetails(text, error) {
    let info = scanJsonError(text);
    if (!info) {
      const message = String((error && error.message) || "");
      const match = message.match(/position (\d+)/);
      const index = match ? Math.min(Number(match[1]), text.length) : text.length;
      info = { index, reasonKey: "text_tool_json_err_generic", char: "" };
    }
    const index = Math.max(0, Math.min(info.index, text.length));
    let line = 1;
    let column = 1;
    for (let i = 0; i < index; i++) {
      if (text[i] === "\n") { line += 1; column = 1; } else column += 1;
    }
    return {
      reasonKey: info.reasonKey,
      char: info.char || "",
      line,
      column,
      index,
    };
  }

  function jsonParseError(text, error) {
    return new TextToolError("text_tool_err_json", jsonErrorDetails(text, error));
  }

  function jsonTransform(text, op) {
    let value;
    try {
      value = JSON.parse(String(text));
    } catch (error) {
      throw jsonParseError(String(text), error);
    }
    return op === "minify" ? JSON.stringify(value) : JSON.stringify(value, null, 2);
  }

  async function hashText(text, algorithm) {
    const subtle = typeof crypto !== "undefined" && crypto ? crypto.subtle : null;
    if (!subtle || typeof subtle.digest !== "function") {
      throw new TextToolError("text_tool_err_hash_unavailable");
    }
    let buffer;
    try {
      buffer = await subtle.digest(algorithm, utf8Encode(text));
    } catch (error) {
      throw new TextToolError("text_tool_err_hash_failed", {
        error: String((error && error.message) || error),
      });
    }
    const bytes = new Uint8Array(buffer);
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  const JWT_TIME_CLAIMS = ["exp", "iat", "nbf"];

  function base64UrlToBytes(segment, name) {
    if (!segment) {
      throw new TextToolError("text_tool_err_jwt_empty_segment", { segment: name });
    }
    for (let i = 0; i < segment.length; i++) {
      if (!/[A-Za-z0-9_=-]/.test(segment[i])) {
        throw new TextToolError("text_tool_err_jwt_base64_chars", {
          segment: name,
          char: segment[i],
          index: i + 1,
        });
      }
    }
    const firstPad = segment.indexOf("=");
    if (firstPad !== -1) {
      if (!/^={1,2}$/.test(segment.slice(firstPad)) || segment.length % 4 !== 0) {
        throw new TextToolError("text_tool_err_jwt_base64_padding", { segment: name });
      }
    }
    if (segment.length % 4 === 1) {
      throw new TextToolError("text_tool_err_jwt_base64_length", { segment: name });
    }
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.length % 4 === 0
      ? normalized : normalized + "=".repeat(4 - (normalized.length % 4));
    let binary;
    try {
      binary = atob(padded);
    } catch (error) {
      throw new TextToolError("text_tool_err_jwt_base64_invalid", { segment: name });
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function base64UrlDecodeText(segment, name) {
    const bytes = base64UrlToBytes(segment, name);
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (error) {
      throw new TextToolError("text_tool_err_jwt_utf8", { segment: name });
    }
  }

  function parseJwtJson(text, segment) {
    let value;
    try {
      value = JSON.parse(text);
    } catch (error) {
      throw new TextToolError("text_tool_err_jwt_json", {
        segment,
        ...jsonErrorDetails(text, error),
      });
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new TextToolError(
        segment === "Header" ? "text_tool_err_jwt_header_object" : "text_tool_err_jwt_payload_object"
      );
    }
    return value;
  }

  function pad2(value) {
    return String(value).padStart(2, "0");
  }

  function formatJwtDate(date, utc) {
    const year = utc ? date.getUTCFullYear() : date.getFullYear();
    const month = (utc ? date.getUTCMonth() : date.getMonth()) + 1;
    const day = utc ? date.getUTCDate() : date.getDate();
    const hour = utc ? date.getUTCHours() : date.getHours();
    const minute = utc ? date.getUTCMinutes() : date.getMinutes();
    const second = utc ? date.getUTCSeconds() : date.getSeconds();
    const ms = date.getMilliseconds();
    const base = `${String(year).padStart(4, "0")}-${pad2(month)}-${pad2(day)} `
      + `${pad2(hour)}:${pad2(minute)}:${pad2(second)}`;
    return ms ? `${base}.${String(ms).padStart(3, "0")}` : base;
  }

  function jwtTimezoneOffset(date) {
    const offset = -date.getTimezoneOffset();
    const sign = offset >= 0 ? "+" : "-";
    const abs = Math.abs(offset);
    return `UTC${sign}${pad2(Math.floor(abs / 60))}:${pad2(abs % 60)}`;
  }

  function jwtTimeZoneName() {
    try {
      const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
      if (zone) return zone;
    } catch (error) {}
    return "";
  }

  function formatJwtTime(ms) {
    if (!Number.isFinite(ms)) return null;
    const date = new Date(ms);
    if (Number.isNaN(date.getTime())) return null;
    return {
      local: `${formatJwtDate(date, false)} (${jwtTimezoneOffset(date)})`,
      utc: `${formatJwtDate(date, true)} UTC`,
    };
  }

  function jwtTimeStatusKey(key, ms, now) {
    if (key === "exp") {
      return now >= ms ? "text_tool_jwt_status_exp_expired" : "text_tool_jwt_status_exp_valid";
    }
    if (key === "nbf") {
      return now < ms ? "text_tool_jwt_status_nbf_pending" : "text_tool_jwt_status_nbf_active";
    }
    return now < ms ? "text_tool_jwt_status_iat_future" : "text_tool_jwt_status_iat_issued";
  }

  function renderJwtTimeClaims(payload, now) {
    const present = JWT_TIME_CLAIMS.filter((key) =>
      Object.prototype.hasOwnProperty.call(payload, key));
    if (!present.length) return [];
    const zone = jwtTimeZoneName() || jwtTimezoneOffset(new Date(now));
    const lines = [formatMessage("text_tool_jwt_time_note", { zone })];
    for (const key of present) {
      const raw = payload[key];
      if (typeof raw !== "number" || !Number.isFinite(raw)) {
        lines.push(`${key}: ${JSON.stringify(raw)} — ${t("text_tool_jwt_time_not_number")}`);
        continue;
      }
      const formatted = formatJwtTime(raw * 1000);
      if (!formatted) {
        lines.push(`${key}: ${raw} — ${t("text_tool_jwt_time_out_of_range")}`);
        continue;
      }
      lines.push(`${key}: ${raw}`);
      lines.push(`  ${t("text_tool_jwt_label_local")}: ${formatted.local}`);
      lines.push(`  ${t("text_tool_jwt_label_utc")}: ${formatted.utc}`);
      lines.push(`  ${t("text_tool_jwt_label_status")}: ${t(jwtTimeStatusKey(key, raw * 1000, now))}`);
    }
    return lines;
  }

  function decodeJwt(input, now = Date.now()) {
    const compact = String(input).replace(/\s+/g, "");
    if (!compact) throw new TextToolError("text_tool_err_empty");
    const segments = compact.split(".");
    if (segments.length !== 3) {
      throw new TextToolError("text_tool_err_jwt_segments", { count: segments.length });
    }
    const headerSeg = segments[0];
    const payloadSeg = segments[1];
    const signatureSeg = segments[2];
    if (!headerSeg) {
      throw new TextToolError("text_tool_err_jwt_empty_segment", { segment: "Header" });
    }
    if (!payloadSeg) {
      throw new TextToolError("text_tool_err_jwt_empty_segment", { segment: "Payload" });
    }
    const header = parseJwtJson(base64UrlDecodeText(headerSeg, "Header"), "Header");
    const payload = parseJwtJson(base64UrlDecodeText(payloadSeg, "Payload"), "Payload");
    let signature = null;
    if (signatureSeg) {
      const bytes = base64UrlToBytes(signatureSeg, "Signature");
      let hex = "";
      for (let i = 0; i < bytes.length; i++) {
        hex += bytes[i].toString(16).padStart(2, "0");
      }
      signature = { raw: signatureSeg, bytes: bytes.length, hex };
    }
    const lines = [
      "=== Header ===",
      JSON.stringify(header, null, 2),
      "",
      "=== Payload ===",
      JSON.stringify(payload, null, 2),
    ];
    const timeLines = renderJwtTimeClaims(payload, now);
    if (timeLines.length) {
      lines.push("", `=== ${t("text_tool_jwt_section_time")} ===`, ...timeLines);
    }
    lines.push("", "=== Signature ===");
    if (signature) {
      lines.push(`${t("text_tool_jwt_sig_raw")}: ${signature.raw}`);
      lines.push(`${t("text_tool_jwt_sig_bytes")}: ${signature.bytes}`);
      lines.push(`${t("text_tool_jwt_sig_hex")}: ${signature.hex}`);
    } else {
      lines.push(t("text_tool_jwt_sig_empty"));
    }
    return lines.join("\n");
  }

  const JWT_HMAC_ALGS = { HS256: "SHA-256", HS384: "SHA-384", HS512: "SHA-512" };
  const JWT_RSA_ALGS = { RS256: "SHA-256", RS384: "SHA-384", RS512: "SHA-512" };

  const JWT_VERIFY_KIND_KEYS = {
    verified: "text_tool_jwt_verify_ok",
    mismatch: "text_tool_jwt_verify_mismatch",
    unsigned: "text_tool_jwt_verify_unsigned",
    missing_key: "text_tool_jwt_verify_missing_key",
    unsupported: "text_tool_jwt_verify_unsupported",
    bad_key_pem: "text_tool_jwt_verify_bad_pubkey_pem",
    bad_key_import: "text_tool_jwt_verify_bad_pubkey_import",
    unavailable: "text_tool_jwt_verify_unavailable",
    token_error: "text_tool_jwt_verify_token_error",
    failed: "text_tool_jwt_verify_failed",
  };

  const JWT_VERIFY_TONES = {
    verified: "ok",
    mismatch: "error",
    unsigned: "warn",
    missing_key: "warn",
    unsupported: "warn",
    bad_key_pem: "error",
    bad_key_import: "error",
    unavailable: "error",
    token_error: "error",
    failed: "error",
  };

  class JwtVerifyError extends Error {
    constructor(kind, params = {}) {
      super(kind);
      this.name = "JwtVerifyError";
      this.kind = kind;
      this.params = params;
    }
  }

  function jwtVerifyMessage(result) {
    if (!result) return "";
    const key = JWT_VERIFY_KIND_KEYS[result.kind] || "text_tool_jwt_verify_failed";
    const params = { ...(result.params || {}) };
    if (!params.alg) params.alg = result.alg || t("text_tool_jwt_verify_alg_unknown");
    if (params.reasonKey) {
      params.reason = formatMessage(params.reasonKey, params.reasonParams || {});
    }
    return formatMessage(key, params);
  }

  function parseJwtForVerify(input) {
    const compact = String(input).replace(/\s+/g, "");
    if (!compact) throw new TextToolError("text_tool_err_empty");
    const segments = compact.split(".");
    if (segments.length !== 3) {
      throw new TextToolError("text_tool_err_jwt_segments", { count: segments.length });
    }
    const headerSeg = segments[0];
    const payloadSeg = segments[1];
    const signatureSeg = segments[2];
    if (!headerSeg) throw new TextToolError("text_tool_err_jwt_empty_segment", { segment: "Header" });
    if (!payloadSeg) throw new TextToolError("text_tool_err_jwt_empty_segment", { segment: "Payload" });
    const header = parseJwtJson(base64UrlDecodeText(headerSeg, "Header"), "Header");
    parseJwtJson(base64UrlDecodeText(payloadSeg, "Payload"), "Payload");
    const signature = signatureSeg ? base64UrlToBytes(signatureSeg, "Signature") : new Uint8Array(0);
    return { headerSeg, payloadSeg, signatureSeg, header, signature };
  }

  function jwtDerLength(length) {
    if (length < 0x80) return [length];
    const bytes = [];
    let value = length;
    while (value > 0) {
      bytes.unshift(value & 0xff);
      value = Math.floor(value / 256);
    }
    return [0x80 | bytes.length, ...bytes];
  }

  function jwtDerWrap(tag, content) {
    return [tag, ...jwtDerLength(content.length), ...content];
  }

  function jwtPkcs1ToSpki(pkcs1) {
    const algorithm = [
      0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    const bitString = jwtDerWrap(0x03, [0x00, ...pkcs1]);
    return new Uint8Array(jwtDerWrap(0x30, [...algorithm, ...bitString]));
  }

  function pemToDer(pem) {
    const text = String(pem || "").replace(/\r/g, "").trim();
    const match = text.match(/^-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----$/);
    if (!match) {
      throw new JwtVerifyError("bad_key_pem", {
        reasonKey: "text_tool_jwt_verify_pem_reason_missing",
      });
    }
    const label = match[1];
    if (label !== "PUBLIC KEY" && label !== "RSA PUBLIC KEY") {
      throw new JwtVerifyError("bad_key_pem", {
        reasonKey: "text_tool_jwt_verify_pem_reason_type",
        reasonParams: { type: label },
      });
    }
    const body = match[2].replace(/\s+/g, "");
    if (!body) {
      throw new JwtVerifyError("bad_key_pem", {
        reasonKey: "text_tool_jwt_verify_pem_reason_empty",
      });
    }
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body) || body.length % 4 !== 0) {
      throw new JwtVerifyError("bad_key_pem", {
        reasonKey: "text_tool_jwt_verify_pem_reason_base64",
      });
    }
    let binary;
    try {
      binary = atob(body);
    } catch (error) {
      throw new JwtVerifyError("bad_key_pem", {
        reasonKey: "text_tool_jwt_verify_pem_reason_base64",
      });
    }
    const der = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) der[i] = binary.charCodeAt(i);
    return label === "RSA PUBLIC KEY" ? jwtPkcs1ToSpki(der) : der;
  }

  function jwtSubtleCrypto() {
    const cryptoObj = typeof crypto !== "undefined" ? crypto : null;
    const subtle = cryptoObj ? cryptoObj.subtle : null;
    if (!subtle || typeof subtle.importKey !== "function" || typeof subtle.verify !== "function") {
      return null;
    }
    return subtle;
  }

  async function verifyJwtSignature(input, secret, publicKey) {
    let token;
    try {
      token = parseJwtForVerify(input);
    } catch (error) {
      if (error instanceof TextToolError) {
        return {
          kind: "token_error",
          alg: "",
          params: { error: textToolErrorMessage(error) },
        };
      }
      throw error;
    }
    const alg = typeof token.header.alg === "string" ? token.header.alg : "";
    if (alg && alg.toLowerCase() === "none") {
      return { kind: "unsigned", alg, params: {} };
    }
    const hmacHash = JWT_HMAC_ALGS[alg];
    const rsaHash = JWT_RSA_ALGS[alg];
    if (!hmacHash && !rsaHash) {
      return { kind: "unsupported", alg, params: { alg } };
    }
    if (hmacHash) {
      const secretText = String(secret || "");
      if (secretText.length === 0) {
        return { kind: "missing_key", alg, params: { alg } };
      }
      const subtle = jwtSubtleCrypto();
      if (!subtle) {
        return { kind: "unavailable", alg, params: {} };
      }
      const signingInput = utf8Encode(`${token.headerSeg}.${token.payloadSeg}`);
      let key;
      try {
        key = await subtle.importKey(
          "raw",
          utf8Encode(secretText),
          { name: "HMAC", hash: hmacHash },
          false,
          ["verify"],
        );
      } catch (error) {
        return {
          kind: "failed",
          alg,
          params: { error: String((error && error.message) || error) },
        };
      }
      try {
        const ok = await subtle.verify("HMAC", key, token.signature, signingInput);
        return { kind: ok ? "verified" : "mismatch", alg, params: { alg } };
      } catch (error) {
        return {
          kind: "failed",
          alg,
          params: { error: String((error && error.message) || error) },
        };
      }
    }
    const keyText = String(publicKey || "");
    if (!keyText.trim()) {
      return { kind: "missing_key", alg, params: { alg } };
    }
    const subtle = jwtSubtleCrypto();
    if (!subtle) {
      return { kind: "unavailable", alg, params: {} };
    }
    let der;
    try {
      der = pemToDer(keyText);
    } catch (error) {
      if (error instanceof JwtVerifyError) {
        return { kind: error.kind, alg, params: error.params };
      }
      throw error;
    }
    let key;
    try {
      key = await subtle.importKey(
        "spki",
        der,
        { name: "RSASSA-PKCS1-v1_5", hash: rsaHash },
        false,
        ["verify"],
      );
    } catch (error) {
      return {
        kind: "bad_key_import",
        alg,
        params: { error: String((error && error.message) || error) },
      };
    }
    const signingInput = utf8Encode(`${token.headerSeg}.${token.payloadSeg}`);
    try {
      const ok = await subtle.verify("RSASSA-PKCS1-v1_5", key, token.signature, signingInput);
      return { kind: ok ? "verified" : "mismatch", alg, params: { alg } };
    } catch (error) {
      return {
        kind: "failed",
        alg,
        params: { error: String((error && error.message) || error) },
      };
    }
  }

  async function verifyJwtFromButton() {
    if (state.textTool !== "jwt") return;
    const inputEl = $("#text-tool-input");
    const input = inputEl ? inputEl.value : "";
    await runJwtVerify(input);
  }

  async function runJwtVerify(input) {
    const verifySeq = ++state.jwtVerifySeq;
    let result;
    try {
      const secretEl = $("#jwt-verify-secret");
      const pubkeyEl = $("#jwt-verify-public-key");
      const secret = secretEl ? secretEl.value : "";
      const publicKey = pubkeyEl ? pubkeyEl.value : "";
      result = await verifyJwtSignature(input, secret, publicKey);
    } catch (error) {
      result = {
        kind: "failed",
        alg: "",
        params: { error: String((error && error.message) || error) },
      };
    }
    if (verifySeq !== state.jwtVerifySeq || state.textTool !== "jwt") return;
    state.jwtVerify = result;
    renderJwtVerify();
  }

  function clearJwtVerifyState() {
    state.jwtVerify = null;
    state.jwtVerifySeq += 1;
  }

  function resetJwtVerify() {
    clearJwtVerifyState();
    const secret = $("#jwt-verify-secret");
    const pubkey = $("#jwt-verify-public-key");
    if (secret) secret.value = "";
    if (pubkey) pubkey.value = "";
  }

  function renderJwtVerify() {
    const tool = TEXT_TOOLS.includes(state.textTool) ? state.textTool : "base64";
    const panel = $("#jwt-verify-panel");
    if (panel) panel.hidden = tool !== "jwt";
    const result = tool === "jwt" ? state.jwtVerify : null;
    const alg = $("#jwt-verify-alg");
    if (alg) {
      alg.textContent = result && result.alg
        ? formatMessage("text_tool_jwt_verify_alg", { alg: result.alg })
        : t("text_tool_jwt_verify_alg_idle");
    }
    const status = $("#jwt-verify-status");
    if (!status) return;
    if (result) {
      status.textContent = jwtVerifyMessage(result);
      status.dataset.state = JWT_VERIFY_TONES[result.kind] || "error";
    } else {
      status.textContent = "";
      delete status.dataset.state;
    }
  }

  function renderTextToolOutput() {
    const out = $("#text-tool-output");
    if (!out) return;
    const status = $("#text-tool-status");
    if (state.textToolError) {
      const message = textToolErrorMessage(state.textToolError);
      out.value = message;
      out.dataset.state = "error";
      if (status) status.textContent = message;
      return;
    }
    if (typeof state.textToolResult === "string") {
      out.value = state.textToolResult;
      out.dataset.state = "ok";
      if (status) status.textContent = t("text_tool_done");
      return;
    }
    out.value = "";
    delete out.dataset.state;
    if (status) status.textContent = "";
  }

  function syncTextToolUI() {
    const tool = TEXT_TOOLS.includes(state.textTool) ? state.textTool : "base64";
    const ops = TEXT_TOOL_OPS[tool] || [];
    $$(".text-tool-tab").forEach((button) => {
      const active = button.dataset.textTool === tool;
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });
    const opBox = $("#text-tool-ops");
    if (opBox) opBox.hidden = ops.length === 0;
    $$(".text-tool-op").forEach((button) => {
      const op = button.dataset.textOp;
      button.hidden = !ops.includes(op);
      button.setAttribute("aria-pressed", op === state.textToolOp ? "true" : "false");
    });
    const hint = $("#text-tool-hint");
    if (hint) hint.textContent = t(TEXT_TOOL_HINTS[tool] || "text_tool_hint_base64");
    const run = $("#text-tool-run");
    if (run) {
      const actionKey = TEXT_TOOL_ACTIONS[state.textToolOp] || "text_tool_action_encode";
      run.textContent = state.textToolBusy ? t("text_tool_running") : t(actionKey);
      run.disabled = !!state.textToolBusy;
      if (state.textToolBusy) run.setAttribute("aria-busy", "true");
      else run.removeAttribute("aria-busy");
    }
    const copy = $("#text-tool-copy");
    const swap = $("#text-tool-swap");
    const download = $("#text-tool-download");
    const output = $("#text-tool-output");
    if (output) output.dataset.tool = tool;
    const hasResult = typeof state.textToolResult === "string" && !state.textToolError;
    if (copy) copy.disabled = !hasResult;
    if (swap) swap.disabled = !hasResult;
    if (download) download.disabled = !hasResult;
    if (swap) {
      if (tool === "jwt") {
        swap.disabled = true;
        swap.title = t("text_tool_swap_jwt_disabled");
      } else {
        swap.title = t("text_tool_swap");
      }
    }
    renderTextToolOutput();
    renderJwtVerify();
  }

  function setTextToolBusy(busy) {
    state.textToolBusy = !!busy;
    syncTextToolUI();
  }

  function resetTextToolOutput() {
    state.textToolResult = null;
    state.textToolError = null;
    syncTextToolUI();
  }

  function selectTextTool(tool) {
    if (!TEXT_TOOLS.includes(tool)) return;
    const changed = state.textTool !== tool;
    state.textTool = tool;
    state.textToolOp = TEXT_TOOL_DEFAULT_OP[tool] || "";
    state.textToolSeq += 1;
    state.textToolBusy = false;
    if (changed) resetJwtVerify();
    resetTextToolOutput();
  }

  function selectTextToolOp(op) {
    const ops = TEXT_TOOL_OPS[state.textTool] || [];
    if (!ops.includes(op)) return;
    state.textToolOp = op;
    state.textToolSeq += 1;
    state.textToolBusy = false;
    resetTextToolOutput();
  }

  function setTextToolSuccess(value) {
    state.textToolResult = String(value);
    state.textToolError = null;
    syncTextToolUI();
  }

  function showTextToolError(error) {
    state.textToolResult = null;
    state.textToolError = error instanceof TextToolError
      ? error
      : new TextToolError("text_tool_err_generic", {
        error: String((error && error.message) || error),
      });
    if (state.textTool === "jwt") clearJwtVerifyState();
    syncTextToolUI();
  }

  async function runTextTool() {
    if (state.textToolBusy) return;
    const inputEl = $("#text-tool-input");
    const input = inputEl ? inputEl.value : "";
    if (!input.trim()) {
      showTextToolError(new TextToolError("text_tool_err_empty"));
      return;
    }
    const tool = state.textTool;
    const op = state.textToolOp;
    const seq = ++state.textToolSeq;
    if (tool === "sha1" || tool === "sha256") {
      setTextToolBusy(true);
      try {
        const digest = await hashText(input, tool === "sha1" ? "SHA-1" : "SHA-256");
        if (seq !== state.textToolSeq || state.textTool !== tool) return;
        setTextToolSuccess(digest);
      } catch (error) {
        if (seq !== state.textToolSeq || state.textTool !== tool) return;
        showTextToolError(error);
      } finally {
        if (seq === state.textToolSeq) setTextToolBusy(false);
      }
      return;
    }
    try {
      let result = "";
      if (tool === "base64") result = op === "decode" ? base64Decode(input) : base64Encode(input);
      else if (tool === "url") result = op === "decode" ? urlDecode(input) : urlEncode(input);
      else if (tool === "hex") result = op === "decode" ? hexDecode(input) : hexEncode(input);
      else if (tool === "rot13") result = rot13(input);
      else if (tool === "json") result = jsonTransform(input, op);
      else if (tool === "jwt") result = decodeJwt(input);
      if (seq !== state.textToolSeq) return;
      if (tool === "jwt") clearJwtVerifyState();
      setTextToolSuccess(result);
      if (tool === "jwt") runJwtVerify(input).catch(() => {});
    } catch (error) {
      if (seq !== state.textToolSeq) return;
      showTextToolError(error);
    }
  }

  function swapTextTool() {
    if (state.textTool === "jwt") return;
    if (typeof state.textToolResult !== "string" || state.textToolError) return;
    const input = $("#text-tool-input");
    if (input) input.value = state.textToolResult;
    state.textToolSeq += 1;
    state.textToolBusy = false;
    resetTextToolOutput();
    if (input) input.focus();
  }

  async function copyTextTool() {
    if (typeof state.textToolResult !== "string" || state.textToolError) {
      toast(t("text_tool_copy_empty"), "warn", 2000);
      return;
    }
    try {
      await navigator.clipboard.writeText(state.textToolResult);
      toast(t("text_tool_copied"), "good", 1600);
    } catch (error) {
      toast(t("text_tool_copy_failed"), "warn");
    }
  }

  function clearTextTool() {
    const input = $("#text-tool-input");
    if (input) input.value = "";
    resetJwtVerify();
    state.textToolSeq += 1;
    state.textToolBusy = false;
    resetTextToolOutput();
    if (input) input.focus();
  }

  function textToolDownloadFilename(tool, now = new Date()) {
    const safeTool = TEXT_TOOLS.includes(tool) ? tool : "base64";
    const stamp = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
    return `fnet-text-${safeTool}-${stamp}.txt`;
  }

  function textToolFileSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  }

  function textToolStatus(message) {
    const status = $("#text-tool-status");
    if (status) status.textContent = message || "";
  }

  let textToolFileReturnFocus = false;

  function setTextToolFileBusy(busy) {
    const load = $("#text-tool-load");
    if (!load) return;
    if (busy) {
      textToolFileReturnFocus = document.activeElement === load;
      load.disabled = true;
      load.setAttribute("aria-busy", "true");
      return;
    }
    load.disabled = false;
    load.removeAttribute("aria-busy");
    if (textToolFileReturnFocus && document.activeElement !== load) {
      load.focus({ preventScroll: true });
    }
    textToolFileReturnFocus = false;
  }

  let textToolFileSeq = 0;

  async function loadTextToolFile(file) {
    if (!file) return;
    const input = $("#text-tool-input");
    if (file.size > TEXT_TOOL_MAX_FILE_BYTES) {
      const message = formatMessage("text_tool_err_file_too_large", {
        size: textToolFileSize(file.size),
        bytes: file.size,
        limit: textToolFileSize(TEXT_TOOL_MAX_FILE_BYTES),
      });
      toast(message, "error", 6000);
      textToolStatus(message);
      return;
    }
    const seq = ++textToolFileSeq;
    setTextToolFileBusy(true);
    textToolStatus(t("text_tool_file_loading"));
    let focusInput = false;
    try {
      let buffer;
      try {
        buffer = await file.arrayBuffer();
      } catch (error) {
        if (seq !== textToolFileSeq) return;
        const message = formatMessage("text_tool_err_file_read", {
          error: String((error && error.message) || error),
        });
        toast(message, "error", 6000);
        textToolStatus(message);
        return;
      }
      if (seq !== textToolFileSeq) return;
      if (buffer.byteLength > TEXT_TOOL_MAX_FILE_BYTES) {
        const message = formatMessage("text_tool_err_file_too_large", {
          size: textToolFileSize(buffer.byteLength),
          bytes: buffer.byteLength,
          limit: textToolFileSize(TEXT_TOOL_MAX_FILE_BYTES),
        });
        toast(message, "error", 6000);
        textToolStatus(message);
        return;
      }
      let text;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
      } catch (error) {
        const message = t("text_tool_err_file_utf8");
        toast(message, "error", 6000);
        textToolStatus(message);
        return;
      }
      if (input) input.value = text;
      state.textToolSeq += 1;
      state.textToolBusy = false;
      clearJwtVerifyState();
      resetTextToolOutput();
      const message = formatMessage("text_tool_file_loaded", { name: file.name || "" });
      textToolStatus(message);
      toast(message, "good", 2400);
      focusInput = true;
    } finally {
      if (seq === textToolFileSeq) setTextToolFileBusy(false);
    }
    if (focusInput && input) input.focus();
  }

  function downloadTextTool() {
    if (typeof state.textToolResult !== "string" || state.textToolError) {
      toast(t("text_tool_download_empty"), "warn", 2000);
      return;
    }
    const tool = TEXT_TOOLS.includes(state.textTool) ? state.textTool : "base64";
    downloadText(textToolDownloadFilename(tool), state.textToolResult, "text/plain;charset=utf-8");
    const message = t("text_tool_downloaded");
    textToolStatus(message);
    toast(message, "good", 1600);
  }

  function bindTextTools() {
    $$(".text-tool-tab").forEach((button) => {
      button.addEventListener("click", () => selectTextTool(button.dataset.textTool));
    });
    $$(".text-tool-op").forEach((button) => {
      button.addEventListener("click", () => selectTextToolOp(button.dataset.textOp));
    });
    const run = $("#text-tool-run");
    if (run) run.addEventListener("click", runTextTool);
    const copy = $("#text-tool-copy");
    if (copy) copy.addEventListener("click", copyTextTool);
    const swap = $("#text-tool-swap");
    if (swap) swap.addEventListener("click", swapTextTool);
    const clear = $("#text-tool-clear");
    if (clear) clear.addEventListener("click", clearTextTool);
    const load = $("#text-tool-load");
    const fileInput = $("#text-tool-file");
    if (load && fileInput) {
      load.addEventListener("click", () => fileInput.click());
      fileInput.addEventListener("change", () => {
        const file = fileInput.files && fileInput.files[0];
        fileInput.value = "";
        loadTextToolFile(file);
      });
    }
    const download = $("#text-tool-download");
    if (download) download.addEventListener("click", downloadTextTool);
    const verifyRun = $("#jwt-verify-run");
    if (verifyRun) verifyRun.addEventListener("click", verifyJwtFromButton);
    for (const id of ["jwt-verify-secret", "jwt-verify-public-key"]) {
      const field = $(`#${id}`);
      if (field) {
        field.addEventListener("input", () => {
          if (state.textTool !== "jwt") return;
          clearJwtVerifyState();
          renderJwtVerify();
        });
      }
    }
    const input = $("#text-tool-input");
    if (input) {
      input.addEventListener("input", () => {
        if (state.textTool !== "jwt") return;
        clearJwtVerifyState();
        renderJwtVerify();
      });
      input.addEventListener("keydown", (event) => {
        if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
          event.preventDefault();
          event.stopPropagation();
          runTextTool();
        }
      });
    }
    syncTextToolUI();
  }

  async function runDecode() {
    const text = $("#decode-input").value;
    if (!text.trim()) { toast(msg("请先粘贴文本", "Paste some text first"), "warn"); return; }
    try {
      const data = await api("/api/decode", { method: "POST", body: { text } });
      const box = $("#decode-output");
      box.classList.remove("muted");
      if (!data.candidates || !data.candidates.length) {
        box.classList.add("muted");
        box.innerHTML = emptyState(t("decode_no_result"), "", "search");
        state.decodeText = "";
        return;
      }
      state.decodeText = data.candidates.map((item) =>
        `[${item.label}]\n${item.value}`).join("\n\n");
      const flags = (data.flags || []).map((flag) =>
        `<span class="flag-chip">${esc(flag)}</span>`).join("");
      box.innerHTML = (flags ? `<div>${flags}</div>` : "") +
        data.candidates.map((item) => `
          <div class="decode-item">
            <div class="decode-label">${esc(item.label)}</div>
            <div class="decode-value">${esc(item.value)}</div>
          </div>`).join("");
    } catch (error) {
      toast(error.message, "error", 7000);
    }
  }

  function downloadText(filename, text, type = "text/plain;charset=utf-8") {
    const blob = new Blob([text], { type });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 2000);
  }

  /* ---------------------------------------------------------- local state */
  const LOCAL_IDS = ["webshell_mode", "webshell_password", "webshell_filter",
    "shiro_mode", "shiro_remember", "shiro_key", "shiro_enctype", "winrm_auth",
    "winrm_ntlm", "winrm_password", "winrm_port", "sql_regex", "sql_success",
    "sql_compare", "sql_time_threshold", "sql_char", "sql_reverse", "sql_post_only", "sql_log",
    "keywords", "auto_regex", "post_only", "decode_aux", "wordlist"];

  function saveLocalSettings() {
    const data = {};
    LOCAL_IDS.forEach((id) => {
      const el = $("#" + id);
      if (!el) return;
      data[id] = el.type === "checkbox" ? el.checked : el.value;
    });
    try { localStorage.setItem("fnet.settings", JSON.stringify(data)); } catch (error) {}
  }

  function restoreLocalSettings() {
    let data = {};
    try { data = JSON.parse(localStorage.getItem("fnet.settings") || "{}"); } catch (error) {}
    LOCAL_IDS.forEach((id) => {
      if (!(id in data)) return;
      const el = $("#" + id);
      if (!el) return;
      if (el.type === "checkbox") el.checked = !!data[id];
      else el.value = data[id];
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindModal();
    bindPacket();
    init().catch((error) => {
      const en = (localStorage.getItem("fnet.lang") || state.language) === "en";
      const title = en ? "Fnet failed to start" : "Fnet 启动失败";
      const hint = en
        ? "Make sure the server is still running, then reload the page."
        : "请确认服务仍在运行，然后刷新页面。";
      document.documentElement.lang = en ? "en" : "zh-CN";
      document.body.innerHTML = `<div style="padding:40px;font-family:system-ui;color:#eee;background:#1e2228;min-height:100vh">
        <h2>${esc(title)}</h2><pre style="white-space:pre-wrap">${esc(error.message)}</pre>
        <p>${esc(hint)}</p></div>`;
    });
  });
})();
