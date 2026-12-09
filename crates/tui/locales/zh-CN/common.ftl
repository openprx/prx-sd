## 页眉

common-header-title = { $product } { $version }
common-header-service-checking = 服务：检查中…
common-header-service-unknown = 服务：未知
common-header-service-unverified = 服务：未验证（PID { $pid }）
common-header-service-blocking = 服务：拦截中（PID { $pid }）
common-header-service-detect-only = 服务：仅检测（PID { $pid }）
common-header-service-enforcement-unknown = 服务：未报告是否拦截（PID { $pid }）
common-header-service-other-data-dir = 服务：使用其他数据目录（PID { $pid }）
common-header-service-watches-nothing = 服务：未监视任何内容（PID { $pid }）
common-header-service-not-verified = 服务：未验证
common-header-service-unsupported = 服务：无法验证
common-job-progress = { $percent }%
common-badge-read-only = 只读

## 导航

common-screen-status = 状态
common-screen-status-short = 状态
common-screen-scan = 扫描
common-screen-scan-short = 扫描
common-screen-quarantine = 隔离区
common-screen-quarantine-short = 隔离区
common-screen-protection = 防护
common-screen-protection-short = 防护
common-screen-signatures = 特征库
common-screen-signatures-short = 特征库
common-screen-network = 网络
common-screen-network-short = 网络
common-screen-settings = 设置
common-screen-settings-short = 设置
common-screen-logs = 日志
common-screen-logs-short = 日志
common-not-available = 此版本暂未提供此功能；请使用 { $command }。

## 页脚

common-status-error-label = 错误：
common-status-warning-label = 警告：
common-status-info-label = 提示：
common-status-more = +{ $count }
common-hint-reason = （{ $reason }）
common-hint-scroll = 滚动
common-list-separator = { "、" }
common-gap = { "" }
common-detail-joiner = { "：" }

## 状态栏提示

common-theme-unknown = 未知主题“{ $name }”，已改用 { $fallback }（可选：{ $choices }）。
common-lang-unknown = 语言“{ $tag }”不可用，已改用英语（可选：{ $choices }）。
common-prefs-unreadable = 无法读取 tui.json，已忽略（详情见日志）：{ $path }
common-prefs-json-invalid = tui.json 不是有效的 JSON（第 { $line } 行第 { $column } 列），已忽略：{ $path }
common-prefs-json-eof = tui.json 文件内容不完整（第 { $line } 行第 { $column } 列），已忽略：{ $path }
common-prefs-bad-value = tui.json 中 { $key } 的值无效，已忽略：{ $path }
common-prefs-symlink = tui.json 是符号链接，为安全起见未读取：{ $path }
common-prefs-not-regular = tui.json 不是常规文件，已忽略：{ $path }
common-prefs-too-large = tui.json 大于 { $max_kib } KiB，已忽略：{ $path }
common-data-dir-not-initialised = 数据目录尚未初始化；使用 { $flag } 时不会创建任何内容。
common-root-guard-skipped = 数据目录属于 uid { $uid }；以 root 身份运行时已跳过初始化。请以该用户身份运行 { $command }。
common-no-color-theme-locked = 已设置 NO_COLOR：使用无颜色主题。
common-system-data-dir = 系统服务使用 { $dir }；如需查看，请运行 { $command }。
common-suspend-unavailable = 此处无法挂起（{ $key }）：没有可恢复本程序的 shell 作业控制。按 { $quit } 退出。

## 整屏消息

common-too-small = 终端窗口太小（{ $width }x{ $height }），至少需要 { $min_width }x{ $min_height }。请调整窗口大小，或改用命令行：{ $command }。按 { $quit } 退出。

## 确认对话框

common-confirm-quit-title = 退出？
common-confirm-job-running = 正在运行。退出将停止该任务。
common-confirm-job-installing = 正在安装，无法中止。安装完成后才会退出。
common-confirm-job-running-progress = 正在运行（{ $percent }%）。退出将停止该任务。
common-confirm-keys = { $yes } 退出 · { $no } 或 { $esc } 取消 · Tab 切换
common-button-cancel = 取消
common-button-quit = 退出

## 在普通屏幕上输出的拒绝与错误

common-refusal-no-terminal = { $command } 需要交互式终端（标准输入和标准输出都必须是终端）。请改用以下命令行命令：{ $commands }
common-refusal-dumb-terminal = { $command } 无法在不支持光标控制的终端上运行（TERM=dumb）。请改用以下命令行命令：{ $commands }
common-refusal-unusable-terminal = { $command } 无法使用此终端（无法读取终端设置）。请改用以下命令行命令：{ $commands }
common-error-data-dir-relative = 数据目录必须是绝对路径：{ $path }
common-error-terminal = 终端错误：{ $details }

## 判定结果

common-verdict-malicious = 恶意
common-verdict-suspicious = 可疑
common-verdict-clean = 无威胁

common-input-capped = 输入最多保留 { $max } 个字符，其余已丢弃。
common-dialog-keys = { $yes } 确认 · { $no } 或 { $esc } 取消 · Tab 切换
common-dialog-keys-typed = 输入 { $word } 以启用按钮 · { $esc } 取消 · Tab 切换
common-dialog-keys-field = { $yes } 确认 · { $no } 或 { $esc } 取消 · { $tab } 在输入框和按钮之间切换
common-confirm-unsaved = 设置有未保存的更改。退出会丢弃它们。
common-dialog-scroll = { $scrollkeys } 滚动文字（还有内容未显示）
common-dialog-keys-typing = 输入中：{ $enter } 或 { $esc } 离开输入框并转到按钮 · { $tab } 切换
