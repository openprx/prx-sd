## 页眉

common-header-title = { $product } { $version }
common-header-service-checking = 服务：正在检查…
common-header-service-unknown = 服务：未知
common-badge-read-only = 只读

## 导航

common-screen-status = 状态
common-screen-status-short = 状态
common-screen-scan = 扫描
common-screen-scan-short = 扫描
common-screen-quarantine = 隔离区
common-screen-quarantine-short = 隔离
common-screen-protection = 防护
common-screen-protection-short = 防护
common-screen-signatures = 签名
common-screen-signatures-short = 签名
common-screen-network = 网络
common-screen-network-short = 网络
common-screen-settings = 设置
common-screen-settings-short = 设置
common-screen-logs = 日志
common-screen-logs-short = 日志
common-not-available = 此版本中尚不可用。

## 页脚

common-hint-screens = 切换页面
common-hint-switch = 上一页/下一页
common-hint-quit = 退出
common-status-error-label = 错误：
common-status-warning-label = 警告：
common-gap = { "" }
common-detail-joiner = { "：" }

## 状态栏提示

common-theme-unknown = 未知主题“{ $name }”，已使用 { $fallback }（可选：{ $choices }）。
common-lang-unknown = 语言“{ $tag }”不可用，已使用英语（可选：{ $choices }）。
common-prefs-corrupt = 已忽略 { $path }（{ $details }）。
common-prefs-symlink = 已忽略 { $path }：它是符号链接，不会跟随。
common-prefs-not-regular = 已忽略 { $path }：它不是普通文件。
common-prefs-too-large = 已忽略 { $path }：文件大于 { $max_kib } KiB。
common-data-dir-not-initialised = 数据目录 { $path } 不存在或尚未初始化；使用 { $flag } 时不会创建任何内容。
common-suspend-unavailable = 此处无法挂起（{ $key }）：没有可恢复本程序的 shell 作业控制。按 { $quit } 退出。

## 整屏消息

common-too-small = 终端窗口太小（{ $width }x{ $height }），至少需要 { $min_width }x{ $min_height }。请调整窗口大小，或使用命令行 { $command }。

## 在普通屏幕上输出的拒绝与错误

common-refusal-no-terminal = { $command } 需要交互式终端（标准输入和标准输出都必须是终端）。请改用以下命令行命令：{ $commands }
common-refusal-dumb-terminal = { $command } 无法在不支持光标控制的终端上运行（TERM=dumb）。请改用以下命令行命令：{ $commands }
common-refusal-unusable-terminal = { $command } 无法使用此终端（无法读取终端设置）。请改用以下命令行命令：{ $commands }
common-error-data-dir-relative = 数据目录必须是绝对路径：{ $path }
common-error-terminal = 终端错误：{ $details }

## 判定结果

common-verdict-malicious = 恶意
common-verdict-suspicious = 可疑
common-verdict-clean = 安全
