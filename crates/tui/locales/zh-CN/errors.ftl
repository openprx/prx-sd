## 错误代码

errors-error-code-invalid-input = 输入无效
errors-error-code-not-found = 未找到
errors-error-code-ambiguous = 匹配不唯一
errors-error-code-already-exists = 已存在
errors-error-code-permission-denied = 权限不足
errors-error-code-refused = 操作被拒绝
errors-error-code-not-supported = 不支持
errors-error-code-needs-confirmation = 需要确认
errors-error-code-busy = 已在运行
errors-error-code-cancelled = 已取消
errors-error-code-network = 网络错误
errors-error-code-integrity = 完整性校验失败
errors-error-code-corrupt = 数据已损坏
errors-error-code-io = 读写错误
errors-error-code-engine = 引擎错误
errors-error-code-unknown = 意外错误

## 错误详情

errors-details = 详情：{ $details }
errors-path = 路径：{ $path }
errors-invalid-field = { $field }：{ $reason }
errors-invalid-targets = 扫描目标：{ $reason }
errors-invalid-data-dir = 数据目录：{ $reason }
errors-invalid-exclude-paths = 排除路径：{ $reason }
errors-invalid-quarantine-id = 隔离 ID：{ $reason }
errors-invalid-restore-target = 恢复目标：{ $reason }
errors-subject = { $what }：{ $detail }
errors-subject-config = 配置文件：{ $detail }
errors-subject-file = 文件：{ $detail }
errors-subject-quarantine-entry = 隔离条目：{ $detail }
errors-subject-quarantine = 隔离区：{ $detail }
errors-subject-signature-database = 特征库：{ $detail }
errors-subject-hosts-file = hosts 文件：{ $detail }
errors-subject-blocklist-domains = 要拦截的域名：{ $detail }
errors-ambiguous = { $prefix } 匹配 { $matches ->
   *[other] { $matches } 个条目
}
errors-integrity = { $what }：应为 { $expected }，实际为 { $actual }

## 拒绝原因

errors-refusal-system-directory = 该路径位于受保护的系统目录中
errors-refusal-parent-dir-component = 该路径包含“..”
errors-refusal-symlink = 该路径是符号链接
errors-refusal-not-a-regular-file = 该路径不是普通文件
errors-refusal-archive-entry-escapes = 压缩包中的条目指向目标目录之外
errors-refusal-archive-entry-link = 压缩包中的条目是链接
errors-refusal-archive-too-large = 压缩包过大
errors-refusal-data-dir-not-trusted = 数据目录对当前用户不可信：其他用户可以修改它，因此不会使用或更改其中的任何内容。请以其所有者身份运行，或使用只有你能修改的数据目录
errors-refusal-target-changed = 文件在操作过程中发生了变化，已保持原样；请重试
errors-refusal-hard-linked = 该文件还有其他硬链接
errors-refusal-vault-full = 隔离区所在的文件系统已满；请释放空间后重试
errors-refusal-too-large = 文件太大，隔离区无法接收
errors-refusal-untrusted-vault = 隔离区属于其他用户，不使用记录的路径
errors-refusal-ownership-not-applied = 文件系统没有应用所有者或权限
errors-refusal-untrusted-data-dir-foreign-owner = 以 root 运行时不使用该数据目录：其路径属于 uid { $owner }（{ $path }）。请以该用户身份运行 sd tui 或 sd update。
errors-refusal-untrusted-data-dir-writable-by-others = 以 root 运行时不使用该数据目录：其他用户可以写入其路径（{ $path }）。请以该目录所有者的身份运行 sd tui 或 sd update。
errors-refusal-untrusted-data-dir-untrusted-mount = 以 root 运行时不使用该数据目录：其文件系统不能可靠地保存所有者（{ $path }）。请以该目录所有者的身份运行 sd tui 或 sd update。
errors-refusal-untrusted-data-dir-hard-linked = 以 root 运行时不使用该数据目录：特征库文件有其他硬链接（{ $path }）。请以该目录所有者的身份运行 sd tui 或 sd update。
errors-refusal-signature-db-untrusted = 未打开特征库：其中的条目可被其他用户修改、链接到别处或类型不对。请修复该条目，或以数据目录所有者的身份更新

## 需要更高权限的操作

errors-operation-modify-hosts-file = 修改 hosts 文件需要 root 权限；请运行 { $command }
errors-operation-read-data-dir = 数据目录属于其他用户
errors-operation-write-data-dir = 当前用户无法写入数据目录
errors-operation-read-quarantine = 隔离区属于其他用户
errors-operation-write-quarantine = 当前用户无法写入隔离区
errors-operation-restore-file = 当前用户无法写入恢复目标
errors-operation-read-file = 当前用户无法读取该文件
errors-operation-watch-path = 当前用户无法读取该路径
errors-operation-replace-file = 替换该文件需要其所在目录的写权限
errors-operation-remove-file = 当前用户无法写入该文件所在的目录，文件未被隔离

## 数据目录权限问题的处理办法

errors-hint-root-owned = 请运行 { $command }
errors-hint-owner = 请以其所有者（uid { $uid }）身份运行 { $command }
errors-hint-owner-unknown = 请以数据目录所有者的身份运行 { $command }

## 任务

errors-job-kind-scan = 扫描
errors-job-kind-signature-update = 特征库更新
errors-job-kind-adblock-sync = 广告拦截列表同步
errors-job-kind-session-monitor = 会话监控

## 权限标记

errors-privilege-root = ROOT
errors-privilege-user = 普通用户
errors-privilege-unknown = 未知

## 服务状态

errors-service-state-running = 服务：运行中（PID { $pid }）
errors-service-state-stale-pid-file = 服务：PID 文件已失效（PID { $pid }）
errors-service-state-not-detected = 服务：未运行

## 健康警告

errors-health-warning-signatures-never-updated = 特征库从未更新
errors-health-warning-signatures-stale = 特征库已有 { $days } 天未更新
errors-health-warning-no-yara-rules = 未安装 YARA 规则
errors-health-warning-signature-db-unreadable = 无法读取特征库
errors-health-warning-service-not-detected = 未检测到防护服务
errors-health-warning-stale-pid-file = 服务 PID 文件已失效（PID { $pid }）
errors-health-warning-data-dir-not-writable = 数据目录不可写
errors-health-warning-quarantine-unreadable = 无法读取隔离区
errors-health-warning-service-not-verified = 防护服务正在运行，但未经验证（PID { $pid }）
errors-health-warning-service-not-verified-no-pid = 无法验证防护服务
errors-health-warning-service-uses-other-data-dir = 防护服务使用的数据目录是 { $dir }，而不是当前目录
errors-health-warning-service-watches-nothing = 防护服务未监视任何文件夹或文件系统
errors-health-warning-service-detect-only-no-auth-source = 防护服务能检测威胁，但当前的监控方式无法拦截
errors-health-warning-service-detect-only-block-off = 防护服务能检测威胁，但拦截已关闭
errors-health-warning-service-detect-only-verdict-unavailable = 防护服务目前无法拦截威胁，因为部分扫描组件不可用
errors-health-warning-service-detect-only-unspecified = 防护服务能检测威胁，但不拦截
errors-health-warning-service-detect-only-not-reported = 防护服务未报告是否拦截威胁（升级后请重启该服务）
errors-health-warning-service-detect-only-partial-coverage = 防护服务无法在所有位置拦截威胁，因为部分文件系统上无法监视程序启动
errors-health-warning-service-detect-only-unconfined-workers = 防护服务不拦截威胁，因为扫描进程未被隔离（缺少扫描用户或系统调用过滤）
errors-health-warning-service-detect-only-default-protection-off = 防护服务不拦截威胁，因为针对未知程序的默认防护未完全运行
errors-health-warning-service-detect-only-baseline-pending = 防护服务暂不拦截威胁，因为首次清点已安装程序尚未完成

errors-health-warning-yara-rule-files-failed = 有 { $count } 个 YARA 规则文件加载失败
errors-health-warning-yara-counts-stale = YARA 规则统计已过时
errors-health-warning-yara-counts-missing = 尚未统计 YARA 规则
errors-health-warning-data-dir-untrusted = 数据目录不受信任：仅加载内置规则，自动操作已关闭
errors-health-warning-signature-db-untrusted = 未打开特征库：其中的文件可被其他用户修改，或链接到别处。请以数据目录所有者的身份运行 { $command }。

## 无法验证服务的原因

errors-service-proof-failure-directory-not-trusted = 其套接字目录不属于 root，或可被他人写入
errors-service-proof-failure-socket-not-trusted = 其状态套接字不是 root 拥有的套接字
errors-service-proof-failure-connect-failed = 无法连接其状态套接字
errors-service-proof-failure-peer-not-root = 应答的进程不是 root
errors-service-proof-failure-peer-pid-mismatch = 应答中的进程与实际进程不符
errors-service-proof-failure-timeout = 未及时应答
errors-service-proof-failure-bad-reply = 返回了无效的状态应答
errors-service-proof-failure-stalled = 已超过 30 秒无响应

## 已验证服务的防护模式

errors-enforcement-blocking = 拦截
errors-enforcement-detect-only = 仅检测
errors-enforcement-unknown = 未报告

## 配置文件布局

errors-config-layout-flat = 设置保存在配置文件的顶层
errors-config-layout-nested = 设置保存在嵌套的“scan”部分中
errors-config-layout-mixed = 两种布局中都有设置；以顶层为准
errors-config-layout-absent = 没有配置文件；使用默认值

## 处置操作

errors-action-taken-report-only = 仅报告
errors-action-taken-quarantined = 已隔离（{ $id }）
errors-action-taken-blocked = 已阻止
errors-action-taken-process-killed = 已终止进程 { $name }（PID { $pid }）
errors-action-taken-persistence-cleaned = 已清除持久化项：{ $kind }（{ $detail }）
errors-action-taken-deleted = 已删除
errors-action-taken-network-isolated = 已断开网络
errors-action-taken-added-to-blocklist = 已加入阻止列表
errors-action-taken-whitelisted = 已允许

## 后备

errors-unknown-value = 未知值

## 检测方式

errors-detection-kind-hash = 已知哈希
errors-detection-kind-yara-rule = YARA 规则
errors-detection-kind-heuristic = 启发式
errors-detection-kind-behavioral = 行为分析
