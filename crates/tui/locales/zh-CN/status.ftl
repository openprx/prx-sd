## 总体判定

status-overall-protected = 已受保护
status-overall-attention = 需要注意
status-overall-at-risk = 存在风险
status-overall-not-checked = 未检查
status-overall-monitoring = 监测中（仅检测）

## 健康状况

status-health-heading = 健康状况
status-health-ok = 未发现问题。
status-loading = 正在读取状态。
status-service-row-unverified = 服务：运行中，未验证（PID { $pid }）
status-service-unknown = 无法读取防护服务的状态
status-service-untrusted = 无法验证防护服务（{ $reason }）
status-service-rechecking = 防护服务状态已变化，正在重新检查
status-service-row-verified = 服务：运行中（PID { $pid }，{ $backend }）
status-service-mode-label = 防护模式：
status-service-watching-label = 监视对象：
status-service-version-label = 版本：
status-service-row-untrusted = 服务：未验证（{ $reason }）
status-service-row-unsupported = 服务：此平台无法验证
status-dashboard-failed = 无法读取状态
status-note-label = 提示：
status-yes = 是
status-no = 否
status-capability-data-dir = 数据目录可写：
status-capability-hosts = hosts 文件可写：

## 未读取状态的原因

status-gate-read-only = 使用 { $flag } 时不读取完整状态（读取仍可能写入数据库）。
status-gate-root-owned = 数据目录属于 root；如需查看完整状态，请运行 { $command }。
status-gate-foreign-owner = 数据目录属于 uid { $uid }；如需查看完整状态，请以该用户身份运行 { $command }。
status-gate-owner-unknown = 无法确定数据目录的所有者；以 root 身份运行时不读取完整状态。

## 处理办法

status-fix-keys = 按 { $screen }
status-fix-keys-then = 按 { $screen }，再按 { $key }
status-fix-keys-details = 按 { $screen } 查看详情
status-fix-run = 运行 { $command }

## 特征库与规则

status-signatures-label = 特征库：
status-signatures = 版本 { $version }，{ $sha256 } 个 SHA-256 和 { $md5 } 个 MD5 哈希
status-signatures-builtin = 仅内置特征，{ $sha256 } 个 SHA-256 和 { $md5 } 个 MD5 哈希
status-signatures-none = 未安装
status-updated-label = 更新时间：
status-updated-ago = { $date }（{ $days ->
    [0] 今天
   *[other] { $days } 天前
}）
status-updated = { $date }
status-updated-never = 从未更新
status-updated-never-builtin = 从未更新（仅内置特征）
status-yara-label = YARA 规则文件：
status-count = { $count }
status-commit-label = 提交：

## 隔离区、广告拦截、威胁

status-quarantine-label = 隔离区：
status-quarantine = { $count } 个文件，{ $value } { $unit }
status-quarantine-none = 空
status-adblock-label = 广告拦截：
status-on = 开
status-off = 关
status-per-day-label = 每日威胁：
status-recent-heading = 最近的威胁
status-recent-none = 没有威胁记录。
