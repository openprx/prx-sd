## 状态

network-state-enabled = 广告拦截：已开启
network-state-disabled = 广告拦截：已关闭
network-state-recorded-enabled = 广告拦截：已开启（不受信任数据目录中的记录）
network-state-recorded-disabled = 广告拦截：已关闭（不受信任数据目录中的记录）
network-state-hosts-cleared = 广告拦截：已关闭（已从 hosts 文件中移除 Sylvode SD 写入的行）
network-state-unknown = 广告拦截：尚未读取
network-load-failed = 广告拦截：无法读取状态。
network-busy-enabling = 正在开启广告拦截…
network-busy-disabling = 正在关闭广告拦截…
network-busy-syncing = 正在下载过滤列表…
network-untrusted-notice = 只读：数据目录不受信任，因为其他用户可以修改它。列表按配置显示，均未读取。不会下载、检查或更改任何内容。
network-untrusted-notice-root = 数据目录不受信任。只能关闭拦截：仅从 hosts 文件中移除 Sylvode SD 写入的行；列表和设置不会更改。
network-note-hosts-cleared = 不受信任数据目录中的记录仍为开，未作更改。
network-note-root = 当前以 root 运行：此处无法开启广告拦截或同步，因为这会在此数据目录中写入属于 root 的文件。可在终端运行 { $command }，它使用 root 自己的设置和列表开启拦截。
network-note-hosts-root = 开启或关闭广告拦截需要修改 hosts 文件，须有 root 权限。可在终端运行 { $command }，它使用 root 自己的设置和列表，而非这里显示的列表。
network-hosts-file = hosts 文件：{ $path }
network-rules = 规则：{ $count }
network-last-sync = 上次同步：{ $time }
network-last-sync-never = 上次同步：从未

## 域名检查

network-check-heading = 域名检查
network-check-label = 域名或网址：
network-check-placeholder = 按 { $key } 输入
network-check-unavailable = 不可用（{ $reason }）
network-check-input-hint = { $enter } 检查 · { $esc } 退出
network-check-running = 正在检查…
network-check-blocked = { $input } 在过滤列表中（{ $category }）
network-check-allowed = { $input } 不在已启用的过滤列表中
network-check-not-active = 广告拦截已关闭，目前不会被拦截。
network-check-filter = 过滤列表：{ $filter }
network-check-rule = 规则：{ $rule }
network-input-empty = 请输入要检查的域名或网址。
network-input-too-long = 输入过长（最多 { $limit } 字节）。
network-input-invalid = 输入不能包含空格或控制字符。

## 过滤列表

network-lists-heading = 过滤列表
network-lists-empty = 没有配置过滤列表。
network-list-on = 开
network-list-off = 关
network-list-cached = 已下载
network-list-not-cached = 未下载
network-lists-not-downloaded = 已开启但未下载的列表在同步之前不会拦截任何内容。

## 列表和被拦截请求的类别

network-category-ads = 广告
network-category-tracking = 跟踪
network-category-malware = 恶意软件
network-category-social = 社交媒体
network-category-annoyances = 干扰内容
network-category-unknown = 未知

## 拦截记录

network-log-heading = 被拦截的请求（最新 { $count } 条）
network-log-heading-none = 被拦截的请求
network-log-empty = 没有被拦截的请求记录。
network-log-failed = 无法读取拦截记录。
network-log-no-time = --

## 确认对话框

network-confirm-enable-title = 开启广告拦截？
network-confirm-disable-title = 关闭广告拦截？
network-confirm-hosts = hosts 文件：{ $path }
network-confirm-enable-body = 已启用过滤列表中的域名（{ $rules } 条规则）将写入 hosts 文件。已过期的列表会先下载。
network-confirm-disable-consequence = 已启用过滤列表中的域名（{ $rules } 条规则，包括恶意软件域名）将不再被拦截，对本机所有用户生效。
network-confirm-disable-consequence-unread = 过滤列表中的域名（包括恶意软件域名）将不再被拦截，对本机所有用户生效。
network-confirm-disable-body = Sylvode SD 写入 hosts 文件的行会被移除，其他行保持不变。
network-button-enable = 开启
network-button-disable = 关闭

## 结果（状态栏）

network-done-enabled = 广告拦截已开启：拦截 { $domains } 个域名，加载 { $lists } 个列表。
network-done-disabled = 广告拦截已关闭。
network-done-disabled-untrusted = Sylvode SD 写入 hosts 文件的行已移除。不受信任数据目录中的开关设置保持不变。
network-done-synced = 过滤列表已下载：{ $synced } 个列表，{ $rules } 条规则。
