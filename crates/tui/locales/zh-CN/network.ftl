## 状态

network-state-enabled = 广告拦截：开
network-state-disabled = 广告拦截：关
network-state-recorded-enabled = 广告拦截：开（不可信数据目录中的记录）
network-state-recorded-disabled = 广告拦截：关（不可信数据目录中的记录）
network-state-unknown = 广告拦截：尚未读取
network-load-failed = 广告拦截：无法读取状态。
network-busy-enabling = 正在开启广告拦截…
network-busy-disabling = 正在关闭广告拦截…
network-busy-syncing = 正在下载过滤列表…
network-untrusted-notice = 只读：数据目录不可信，因为其他用户可以修改它。列表按配置显示，均未读取。不会下载、检查或更改任何内容。
network-untrusted-notice-root = 数据目录不可信。只能关闭拦截：仅从 hosts 文件中移除本产品写入的行；列表和设置不会更改。
network-note-hosts-cleared = 本产品写入的行已从 hosts 文件中移除。不可信数据目录中的开关设置保持不变，因此仍显示为开。
network-note-root = 当前以 root 运行：不提供开启广告拦截和同步，因为这会以 root 身份把过滤文件写入数据目录。请使用普通用户账户。
network-note-hosts-root = 修改 hosts 文件需要 root。{ $command } 使用系统范围（root）的配置和列表开启拦截，而不是这里显示的列表。
network-note-hosts-root-disable = { $command } 关闭系统范围（root）配置的拦截。
network-hosts-file = hosts 文件：{ $path }
network-rules = 规则：{ $count }
network-last-sync = 上次同步：{ $time }
network-last-sync-never = 上次同步：从未

## 域名检查

network-check-heading = 域名检查
network-check-label = 域名或网址：
network-check-placeholder = 按 { $key } 用过滤列表检查域名或网址
network-check-running = 正在检查…
network-check-blocked = { $input } 已被拦截（{ $category }）
network-check-allowed = { $input } 未被拦截
network-check-filter = 过滤器：{ $filter }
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

## 列表和被拦截请求的类别

network-category-ads = 广告
network-category-tracking = 跟踪
network-category-malware = 恶意软件
network-category-social = 社交媒体
network-category-annoyances = 干扰内容
network-category-unknown = 未知

## 拦截记录

network-log-heading = 被拦截的请求（最新 { $count } 条）
network-log-empty = 没有被拦截的请求记录。
network-log-failed = 无法读取拦截记录。
network-log-no-time = --

## 确认对话框

network-confirm-enable-title = 开启广告拦截？
network-confirm-disable-title = 关闭广告拦截？
network-confirm-hosts = hosts 文件：{ $path }
network-confirm-enable-body = 已启用过滤列表中的域名（{ $rules } 条规则）将写入 hosts 文件。已过期的列表会先下载。
network-confirm-disable-body = PRX-SD 写入 hosts 文件的行将被移除，其他行保持不变。
network-button-enable = 开启
network-button-disable = 关闭

## 结果（状态栏）

network-done-enabled = 广告拦截已开启：拦截 { $domains } 个域名，加载 { $lists } 个列表。
network-done-disabled = 广告拦截已关闭。
network-done-disabled-untrusted = 本产品写入的行已从 hosts 文件中移除。不可信数据目录中的开关设置保持不变。
network-done-synced = 过滤列表已下载：{ $synced } 个列表，{ $rules } 条规则。
