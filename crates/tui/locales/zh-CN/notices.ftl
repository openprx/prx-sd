## Refused

notices-refused-title = Sylvode SD 拦截了一个程序
notices-refused-secrets = { $program } 试图读取您的密码、密钥或其他机密信息。
notices-refused-backups = { $program } 试图更改您的备份或磁盘。
notices-refused-startup = { $program } 试图让自己开机自动运行。
notices-refused-kernel = { $program } 试图更改内核或内核设置。
notices-refused-security = { $program } 试图更改安全工具。
notices-refused-service = { $program } 试图与受保护的系统服务通信。
notices-refused-send = { $program } 读取了您的文档，随后试图向外发送数据。
notices-refused-update = { $program } 的一次更新被恶意软件扫描器标记；新文件不受信任。
notices-refused-other = { $program } 试图访问受保护的文件。
notices-refused-object = 文件：{ $path }
notices-refused-piped = 它直接运行了来自互联网的代码。若要运行您信任的安装程序，请先将其保存为文件，检查后再运行该文件；如果 sd 拦截了它，提示中会提供信任该文件的选项。
notices-refused-allow = 如果您信任此程序：{ $command }
notices-refused-allow-send = 如果允许它发送所读取的内容：{ $command }
notices-action-allow = 信任此程序…
notices-action-allow-package = 信任 { $package }…
notices-action-allow-send = 允许它发送…
notices-allow-done = 已允许 { $program }。
notices-allow-failed = 未允许 { $program }。

## Stopped

notices-stopped-title = Sylvode SD 停止了一个程序
notices-stopped-destroying = { $program } 已被停止：它正在破坏文件。
notices-stopped-persistence = { $program } 已被停止：它试图把自己设为开机自动运行。
notices-stopped-takeover = { $program } 已被停止：它试图控制另一个程序。
notices-stopped-other = { $program } 已被停止：它违反了保护规则。
notices-stopped-undo = 正在自动恢复它所做的更改。如果仍有缺失：{ $command }

## Reverted and restored

notices-reverted-title = Sylvode SD 撤销了一项更改
notices-reverted-body = { $program } 更改了 { $path }；之前的版本已恢复。
notices-restored-title = Sylvode SD 恢复了您的文件
notices-restored-body = { $program } 更改的 { $count } 个文件已恢复。

## Protection on

notices-active-title = Sylvode SD 正在保护这台电脑
notices-active-body = 默认防护已开启：您下载的程序在受限状态下运行，不能读取您的密码，也不能让自己开机自动运行；它们对您文件的更改可以撤销。

## Other

notices-more-title = Sylvode SD
notices-more-body = 另有 { $count } 条保护通知：sd agent --list
notices-unknown-program = 某个程序
