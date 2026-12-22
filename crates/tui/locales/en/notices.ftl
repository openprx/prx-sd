# Desktop notifications of `sd agent`: what default protection did to a
# program of the user. Plain text, shown by the desktop's notification
# server; each body line is one sentence. Keep titles short.

## Refused

# Title: default protection refused something a program tried to do.
notices-refused-title = Sylvode SD blocked a program

# Body, first line: the program tried to read credential stores (SSH keys,
# browser passwords, keyrings).
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-secrets = { $program } tried to read your passwords, keys or other secrets.

# Body, first line: the program tried to change backups or write a disk.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-backups = { $program } tried to change your backups or a disk.

# Body, first line: the program tried to make itself start automatically.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-startup = { $program } tried to make itself start automatically.

# Body, first line: the program tried to change the kernel or its settings.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-kernel = { $program } tried to change the kernel or its settings.

# Body, first line: the program tried to change a security tool (sd itself,
# AppArmor, SELinux, audit).
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-security = { $program } tried to change a security tool.

# Body, first line: the program tried to talk to a system service that
# runs as root and is protected.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-service = { $program } tried to talk to a protected system service.

# Body, first line: a program that read the user's documents tried to
# send data over the network, and the connection was refused.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-send = { $program } read your documents and then tried to send data out.

# Body, first line: an application updated itself, and the scanner flagged
# a file of the update; that file is not trusted (the application may not
# start).
# $program (Text) the application's folder, or the text of notices-unknown-program
notices-refused-update = An update of { $program } was flagged by the malware scanner; the new file is not trusted.

# Body, first line: any other refusal.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-refused-other = { $program } tried to access a protected file.

# Body, second line: the file the program tried to open.
# $path (Text) the file's path
notices-refused-object = File: { $path }

# Body, last line of a refusal in a process tree that runs code piped
# straight from the internet (a command such as `curl … | sh`): there is no
# program to trust; how to run an installer the user trusts instead.
notices-refused-piped = It ran code straight from the internet. To run an installer you trust, save it to a file, check it, and run that file; if sd refuses it, its notice offers to trust that file.

# Body, last line: the command that trusts the program.
# $command (Text) the command, never translated (sudo sd trust allow PATH)
notices-refused-allow = If you trust this program: { $command }

# Body, last line of a send refusal: the command that lets this program
# send what it read, while it stays restricted otherwise.
# $command (Text) the command, never translated (sudo sd trust allow --send PATH)
notices-refused-allow-send = To let it send what it read: { $command }

# Button of a refusal notification: trust the program (the system then asks
# for an administrator's password).
notices-action-allow = Trust this program…

# Button of a refusal notification when the program came with an installed
# package: trust every program of that package (the system then asks for an
# administrator's password).
# $package (Text) the package's name
notices-action-allow-package = Trust { $package }…

# Button of a send refusal notification: let the program send what it read.
notices-action-allow-send = Let it send…

# After the button: the program is now trusted, or allowed to send.
# $program (Text) the program's path
notices-allow-done = { $program } is allowed now.

# After the button: the grant did not happen (the password was not given,
# or the program changed since the notice).
# $program (Text) the program's path
notices-allow-failed = { $program } was not allowed.

## Stopped

# Title: default protection stopped a program.
notices-stopped-title = Sylvode SD stopped a program

# Body, first line: stopped because it was destroying many files.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-stopped-destroying = { $program } was stopped: it was destroying files.

# Body, first line: stopped because it tried to install itself to run at
# start-up.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-stopped-persistence = { $program } was stopped: it tried to install itself to run at start-up.

# Body, first line: stopped because it tried to take over another program.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-stopped-takeover = { $program } was stopped: it tried to take over another program.

# Body, first line: stopped for another rule.
# $program (Text) the program's path, or the text of notices-unknown-program
notices-stopped-other = { $program } was stopped: it broke a protection rule.

# Body, last line: the service puts back what the program changed by itself;
# the command is for anything still missing afterwards.
# $command (Text) the command, never translated (sudo sd recover --tree N)
notices-stopped-undo = Its changes are being put back. If anything is still missing: { $command }

## Reverted and restored

# Title: default protection undid a change a program made.
notices-reverted-title = Sylvode SD undid a change

# Body: which program changed which file; the earlier version is back.
# $program (Text) the program's path, or the text of notices-unknown-program
# $path (Text) the file's path
notices-reverted-body = { $program } changed { $path }; the earlier version is back.

# Title: files a stopped program changed were put back.
notices-restored-title = Sylvode SD restored your files

# Body: how many files were put back.
# $count (Number) the number of files
# $program (Text) the program's path, or the text of notices-unknown-program
notices-restored-body = { $count ->
    [one] One file changed by { $program } was put back.
   *[other] { $count } files changed by { $program } were put back.
}

## Protection on

# Title, once, when default protection starts protecting after its first
# start (it learned the installed programs).
notices-active-title = Sylvode SD protects this computer

# Body of the notification above.
notices-active-body = Default protection is on: programs you download run with limits, cannot read your passwords or make themselves start with the computer, and changes they make to your files can be undone.

## Other

# Title of the notification that sums up a burst.
notices-more-title = Sylvode SD

# Body: more notices arrived at once than are shown; where to read them.
# $count (Number) the number of notices not shown
notices-more-body = { $count ->
    [one] One more protection notice: sd agent --list
   *[other] { $count } more protection notices: sd agent --list
}

# Stands for $program when the program is not known.
notices-unknown-program = A program
