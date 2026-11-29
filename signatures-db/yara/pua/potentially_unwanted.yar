rule PUA_Cryptocurrency_Miner
{
    meta:
        description = "Detects cryptocurrency mining software"
        author = "prx-sd"
        date = "2026-03-16"
        severity = "medium"

    strings:
        $pool1 = "stratum+tcp://" nocase
        $pool2 = "stratum+ssl://" nocase
        $pool3 = "pool.minergate" nocase
        $pool4 = "xmrpool" nocase
        $nicehash = "nicehash" nocase
        $algo1 = "cryptonight" nocase
        $algo2 = "randomx" nocase
        $algo3 = "ethash" nocase
        $miner1 = "xmrig" nocase
        $miner2 = "cpuminer" nocase
        $miner3 = "cgminer" nocase
        $miner4 = "bfgminer" nocase

    condition:
        // A pool address with a mining algorithm, or a miner name with a
        // pool. "nicehash" and "hashrate" are in wallet and web3 libraries
        // that Electron applications bundle; nicehash counts only with a
        // miner name.
        (1 of ($pool*) and 1 of ($algo*)) or
        (2 of ($miner*)) or
        (1 of ($pool*, $nicehash) and 1 of ($miner*))
}

rule PUA_HackTool_Mimikatz
{
    meta:
        description = "Detects Mimikatz credential dumping tool"
        author = "prx-sd"
        date = "2026-03-16"
        severity = "high"

    strings:
        $str1 = "mimikatz" nocase
        $str2 = "sekurlsa" nocase
        $str3 = "kerberos::golden" nocase
        $str4 = "lsadump::sam" nocase
        $str5 = "privilege::debug" nocase
        $str6 = "gentilkiwi" nocase
        $str7 = "wdigest" nocase
        $api1 = "LsaEnumerateLogonSessions"
        $api2 = "SamEnumerateUsersInDomain"
        $api3 = "SamQueryInformationUser"

    condition:
        3 of ($str*) or
        (1 of ($str*) and 2 of ($api*))
}

rule PUA_Remote_Admin_Tool
{
    meta:
        description = "Detects potentially unwanted remote administration tools"
        author = "prx-sd"
        date = "2026-03-16"
        severity = "low"

    strings:
        $rat1 = "WinVNC" nocase
        $rat2 = "TeamViewer" nocase
        $rat3 = "AnyDesk" nocase
        $rat4 = "RealVNC" nocase
        $rat5 = "TightVNC" nocase
        $rat6 = "UltraVNC" nocase
        $hidden1 = "hidden" nocase
        $hidden2 = "stealth" nocase
        $hidden3 = "silent" nocase
        $svc1 = "CreateService"
        $svc2 = "StartService"

    condition:
        // A Windows program that installs a named remote-desktop product as
        // a service and runs it hidden. "VNC" (3 letters, any case) matched
        // macOS screen sharing, and CreateService is a Windows API.
        uint16(0) == 0x5A4D and
        (1 of ($rat*)) and (1 of ($hidden*)) and (1 of ($svc*))
}

rule PUA_Adware_Generic
{
    meta:
        description = "Detects generic adware patterns"
        author = "prx-sd"
        date = "2026-03-16"
        severity = "low"

    strings:
        $ad1 = "advertising" nocase
        $ad2 = "sponsored" nocase
        $ad3 = "ad_click" nocase
        $ad4 = "track_install" nocase
        $browser1 = "BrowserHelper"
        $inject1 = "inject" nocase
        $reg1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects" nocase

    condition:
        // A Windows program with ad words and a browser helper object, or a
        // BHO registration with injection. "toolbar", "extension" and
        // "hook" are dictionary words, and a browser's own resources name
        // sponsored content and helpers.
        uint16(0) == 0x5A4D and
        (
            (2 of ($ad*) and $browser1) or
            ($reg1 and $inject1)
        )
}
