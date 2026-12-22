// Default YARA Detection Rules for File Integrity Monitor (FIM) v2.3
// Single source of truth loaded by src/fim/intel/yara_scanner.py.
// Add custom .yar / .yara files to this directory to expand threat signatures.

rule WebShell_PHP_Generic {
    meta:
        description = "Detects common PHP webshell patterns (eval base64 / system execution)"
        severity = "CRITICAL"
        attack_id = "T1505.003"
    strings:
        $eval1 = "eval(base64_decode(" nocase
        $eval2 = "eval(gzinflate(" nocase
        $eval3 = "assert($_POST" nocase
        $eval4 = "passthru($_GET" nocase
        $eval5 = "shell_exec($_REQUEST" nocase
        $c99 = "c99shell" nocase
        $r57 = "r57shell" nocase
        $wso = "WSOset" nocase
    condition:
        any of them
}

rule Suspicious_Reverse_Shell {
    meta:
        description = "Detects reverse shell execution payloads in scripts"
        severity = "HIGH"
        attack_id = "T1059.004"
    strings:
        $bash_rev1 = "/dev/tcp/" ascii
        $bash_rev2 = "bash -i >& /dev/tcp" ascii
        $nc_rev1 = "nc -e /bin/sh" ascii
        $nc_rev2 = "nc -e /bin/bash" ascii
        $python_rev = "socket.socket(socket.AF_INET,socket.SOCK_STREAM)" ascii
        $perl_rev = "perl -e 'use Socket;" ascii
    condition:
        any of them
}

rule CryptoMiner_Signature {
    meta:
        description = "Detects cryptocurrency miner artifacts and stratum pool connections"
        severity = "HIGH"
        attack_id = "T1496"
    strings:
        $xmrig1 = "xmrig" nocase
        $stratum1 = "stratum+tcp://" ascii
        $stratum2 = "stratum+ssl://" ascii
        $pool = "mine.moneropool.com" ascii
    condition:
        any of them
}

rule Obfuscated_Script_Dropper {
    meta:
        description = "Detects base64 piped directly into bash or sh interpreter"
        severity = "HIGH"
        attack_id = "T1027"
    strings:
        $pipe_sh1 = "base64 -d | sh" ascii
        $pipe_sh2 = "base64 -d | bash" ascii
        $pipe_sh3 = "base64 --decode | bash" ascii
        $curl_bash = "curl -s http" ascii
    condition:
        ($curl_bash and ($pipe_sh1 or $pipe_sh2 or $pipe_sh3))
}
