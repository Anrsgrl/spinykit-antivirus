// Spinykit's own static behaviour rules for Windows programs: what the code is built to do, read from its
// imports and strings. `flag` = suspicious trait (counts only for unsigned programs from the internet),
// `threat` = a detection on its own.
import "pe"

rule injects_into_processes {
    meta: flag = "Writes code into other processes"
    condition:
        pe.is_pe and pe.imports("kernel32.dll", "VirtualAllocEx") and pe.imports("kernel32.dll", "WriteProcessMemory") and
        (pe.imports("kernel32.dll", "CreateRemoteThread") or pe.imports("ntdll.dll", "NtCreateThreadEx") or
         pe.imports("kernel32.dll", "QueueUserAPC") or pe.imports("kernel32.dll", "SetThreadContext"))
}

rule process_hollowing {
    meta: flag = "Replaces another program's code (process hollowing)"
    condition:
        pe.is_pe and (pe.imports("ntdll.dll", "NtUnmapViewOfSection") or pe.imports("ntdll.dll", "ZwUnmapViewOfSection")) and
        pe.imports("kernel32.dll", "SetThreadContext") and pe.imports("kernel32.dll", "ResumeThread")
}

rule browser_password_stealer {
    meta: flag = "Reads saved browser passwords"
    strings:
        $login = "Login Data" ascii wide
        $state = "Local State" ascii wide
        $key = "encrypted_key" ascii wide
        $ff = "logins.json" ascii wide
    condition:
        pe.is_pe and pe.imports("crypt32.dll", "CryptUnprotectData") and (($login and ($state or $key)) or ($ff and $login))
}

rule keylogger {
    meta: flag = "Records keystrokes"
    condition:
        pe.is_pe and (pe.imports("user32.dll", "SetWindowsHookExA") or pe.imports("user32.dll", "SetWindowsHookExW")) and
        (pe.imports("user32.dll", "GetAsyncKeyState") or pe.imports("user32.dll", "GetKeyboardState")) and
        (pe.imports(/wininet.dll/i, /^Internet/) or pe.imports(/ws2_32.dll/i, /./) or pe.imports(/winhttp.dll/i, /./))
}

rule ransomware_behaviour {
    meta: threat = "Ransomware behaviour (encrypts files, deletes backups)"
    strings:
        $shadow1 = "delete shadows" nocase ascii wide
        $shadow2 = "shadowcopy delete" nocase ascii wide
        $bcd = "recoveryenabled no" nocase ascii wide
        $note1 = "your files have been encrypted" nocase ascii wide
        $note2 = "your files are encrypted" nocase ascii wide
        $note3 = "decrypt your files" nocase ascii wide
        $note4 = "bitcoin" nocase ascii wide
    condition:
        pe.is_pe and any of ($shadow*, $bcd) and 2 of ($note*) and
        (pe.imports(/advapi32.dll/i, /^Crypt(Encrypt|GenKey|ImportKey)$/) or pe.imports("bcrypt.dll", "BCryptEncrypt"))
}
