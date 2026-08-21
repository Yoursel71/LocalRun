rule LocalRun_Obfuscated_PowerShell_Combination
{
    meta:
        description = "Script combines PowerShell decoding and dynamic execution markers"
        severity = "high"
    strings:
        $ps = "powershell" ascii wide nocase
        $decode = "FromBase64String" ascii wide nocase
        $invoke1 = "Invoke-Expression" ascii wide nocase
        $invoke2 = "IEX(" ascii wide nocase
    condition:
        $ps and $decode and 1 of ($invoke*)
}

rule LocalRun_Script_Download_Execute_Combination
{
    meta:
        description = "Script combines download and process execution primitives"
        severity = "medium"
    strings:
        $download1 = "DownloadString" ascii wide nocase
        $download2 = "DownloadFile" ascii wide nocase
        $download3 = "Invoke-WebRequest" ascii wide nocase
        $execute1 = "Start-Process" ascii wide nocase
        $execute2 = "WScript.Shell" ascii wide nocase
    condition:
        1 of ($download*) and 1 of ($execute*)
}
