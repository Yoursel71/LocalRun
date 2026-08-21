rule LocalRun_PE_Multi_Behavior_Strings
{
    meta:
        description = "PE-like file contains execution, network, and persistence-related strings"
        severity = "medium"
    strings:
        $mz = { 4D 5A }
        $exec1 = "CreateProcess" ascii wide
        $exec2 = "ShellExecute" ascii wide
        $net1 = "WinHttpOpen" ascii wide
        $net2 = "InternetOpen" ascii wide
        $persist1 = "CurrentVersion\\Run" ascii wide
        $persist2 = "CreateService" ascii wide
    condition:
        $mz at 0 and 1 of ($exec*) and 1 of ($net*) and 1 of ($persist*)
}
