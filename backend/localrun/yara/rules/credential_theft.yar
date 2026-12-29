rule LocalRun_Browser_Stealer_Indicators
{
    meta:
        description = "PE references browser profile paths, DPAPI decryption, and SQLite together"
        severity = "high"
        mitre = "T1555.003,T1539"
    strings:
        $mz = { 4D 5A }
        $path1 = "User Data\\Default" ascii wide nocase
        $path2 = "Login Data" ascii wide
        $path3 = "\\Cookies" ascii wide
        $path4 = "Local State" ascii wide
        $ff1 = "logins.json" ascii wide
        $ff2 = "key4.db" ascii wide
        $api1 = "CryptUnprotectData" ascii wide
        $api2 = "SQLite format 3" ascii
    condition:
        $mz at 0 and $api1 and $api2 and 2 of ($path*, $ff*)
}
