rule LocalRun_Multiple_Common_Packer_Markers
{
    meta:
        description = "PE-like file contains multiple common packer section markers"
        severity = "low"
    strings:
        $mz = { 4D 5A }
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
    condition:
        $mz at 0 and 2 of ($upx*)
}
