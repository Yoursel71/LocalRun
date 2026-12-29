# Runs once inside the guest at the first logon, while the image is being built.
# Names of groups and accounts depend on the language of Windows, so SIDs are used.
$ErrorActionPreference = 'Stop'
$port = @([IO.Ports.SerialPort]::GetPortNames())[0]
if (-not $port) { $port = 'COM1' }
function Say($text) {
    foreach ($attempt in 1..5) {  # the port can be busy for a moment
        cmd.exe /c "(echo LOCALRUN $text >\\.\$port) 2>nul"
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Milliseconds 500
    }
}

try {
    if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'LocalRun Sandbox') { throw 'This is not the LocalRun virtual machine.' }
    $program = $PSScriptRoot
    $data = "$env:ProgramData\LocalRun"
    if (Test-Path "$data\setup.log") {
        Select-String "$data\setup.log" -Pattern '^LOCALRUN (.+)' -ErrorAction SilentlyContinue | ForEach-Object { Say $_.Matches[0].Groups[1].Value.Trim() }
        Remove-Item "$data\setup.log" -ErrorAction SilentlyContinue
    }

    # A static address without gateway or DNS server.
    $card = Get-NetAdapter -Physical | Select-Object -First 1
    Set-NetIPInterface -InterfaceIndex $card.ifIndex -AddressFamily IPv4 -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $card.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    Get-NetRoute -InterfaceIndex $card.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
    New-NetIPAddress -InterfaceIndex $card.ifIndex -IPAddress 10.10.10.2 -PrefixLength 24 | Out-Null
    Say 'network ready'

    # The sample's user may read the marker, not change it. SYSTEM and Administrators keep full access.
    icacls.exe $data /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

    # Accounts normally expire after 42 days; the image has to keep working.
    Set-LocalUser -Name labuser -PasswordNeverExpires $true
    foreach ($timeout in 'monitor-timeout-ac', 'standby-timeout-ac', 'hibernate-timeout-ac') { powercfg.exe /change $timeout 0 }
    # The agent reads these logs. Neither of them is on by default.
    wevtutil.exe sl Microsoft-Windows-TaskScheduler/Operational /e:true
    auditpol.exe /set '/subcategory:{0CCE9235-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null  # user account management

    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 4 -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    $logon = New-ScheduledTaskTrigger -AtLogOn -User $user
    foreach ($task in @(@('LocalRun capture', 'capture', 'Highest'), @('LocalRun open', 'open', 'Limited'))) {
        Register-ScheduledTask -TaskName $task[0] -Trigger $logon -Settings $settings -Force `
            -Action (New-ScheduledTaskAction -Execute "$program\LocalRun.Runner.exe" -Argument $task[1]) `
            -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel $task[2]) | Out-Null
    }
    Say 'tasks ready'

    $defender = Get-MpComputerStatus
    Say "defender realtime $($defender.RealTimeProtectionEnabled)"
    Say "runner refuses without a disc: $((Start-Process "$program\LocalRun.Runner.exe" -ArgumentList open -Wait -PassThru -WindowStyle Hidden).ExitCode)"
    # Let the work that Windows does after installation finish here, not in the first run.
    Start-Sleep -Seconds 300
    Remove-Item "$program\install.ps1", "$env:SystemRoot\Panther\unattend.xml" -Force -ErrorAction SilentlyContinue
    Say 'IMAGE READY'
}
catch { Say "FAILED $($_.Exception.Message -replace '[^\w .:\\-]', ' ')" }
shutdown.exe /s /t 5
