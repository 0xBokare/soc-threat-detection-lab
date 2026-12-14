# Read-only service and Sysmon Event 1 metadata. Suppress command lines and user data.
$ErrorActionPreference = 'Stop'
[DateTime]::UtcNow.ToString('o')
$channel = 'Microsoft-Windows-Sysmon/Operational'
$agent = Get-Service -Name 'WazuhSvc'
$sysmon = @(Get-Service -Name 'Sysmon*' | Where-Object { $_.Name -in 'Sysmon','Sysmon64' })
$agent, $sysmon | ForEach-Object { $_ } | Select-Object Name, Status
if (!$sysmon.Count -or $agent.Status -ne 'Running' -or
    @($sysmon | Where-Object Status -ne 'Running').Count) {
    throw 'Verify agent and Sysmon service names and states.'
}
Get-WinEvent -ListLog $channel | Select-Object LogName, IsEnabled, RecordCount
Get-WinEvent -FilterHashtable @{LogName=$channel; Id=1} -MaxEvents 3 |
    Select-Object RecordId, Id, @{Name='UTC'; Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}}
