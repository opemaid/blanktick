$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
Set-SmbClientConfiguration -EnableInsecureGuestLogons ([bool]::Parse((Need 'EnableInsecureGuestLogons'))) -Force -Confirm:$false
RegRestore $p 'AllowInsecureGuestAuth' (Need 'policyAllowInsecureGuestAuth')
After 'EnableInsecureGuestLogons' ((Get-SmbClientConfiguration).EnableInsecureGuestLogons)
