$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
Before 'EnableInsecureGuestLogons' ((Get-SmbClientConfiguration).EnableInsecureGuestLogons)
Before 'policyAllowInsecureGuestAuth' (RegGet $p 'AllowInsecureGuestAuth')
Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force -Confirm:$false
if ($null -ne (RegGet $p 'AllowInsecureGuestAuth')) { RegSet $p 'AllowInsecureGuestAuth' 0 }
After 'EnableInsecureGuestLogons' ((Get-SmbClientConfiguration).EnableInsecureGuestLogons)
