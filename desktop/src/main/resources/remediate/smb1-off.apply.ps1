$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
Before 'SMB1' (RegGet $k 'SMB1')
$srv = $null
try { $srv = (Get-SmbServerConfiguration).EnableSMB1Protocol } catch { }
Before 'serverSmb1' $srv
try { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false }
catch { Note 'The SMB server configuration could not be changed directly; the registry value was set instead.' }
RegSet $k 'SMB1' 0
After 'SMB1' (RegGet $k 'SMB1')
