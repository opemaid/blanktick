$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
RegRestore $k 'SMB1' (Need 'SMB1')
if ((Need 'serverSmb1') -eq 'True') { Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -Confirm:$false }
After 'SMB1' (RegGet $k 'SMB1')
