$a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
if ((Need 'enabled') -eq 'True') { Enable-LocalUser -SID $a.SID }
After 'enabled' (Get-LocalUser -SID $a.SID).Enabled
