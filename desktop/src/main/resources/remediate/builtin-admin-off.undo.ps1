$a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
if ((Need 'enabled') -eq 'True') { Enable-LocalUser -SID $a.SID }
After 'enabled' (Get-LocalUser -SID $a.SID).Enabled
