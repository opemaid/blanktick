$a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
if (-not $a) { throw 'No Guest account was found.' }
Before 'enabled' $a.Enabled
Disable-LocalUser -SID $a.SID
After 'enabled' (Get-LocalUser -SID $a.SID).Enabled
