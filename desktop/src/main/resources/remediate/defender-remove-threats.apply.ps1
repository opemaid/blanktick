Before 'activeThreats' (@(Get-MpThreat | Where-Object { $_.IsActive }).Count)
Remove-MpThreat
After 'activeThreats' (@(Get-MpThreat | Where-Object { $_.IsActive }).Count)
