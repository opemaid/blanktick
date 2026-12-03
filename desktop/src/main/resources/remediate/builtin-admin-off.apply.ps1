$a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
if (-not $a) { throw 'No built-in Administrator account was found.' }
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$console = (Get-CimInstance Win32_ComputerSystem).UserName
if ($me -like '*-500' -or ($console -and $console.Split('\')[-1] -eq $a.Name)) {
  throw 'You are signed in as the built-in Administrator. Switching it off now could lock you out: create another administrator account, sign in with it, then try again.'
}
$others = $null
try { $others = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Where-Object { $_.SID.Value -notlike '*-500' }) }
catch { Note 'The Administrators group could not be listed; only checked that you are not signed in as this account.' }
if ($null -ne $others -and $others.Count -eq 0) { throw 'It is the only member of Administrators. Switching it off would leave this computer with no administrator.' }
Before 'enabled' $a.Enabled
Disable-LocalUser -SID $a.SID
After 'enabled' (Get-LocalUser -SID $a.SID).Enabled
