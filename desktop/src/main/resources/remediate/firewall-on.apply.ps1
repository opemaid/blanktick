$valid = @('Domain', 'Private', 'Public')

$profiles = @($Target.Evidence['profilesOff'] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $valid -contains $_ })
if ($profiles.Count -eq 0) { throw 'The finding names no firewall profile to turn on.' }
Before 'profiles' ($profiles -join ',')
Set-NetFirewallProfile -Profile $profiles -Enabled True
foreach ($p in Get-NetFirewallProfile -Profile $profiles -PolicyStore ActiveStore) {
  After $p.Name $p.Enabled
  if ("$($p.Enabled)" -ne 'True') { Note ($p.Name + ' is still off: a group policy is probably controlling it.') }
}
