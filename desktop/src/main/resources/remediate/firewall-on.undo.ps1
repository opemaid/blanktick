$valid = @('Domain', 'Private', 'Public')

$profiles = @((Need 'profiles') -split ',' | Where-Object { $valid -contains $_ })
if ($profiles.Count -gt 0) { Set-NetFirewallProfile -Profile $profiles -Enabled False }
