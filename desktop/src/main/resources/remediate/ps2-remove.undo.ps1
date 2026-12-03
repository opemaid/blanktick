$names = @('MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2')

foreach ($n in ((Need 'enabled') -split ',' | Where-Object { $names -contains $_ })) {
  Enable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart -All | Out-Null
}
