$runKeys = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
$loc = $Target.Evidence['location']
$name = $Target.Subject
function IsStartupDir([string]$d) { return ($d.TrimEnd('\') -like '*\Start Menu\Programs\Startup') }
function DisabledDir([string]$d) {
  if ($d -like ($env:ProgramData + '*')) { return (Join-Path $env:ProgramData 'Blanktick\disabled-startup') }
  return (Join-Path $env:LOCALAPPDATA 'Blanktick\disabled-startup')
}

if ($runKeys -contains $loc) {
  $item = Get-Item -LiteralPath $loc
  if ($item.GetValueNames() -notcontains $name) { throw ('There is no entry called ' + $name + ' there any more.') }
  Before 'mode' 'registry'
  Before 'value' $item.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
  Before 'kind' "$($item.GetValueKind($name))"
  Remove-ItemProperty -LiteralPath $loc -Name $name
  After 'present' ((Get-Item -LiteralPath $loc).GetValueNames() -contains $name)
} elseif (IsStartupDir $loc) {
  $files = @(Get-ChildItem -LiteralPath $loc -File -ErrorAction Stop | Where-Object { $_.BaseName -eq $name })
  if ($files.Count -ne 1) { throw ('Expected one file called ' + $name + ' in that Startup folder, found ' + $files.Count + '.') }
  $dest = DisabledDir $loc
  New-Item -ItemType Directory -Path $dest -Force | Out-Null
  $moved = Join-Path $dest ($files[0].Name + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.disabled')
  Before 'mode' 'file'
  Before 'original' $files[0].FullName
  Before 'moved' $moved
  Move-Item -LiteralPath $files[0].FullName -Destination $moved
  After 'present' (Test-Path -LiteralPath $files[0].FullName)
} else {
  throw 'This kind of start-up entry is not one Blanktick can switch off yet.'
}
Note 'If it comes back after a restart, something else is re-adding it. Run a full scan.'
