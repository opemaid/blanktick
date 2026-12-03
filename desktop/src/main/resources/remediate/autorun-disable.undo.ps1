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

$mode = Need 'mode'
if ($mode -eq 'registry') {
  if ($runKeys -notcontains $loc) { throw 'Unexpected location in the log.' }
  $kind = Need 'kind'
  if (@('String', 'ExpandString') -notcontains $kind) { throw 'Unexpected value type in the log.' }
  RegSet $loc $name (Need 'value') $kind
} elseif ($mode -eq 'file') {
  $original = Need 'original'
  $moved = Need 'moved'
  if (-not (IsStartupDir (Split-Path -Parent $original))) { throw 'Unexpected original location in the log.' }
  if (-not $moved.StartsWith((DisabledDir (Split-Path -Parent $original)) + '\')) { throw 'Unexpected backup location in the log.' }
  if (Test-Path -LiteralPath $original) { throw 'A file with that name is already back in the Startup folder.' }
  Move-Item -LiteralPath $moved -Destination $original
} else { throw 'Unknown mode in the log.' }
