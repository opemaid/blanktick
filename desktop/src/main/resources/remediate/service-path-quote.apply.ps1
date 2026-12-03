$name = $Target.Subject
if ($name -notmatch '^[A-Za-z0-9_.\- ]{1,80}$') { throw 'Unexpected service name.' }
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $name
if (-not (Test-Path -LiteralPath $k)) { throw ('No service named ' + $name + '.') }
$item = Get-Item -LiteralPath $k
$ip = $item.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
if (-not $ip) { throw 'The service has no ImagePath.' }
if ($ip.TrimStart().StartsWith('"')) { throw 'The path is already quoted.' }
$m = [regex]::Match($ip, '^(?<exe>.+?\.exe)(?<rest>.*)$', 'IgnoreCase')
if (-not $m.Success) { throw 'Could not find the program path in ImagePath; not guessing.' }
$exe = $m.Groups['exe'].Value
if (-not (Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($exe)))) { throw ('The program path ' + $exe + ' does not exist; not changing it.') }
$kind = "$($item.GetValueKind('ImagePath'))"
Before 'ImagePath' $ip
Before 'kind' $kind
RegSet $k 'ImagePath' ('"' + $exe + '"' + $m.Groups['rest'].Value) $kind
After 'ImagePath' ((Get-Item -LiteralPath $k).GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames'))
