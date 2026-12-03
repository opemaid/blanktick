$tp = $Target.Evidence['thumbprint']
if ($tp -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Unexpected certificate thumbprint.' }
$path = 'Cert:\LocalMachine\Root\' + $tp
$c = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
if (-not $c) { throw 'That certificate is no longer in the machine trust store.' }
$dir = Join-Path $env:ProgramData 'Blanktick\backups'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$file = Join-Path $dir ('root-' + $tp.ToUpperInvariant() + '.cer')
[IO.File]::WriteAllBytes($file, $c.RawData)
Before 'backup' $file
Before 'subject' $c.Subject
Remove-Item -LiteralPath $path
After 'present' (Test-Path -LiteralPath $path)
