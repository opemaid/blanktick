$file = Need 'backup'
$dir = Join-Path $env:ProgramData 'Blanktick\backups'
if (-not $file.StartsWith($dir + '\')) { throw 'Unexpected backup location in the log.' }
Import-Certificate -FilePath $file -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
