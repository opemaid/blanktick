Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\control.exe') -ArgumentList '/name', 'Microsoft.BitLockerDriveEncryption'
