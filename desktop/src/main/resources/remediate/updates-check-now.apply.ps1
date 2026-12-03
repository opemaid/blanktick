try { Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\UsoClient.exe') -ArgumentList 'StartInteractiveScan' -WindowStyle Hidden }
catch { Note 'Could not start the check directly; press Check for updates on the page that opened.' }
Start-Process 'ms-settings:windowsupdate'
