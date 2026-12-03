$path = $Target.Evidence['path']
if ($path -notmatch '^[A-Za-z]:\\.+\.exe$') { throw 'Unexpected program path.' }
$procs = @(Get-Process | Where-Object { $_.Path -eq $path })
Before 'runningProcesses' $procs.Count
$procs | Stop-Process -Force
if (Test-Path -LiteralPath $path) {
  Start-MpScan -ScanType CustomScan -ScanPath $path
  $hits = @(Get-MpThreatDetection | Where-Object { "$($_.Resources)" -like ('*' + $path + '*') })
  After 'defenderDetections' $hits.Count
  if ($hits.Count -eq 0) { Note 'Defender did not flag the file. It is stopped for now, but it will run again if something starts it; check what launches it.' }
} else {
  Note 'The file is no longer on disk.'
}
