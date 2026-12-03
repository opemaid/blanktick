$loc = $Target.Evidence['location']
if ($loc -notlike 'Scheduled task *') { throw 'Not a scheduled task.' }
$path = $loc.Substring('Scheduled task '.Length)
$name = $Target.Subject
if ((Need 'state') -ne 'Disabled') { Enable-ScheduledTask -TaskPath $path -TaskName $name | Out-Null }
After 'state' (Get-ScheduledTask -TaskPath $path -TaskName $name).State
