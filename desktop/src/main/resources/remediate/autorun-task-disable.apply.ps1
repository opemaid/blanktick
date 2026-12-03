$loc = $Target.Evidence['location']
if ($loc -notlike 'Scheduled task *') { throw 'Not a scheduled task.' }
$path = $loc.Substring('Scheduled task '.Length)
$name = $Target.Subject
if ($path -like '\Microsoft\*') { throw 'Windows own tasks are not switched off by Blanktick.' }
$t = Get-ScheduledTask -TaskPath $path -TaskName $name -ErrorAction Stop
Before 'state' $t.State
Disable-ScheduledTask -TaskPath $path -TaskName $name | Out-Null
After 'state' (Get-ScheduledTask -TaskPath $path -TaskName $name).State
Note 'The task is switched off, not deleted. Undo switches it back on.'
