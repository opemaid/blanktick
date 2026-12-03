$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
$e = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
Before 'policy' (RegGet $p 'EnableSmartScreen')
Before 'explorer' (RegGet $e 'SmartScreenEnabled')
if ((RegGet $p 'EnableSmartScreen') -eq 0) {
  RegSet $p 'EnableSmartScreen' 1
  Note 'A policy had switched SmartScreen off. If your organisation set it, it may switch it off again.'
}
$x = RegGet $e 'SmartScreenEnabled'
if ($null -eq $x -or "$x" -eq 'Off') { RegSet $e 'SmartScreenEnabled' 'Warn' 'String' }
After 'policy' (RegGet $p 'EnableSmartScreen')
After 'explorer' (RegGet $e 'SmartScreenEnabled')
