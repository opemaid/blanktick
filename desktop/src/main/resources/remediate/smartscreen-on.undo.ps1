$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
$e = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
RegRestore $p 'EnableSmartScreen' (Need 'policy')
RegRestore $e 'SmartScreenEnabled' (Need 'explorer') 'String'
