$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
RegRestore $k 'EnableScriptBlockLogging' (Need 'EnableScriptBlockLogging') 'DWord'
After 'EnableScriptBlockLogging' (RegGet $k 'EnableScriptBlockLogging')
