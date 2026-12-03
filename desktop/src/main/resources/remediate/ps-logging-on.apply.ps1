$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
Before 'EnableScriptBlockLogging' (RegGet $k 'EnableScriptBlockLogging')
RegSet $k 'EnableScriptBlockLogging' 1 'DWord'
After 'EnableScriptBlockLogging' (RegGet $k 'EnableScriptBlockLogging')
