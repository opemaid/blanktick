$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Before 'AutoAdminLogon' (RegGet $k 'AutoAdminLogon')
Before 'DefaultPasswordPresent' ($null -ne (RegGet $k 'DefaultPassword'))
Remove-ItemProperty -LiteralPath $k -Name 'DefaultPassword' -ErrorAction SilentlyContinue
RegSet $k 'AutoAdminLogon' '0' 'String'
After 'DefaultPasswordPresent' ($null -ne (RegGet $k 'DefaultPassword'))
