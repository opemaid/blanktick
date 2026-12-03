$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
Before 'VulnerableDriverBlocklistEnable' (RegGet $k 'VulnerableDriverBlocklistEnable')
RegSet $k 'VulnerableDriverBlocklistEnable' 1 'DWord'
After 'VulnerableDriverBlocklistEnable' (RegGet $k 'VulnerableDriverBlocklistEnable')
Note 'Restart the computer for the blocklist to take effect.'
