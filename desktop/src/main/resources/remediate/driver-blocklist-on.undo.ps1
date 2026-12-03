$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
RegRestore $k 'VulnerableDriverBlocklistEnable' (Need 'VulnerableDriverBlocklistEnable') 'DWord'
After 'VulnerableDriverBlocklistEnable' (RegGet $k 'VulnerableDriverBlocklistEnable')
