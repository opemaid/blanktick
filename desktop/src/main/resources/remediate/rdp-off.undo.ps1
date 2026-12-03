$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
RegRestore $k 'fDenyTSConnections' (Need 'fDenyTSConnections')
After 'fDenyTSConnections' (RegGet $k 'fDenyTSConnections')
