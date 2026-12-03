$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
Before 'fDenyTSConnections' (RegGet $k 'fDenyTSConnections')
RegSet $k 'fDenyTSConnections' 1
After 'fDenyTSConnections' (RegGet $k 'fDenyTSConnections')
