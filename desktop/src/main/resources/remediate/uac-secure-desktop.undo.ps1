$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
RegRestore $k 'PromptOnSecureDesktop' (Need 'PromptOnSecureDesktop') 'DWord'
After 'PromptOnSecureDesktop' (RegGet $k 'PromptOnSecureDesktop')
