$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Before 'PromptOnSecureDesktop' (RegGet $k 'PromptOnSecureDesktop')
RegSet $k 'PromptOnSecureDesktop' 1 'DWord'
After 'PromptOnSecureDesktop' (RegGet $k 'PromptOnSecureDesktop')
