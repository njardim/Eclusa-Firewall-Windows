# Runs once, elevated, at the first logon: registers the scheduled tasks that start the test agents, one as SYSTEM and one
# per session and integrity level.
$ErrorActionPreference = 'Stop'
Start-Transcript C:\vmtest\tasks.log | Out-Null

function Register-Agent($name, $user, $trigger, $principal, $arguments) {
    Set-Content "C:\vmtest\$name.xml" -Encoding Unicode @"
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>$trigger</Triggers>
  <Principals><Principal id="a">$principal</Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="a"><Exec><Command>C:\Windows\System32\conhost.exe</Command><Arguments>--headless cmd.exe /c C:\vmtest\boot.cmd $arguments</Arguments></Exec></Actions>
</Task>
"@
    schtasks.exe /create /f /tn $name /xml "C:\vmtest\$name.xml"
    if ($LASTEXITCODE) { throw "schtasks failed for $name" }
}

Register-Agent 'vmagent-system' 'SYSTEM' '<BootTrigger/>' '<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>' 'system'

# ana-high can drive elevated windows, ana starts programs without elevation, and rui is a standard user.
foreach ($s in @(@('ana-high', 'ana', 'HighestAvailable'), @('ana', 'ana', 'LeastPrivilege'), @('rui', 'rui', 'LeastPrivilege'))) {
    $user = "$env:COMPUTERNAME\$($s[1])"
    Register-Agent "vmagent-$($s[0])" $user "<LogonTrigger><UserId>$user</UserId></LogonTrigger>" `
        "<UserId>$user</UserId><LogonType>InteractiveToken</LogonType><RunLevel>$($s[2])</RunLevel>" "session $($s[0])"
}

schtasks.exe /run /tn vmagent-system
Stop-Transcript | Out-Null
