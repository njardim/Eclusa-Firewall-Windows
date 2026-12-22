@echo off
rem Starts the test agent. The CD brings the current one, so that the installed Windows can be reused between versions.
rem %1 = system, or session; %2 = name of the session agent.
if "%1"=="session" goto wait
for %%d in (D E F G) do if exist %%d:\vmtest\VmAgent.exe (
  copy /y %%d:\vmtest\VmAgent.exe C:\vmtest\VmAgent.exe
  copy /y %%d:\vmtest\VmAgent.exe.config C:\vmtest\ 2>nul
)
echo ready> C:\vmtest\ready.%COMPUTERNAME%
C:\vmtest\VmAgent.exe system
exit /b

:wait
if exist C:\vmtest\VmAgent.exe goto start
ping -n 2 127.0.0.1 >nul
goto wait
:start
start "" C:\vmtest\VmAgent.exe session %2
