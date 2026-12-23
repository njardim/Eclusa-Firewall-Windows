@echo off
rem On the tools CD; called by C:\vmtest\boot.cmd with the same arguments.
if not "%1"=="system" (
  start "" "%~dp0VmAgent.exe" session %2
  exit /b
)
rem The agent every other one depends on: started again if it stops, and what it says about itself goes to COM2, so that it
rem can be read when the agent does not answer.
:again
echo %time% starting >COM2
"%~dp0VmAgent.exe" system >COM2 2>&1
echo %time% stopped with %errorlevel% >COM2
ping -n 3 127.0.0.1 >nul
goto again
