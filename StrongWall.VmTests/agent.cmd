@echo off
rem On the tools CD; called by C:\vmtest\boot.cmd with the same arguments.
if "%1"=="system" ("%~dp0VmAgent.exe" system) else (start "" "%~dp0VmAgent.exe" session %2)
