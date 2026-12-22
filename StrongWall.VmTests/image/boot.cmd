@echo off
rem Starts a test agent from the tools CD, so that the installed Windows can be reused when the agent changes.
rem %1 = system, or session; %2 = name of the session agent.
for /l %%n in (1,1,90) do (
  for %%d in (D E F G) do if exist %%d:\vmtest\agent.cmd (
    call %%d:\vmtest\agent.cmd %*
    exit /b
  )
  ping -n 2 127.0.0.1 >nul
)
