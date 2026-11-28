# Failed-Login Monitor

A small Python tool for Windows that emails you when there are repeated failed logon attempts on your computer. It reads Event ID 4625 from the Windows Security log (the log shown in Event Viewer).

It is a rule-based monitor. It does not use AI and does not scan for vulnerabilities.

## How it works

- Checks the Security log every 30 seconds
- Sends an alert after 5 failed logons within 10 minutes
- Covers keyboard, unlock, network, Remote Desktop and cached-credential logons
- Lists the time, account, logon method, source IP and process in the email
- Keeps unsent alerts and retries them when the computer is back online

## Requirements

- Windows with administrator rights
- Python 3 (standard library only)
- A Gmail account with 2-Step Verification and an app password

## Setup

1. Download this repository to a folder.
2. Copy `config.example.json` to `config.json` and fill in your details.
3. Open Command Prompt **as Administrator** and enable failure logging:

       auditpol /set /subcategory:"Logon" /failure:enable

4. In the same window, go to the folder, then test the email and start the monitor:

       python loginmonitor.py --test-email
       python loginmonitor.py

5. Lock the computer, enter a wrong password 5 times, sign in, and check your email.

The `auditpol` subcategory name differs on non-English versions of Windows.

## Run at startup (optional)

This runs the monitor as SYSTEM from boot. Install Python for all users first (under `C:\Program Files`). Stop any copy that is already running.

Open PowerShell **as Administrator** and set your project folder:

```powershell
$dir = "C:\Login monitor"
$py = python -c "import sys,pathlib; print(pathlib.Path(sys.executable).with_name('pythonw.exe'))"
$py
```

If `$py` is not under `C:\Program Files`, stop and reinstall Python for all users.

Restrict the folder, so other users and programs cannot replace a script that runs as SYSTEM. Use a folder dedicated to this project.

```powershell
icacls "$dir" /setowner "*S-1-5-32-544" /T
icacls "$dir" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
icacls "$dir\*" /reset /T
```

Create the task:

```powershell
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$dir\loginmonitor.py`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName LoginMonitor -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
```

Restart, enter 5 wrong passwords before signing in, and check your email. Windows Fast Startup may stop the task from starting afresh after **Shut down**, so test that too.

To remove the task:

```powershell
Unregister-ScheduledTask -TaskName LoginMonitor
```

## Troubleshooting

| Problem | What to check |
|---|---|
| `Access is denied` | Run the terminal as Administrator |
| Test email fails | Check the addresses and app password in `config.json` |
| No alert after wrong passwords | Confirm failure logging is on and look for Event 4625 in Event Viewer |
| Startup task sends nothing | Run `Get-ScheduledTaskInfo LoginMonitor` and read `monitor.log` |

## Settings

Change `THRESHOLD`, `WINDOW_MINUTES` and `POLL_SECONDS` at the top of `loginmonitor.py`.

## Limitations

- Cannot detect offline password cracking (for example, against a copied drive or password hashes)
- Does nothing while the computer is off or asleep
- Only alerts; it does not block attempts
- Windows Hello PIN or fingerprint failures may not be recorded as Event 4625
- Someone with administrator access can stop it or clear the logs
- Slow guessing that stays under the threshold is not reported

## Security

- Never commit `config.json`, which holds your app password in plain text.
- `monitor.log` and `state.json` can contain private details; do not commit them.
- Use this only on computers you own or have permission to monitor.
