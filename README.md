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

Use Task Scheduler to run the script with `pythonw.exe` at startup under the SYSTEM account. Before you do:

- Install Python for all users (under `C:\Program Files`).
- Restrict the project folder so only Administrators and SYSTEM can change it. Otherwise another user or program could replace the script and gain SYSTEM access.
- In the task settings, allow it to run on battery and remove the execution time limit.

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
