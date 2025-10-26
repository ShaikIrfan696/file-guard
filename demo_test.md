# Demo Test Instructions

1. Run `python app.py` to open the GUI.
2. Click ON to start monitoring your Downloads folder.
3. Copy `demo_safe.txt` into your Downloads folder (or download it from the ZIP on another machine).
   - The GUI should show a low risk score and no quarantine.
4. Copy `demo_malicious.py` into your Downloads folder and (optionally) double-click to execute it,
   or run it from terminal: `python ~/Downloads/demo_malicious.py`.
   - If executed, it will create a folder `~/malicious_demo_drop` and write files. FileGuard AI (if configured to auto_open_for_monitoring)
     will catch spawned behavior when it runs, or if it is not auto-opened, you can still observe that executing the file causes system changes.
5. Check `logs/behavior.log` and `quarantine/` for actions taken by FileGuard AI.
