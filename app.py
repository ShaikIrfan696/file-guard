import tkinter as tk
from tkinter import scrolledtext, messagebox
import threading, json, os
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from analyzer import analyze_file, log_event

class GUI:
    def __init__(self, root, cfg):
        self.root = root
        self.cfg = cfg
        root.title('FileGuard AI')
        root.geometry('640x420')
        self.status_var = tk.StringVar(value='Stopped')
        self.create_widgets()
        self.observer = None
        self.monitoring = False

    def create_widgets(self):
        frm = tk.Frame(self.root)
        frm.pack(pady=10)
        on_btn = tk.Button(frm, text='ON', width=10, command=self.start_monitor)
        on_btn.grid(row=0, column=0, padx=10)
        off_btn = tk.Button(frm, text='OFF', width=10, command=self.stop_monitor)
        off_btn.grid(row=0, column=1, padx=10)
        tk.Label(frm, text='Status:').grid(row=0, column=2, padx=6)
        tk.Label(frm, textvariable=self.status_var).grid(row=0, column=3, padx=6)

        tk.Label(self.root, text='Report:').pack(anchor='w', padx=10)
        self.txt = scrolledtext.ScrolledText(self.root, width=80, height=20)
        self.txt.pack(padx=10, pady=6)

    def start_monitor(self):
        if self.monitoring:
            return
        path = self.cfg['watch_path']
        if not path:
            if os.name == 'nt':
                path = os.path.join(os.environ['USERPROFILE'], 'Downloads')
            else:
                path = os.path.join(os.path.expanduser('~'), 'Downloads')
            self.cfg['watch_path'] = path
        if not os.path.isdir(path):
            messagebox.showerror('Error', f'Watch path not found: {path}')
            return
        event_handler = self.EventHandler(self)
        self.observer = Observer()
        self.observer.schedule(event_handler, path, recursive=False)
        self.observer.start()
        self.monitoring = True
        self.status_var.set('Running')
        log_event(self.cfg, f"Monitoring started on {path}")
        self.append_text(f"Monitoring started on {path}\n")

    def stop_monitor(self):
        if not self.monitoring:
            return
        self.observer.stop()
        self.observer.join()
        self.monitoring = False
        self.status_var.set('Stopped')
        log_event(self.cfg, "Monitoring stopped")
        self.append_text("Monitoring stopped\n")

    def append_text(self, txt):
        self.txt.insert('end', txt + '\n')
        self.txt.see('end')

    class EventHandler(FileSystemEventHandler):
        def __init__(self, gui):
            self.gui = gui
        def on_created(self, event):
            if event.is_directory:
                return
            self.gui.append_text(f"New file detected: {event.src_path}")
            # run analysis in background thread
            t = threading.Thread(target=self.handle_file, args=(event.src_path,))
            t.daemon = True
            t.start()
        def handle_file(self, path):
            report = analyze_file(path, self.gui.cfg)
            # format report for GUI
            lines = []
            lines.append(f"File: {report.get('file_path')}")
            lines.append(f"MD5: {report.get('file_hash')}")
            if report.get('vt_known'):
                lines.append(f"VirusTotal detections: {report.get('vt_malicious_count')}")
            else:
                lines.append("VirusTotal: unknown or not found")
            lines.append(f"Behavior new procs: {report.get('behavior_new_procs')}")
            lines.append(f"Risk score: {report.get('risk_score')}")
            lines.append(f"Action: {report.get('action')}")
            if report.get('quarantine_path'):
                lines.append(f"Quarantined to: {report.get('quarantine_path')}")
            if report.get('error'):
                lines.append(f"Error: {report.get('error')}")
            self.gui.append_text('\n'.join(lines))
            if report.get('action') == 'quarantine':
                self.gui.append_text('=== ALERT EMAIL SENT (if SMTP configured) ===')

def load_config():
    with open('config.json') as f:
        return json.load(f)

def main():
    cfg = load_config()
    root = tk.Tk()
    app = GUI(root, cfg)
    root.mainloop()

if __name__ == '__main__':
    main()
