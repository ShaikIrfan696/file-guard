# demo_malicious.py
# Harmless simulation: creates a folder in the user's home and writes a file repeatedly.
# DO NOT RUN THIS ON A MACHINE WHERE YOU DON'T WANT TEST ARTIFACTS.
import os, time, sys

def create_payload():
    home = os.path.expanduser('~')
    target = os.path.join(home, 'malicious_demo_drop')
    try:
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, 'readme.txt'), 'w') as f:
            f.write('This folder was created by demo_malicious.py for FileGuard AI testing.\n')
        # create a small persistence-like file to simulate activity
        for i in range(3):
            with open(os.path.join(target, f'log_{i}.txt'), 'w') as f:
                f.write(f'log entry {i}\n')
            time.sleep(1)
        print('Demo payload created at:', target)
    except Exception as e:
        print('Error creating demo payload:', e)

if __name__ == '__main__':
    create_payload()
    # keep running a little to simulate 'ongoing' activity
    try:
        for _ in range(10):
            time.sleep(1)
    except KeyboardInterrupt:
        sys.exit(0)
