#!/usr/bin/env python3
"""Capture test evidence without toggling reset lines; requires pyserial."""
import argparse
from datetime import datetime, timezone
import time
import serial
p = argparse.ArgumentParser()
p.add_argument('--port', default='/dev/cu.usbserial-0001')
p.add_argument('--output', required=True)
p.add_argument('--seconds', type=int, default=120)
p.add_argument('--command', default='i')
a = p.parse_args()
s = serial.Serial(port=None, baudrate=115200, timeout=.2)
s.dtr = False
s.rts = False
s.port = a.port
s.open()
with s, open(a.output, 'w') as f:
    f.write(f'# Serial capture UTC {datetime.now(timezone.utc).isoformat()}\n')
    s.write(a.command.encode('ascii'))
    until = time.monotonic() + a.seconds
    while time.monotonic() < until:
        data = s.readline()
        if data:
            text = data.decode('utf-8', errors='replace')
            f.write(text)
            f.flush()
            print(text, end='', flush=True)
