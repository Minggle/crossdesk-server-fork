"""Small X11 driver for the disposable desktop_account_lab.py displays only."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from Xlib import X, display
from PIL import Image

parser = argparse.ArgumentParser()
parser.add_argument('role', choices=['host', 'controller'])
parser.add_argument('action', choices=['windows', 'screenshot', 'click', 'type', 'key'])
parser.add_argument('values', nargs='*')
args = parser.parse_args()
name = ':101' if args.role == 'host' else ':102'
env = os.environ.copy()
env['DISPLAY'] = name
if args.action in ['click', 'type', 'key']:
    if args.action == 'click':
        command = ['mousemove', '--sync', *args.values, 'click', '1']
    elif args.action == 'type':
        command = ['type', '--clearmodifiers', '--delay', '30', '--', ' '.join(args.values)]
    else:
        command = ['key', '--clearmodifiers', *args.values]
    subprocess.run(['xdotool', *command], env=env, check=True)
else:
    connection = display.Display(name)
    root = connection.screen().root
    if args.action == 'screenshot':
        geometry = root.get_geometry()
        data = root.get_image(0, 0, geometry.width, geometry.height, X.ZPixmap, 0xffffffff)
        image = Image.frombytes('RGB', (geometry.width, geometry.height), data.data, 'raw', 'BGRX')
        target = Path('/data/home/account-desktop-lab') / (args.values[0] if args.values else args.role+'.png')
        image.save(target)
        print(target)
    else:
        result = []
        def visit(window):
            try:
                title = window.get_wm_name()
                if title:
                    geometry = window.get_geometry()
                    absolute = root.translate_coords(window, 0, 0)
                    result.append(dict(id=window.id, title=title, x=absolute.x, y=absolute.y,
                                       width=geometry.width, height=geometry.height,
                                       visible=window.get_attributes().map_state == X.IsViewable))
                for child in window.query_tree().children:
                    visit(child)
            except Exception:
                pass
        visit(root)
        print(json.dumps(result, ensure_ascii=False))
