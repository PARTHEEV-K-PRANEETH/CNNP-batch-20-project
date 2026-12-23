import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from PIL import Image, ImageChops, ImageGrab

base = Path(__file__).resolve().parent
run = Path(tempfile.mkdtemp(prefix='cnnp8-'))
shutil.copy2(base / 'skill8.py', run / 'skill8.py')
final = base / 'live-prompt-run2'
final.mkdir(exist_ok=False)
display = ':85'
env = dict(os.environ, DISPLAY=display, PS1=r'\[\e[1;32m\]\u@\h\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ ')


def capture(name):
    image = ImageGrab.grab(xdisplay=display).convert('RGB')
    bounds = ImageChops.difference(image, Image.new('RGB', image.size, (0, 0, 0))).getbbox()
    if bounds is None:
        raise RuntimeError('XTerm window not visible')
    window = image.crop(bounds)
    window.save(final / f'{name}-raw.png')
    background = Image.new('RGB', window.size, window.getpixel((window.width - 1, window.height - 1)))
    visible = ImageChops.difference(window, background).getbbox()
    window.crop((0, 0, window.width, min(window.height, visible[3] + 10))).save(final / f'{name}.png')


def command(window, text):
    subprocess.run(['xdotool', 'windowfocus', '--sync', window], env=env, check=True)
    subprocess.run(['xdotool', 'type', '--clearmodifiers', '--delay', '2', text], env=env, check=True)
    subprocess.run(['xdotool', 'key', 'Return'], env=env, check=True)
    time.sleep(0.25)


def checkpoint(name, terminal):
    deadline = time.monotonic() + 25
    while not (run / f'{name}.ready').exists():
        if terminal.poll() is not None or time.monotonic() > deadline:
            capture('failure')
            raise RuntimeError(f'Experiment did not reach {name}')
        time.sleep(0.05)
    time.sleep(0.2)
    capture(name)
    (run / f'{name}.continue').touch()
    print(f'Captured live checkpoint: {name}', flush=True)


xvfb = subprocess.Popen(['Xvfb', display, '-screen', '0', '1300x850x24', '-nolisten', 'tcp'],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(0.6)
    terminal = subprocess.Popen(['xterm', '-geometry', '105x38+0+0', '-fa', 'DejaVu Sans Mono',
                                 '-fs', '11', '-bg', '#101010', '-fg', '#eeeeee',
                                 '-T', 'Ubuntu CNNP Skill 8', '-e', 'bash', '--noprofile', '--norc', '-i'],
                                cwd=Path.home(), env=env)
    try:
        time.sleep(0.7)
        window = subprocess.check_output(['xdotool', 'search', '--name', 'Ubuntu CNNP Skill 8'], env=env, text=True).splitlines()[-1]
        command(window, 'grep PRETTY_NAME /etc/os-release; uname -r')
        command(window, f'python3 -u {run}/skill8.py')
        for name in ('drain', 'pressure_live', 'complete'):
            checkpoint(name, terminal)
        time.sleep(0.5)
        capture('returned_prompt')
        command(window, 'exit')
        terminal.wait(timeout=10)
        shutil.copy2(run / 'result.json', final / 'result.json')
        shutil.copy2(run / 'skill8.py', final / 'skill8.py')
        print(f'Actual Ubuntu run artifacts: {final}', flush=True)
    finally:
        if terminal.poll() is None:
            terminal.terminate()
            terminal.wait(timeout=5)
finally:
    xvfb.terminate()
    xvfb.wait(timeout=5)
