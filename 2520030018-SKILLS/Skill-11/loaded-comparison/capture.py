import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from PIL import Image, ImageChops, ImageGrab

base=Path(__file__).resolve().parent
run=Path(tempfile.mkdtemp(prefix='cnnp9-16-'))
for name in ('experiments.py','tun_tcp.py','isolated.sh','run.sh'):
    shutil.copy2(base/name,run/name)
final=base/'runs';final.mkdir(exist_ok=True)
display=':86'
env=dict(os.environ,DISPLAY=display,PS1=r'\[\e[1;32m\]\u@\h\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ ')
actions=[(9,'reassembly'),(9,'tcp'),(10,'estimator'),(10,'timeout'),(10,'fast'),(10,'impaired'),(11,'small'),(11,'large'),(11,'small-unloaded'),(11,'large-unloaded'),(11,'compare'),(12,'low-loss'),(12,'high-loss'),(12,'tls'),(13,'vlsm'),(14,'dhcp'),(15,'lpm-spf'),(15,'count-infinity'),(16,'nat'),(16,'repair'),(16,'vxlan'),(16,'backup')]
if len(sys.argv)>1: actions=[a for a in actions if f'{a[0]}-{a[1]}' in sys.argv[1:]]


def screenshot(path):
    image=ImageGrab.grab(xdisplay=display).convert('RGB')
    bounds=ImageChops.difference(image,Image.new('RGB',image.size,(0,0,0))).getbbox()
    if not bounds:raise RuntimeError('XTerm window unavailable')
    window=image.crop(bounds)
    window.save(path.with_name(path.stem+'-raw.png'))
    background=Image.new('RGB',window.size,window.getpixel((window.width-1,window.height-1)))
    visible=ImageChops.difference(window,background).getbbox()
    window.crop((0,0,window.width,min(window.height,visible[3]+10))).save(path)


def enter(window,text):
    subprocess.run(['xdotool','windowfocus','--sync',window],env=env,check=True)
    subprocess.run(['xdotool','type','--clearmodifiers','--delay','1',text],env=env,check=True)
    subprocess.run(['xdotool','key','Return'],env=env,check=True)


def capture_action(skill,action):
    tag=f'{skill}-{action}'
    terminal=subprocess.Popen(['xterm','-geometry','112x38+0+0','-fa','DejaVu Sans Mono','-fs','11','-bg','#101010','-fg','#eeeeee','-T',f'Ubuntu CNNP {tag}','-e','bash','--noprofile','--norc','-i'],cwd=Path.home(),env=env)
    try:
        time.sleep(.45)
        window=subprocess.check_output(['xdotool','search','--name',f'Ubuntu CNNP {tag}'],env=env,text=True).splitlines()[-1]
        enter(window,'grep PRETTY_NAME /etc/os-release')
        time.sleep(.15)
        enter(window,f'bash {run}/run.sh {skill} {action}')
        stages=['failure','lease','complete'] if (skill,action)==(14,'dhcp') else ['complete']
        for stage in stages:
            until=time.monotonic()+70
            while not (run/f'{tag}-{stage}.ready').exists():
                if (run/f'{tag}.exit').exists() or terminal.poll() is not None or time.monotonic()>until:
                    screenshot(final/f'{tag}-failed.png')
                    raise RuntimeError(f'{tag} did not reach {stage}')
                time.sleep(.05)
            time.sleep(.2)
            screenshot(final/f'{tag}-{stage}.png')
            (run/f'{tag}-{stage}.continue').touch()
        until=time.monotonic()+10
        while not (run/f'{tag}.exit').exists():
            if time.monotonic()>until:raise TimeoutError(tag)
            time.sleep(.05)
        if (run/f'{tag}.exit').read_text().strip()!='0':raise RuntimeError(f'{tag} returned nonzero')
        time.sleep(.25)
        screenshot(final/f'{tag}-prompt.png')
        enter(window,'exit');terminal.wait(timeout=5)
        return True
    finally:
        if terminal.poll() is None:
            terminal.terminate();terminal.wait(timeout=5)
        for extension in ('json','log','exit'):
            file=run/f'{tag}.{extension}'
            if file.exists():shutil.copy2(file,final/file.name)


xvfb=subprocess.Popen(['Xvfb',display,'-screen','0','1300x850x24','-nolisten','tcp'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
failures=[]
try:
    time.sleep(.6)
    for skill,action in actions:
        try:
            capture_action(skill,action)
            print(f'PASS {skill}-{action}: live screenshots and measured result saved',flush=True)
        except Exception as exc:
            failures.append((skill,action,str(exc)));print(f'FAIL {skill}-{action}: {exc}',flush=True)
finally:
    xvfb.terminate();xvfb.wait(timeout=5)
print('Ubuntu run directory:',run,flush=True)
print('Failures:',failures,flush=True)
