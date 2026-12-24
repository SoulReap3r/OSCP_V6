"""The winPEAS card gives commands that match the operator's prompt."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from pw import Checks, atlas

chk = Checks()

with atlas(960, 1200, settle=800) as (page, js, _, __, ___, errors):
    js("""const c=data.find(i=>i.id==='v3-sa-37');
          setPhase(c.phase);rememberCollapse(c.id,false);renderAll()""")

    def route(name):
        js("setAccessChoice('v3-sa-37',arguments[0]);renderAll()", name)
        return js("""const c=document.querySelector('.task-card[data-id="v3-sa-37"]');
          return {
            steps:[...c.querySelectorAll('.cmd-list > .cmd-block')]
              .filter(b=>!b.classList.contains('access-hide'))
              .map(b=>b.querySelector('code.cmd-code')?.textContent||''),
            folded:[...c.querySelectorAll('.fallback-wrap .cmd-block')]
              .filter(b=>!b.classList.contains('access-hide'))
              .map(b=>b.querySelector('code.cmd-code')?.textContent||'')
          }""")

    ps = route('PowerShell (evil-winrm)')
    chk('PowerShell route runs winPEAS directly and saves output',
        any(c.startswith("& (Join-Path $env:TEMP 'wp.exe')") and 'Tee-Object' in c
            for c in ps['steps']))
    chk('PowerShell route has a background option without nested variable expansion',
        any(c.startswith('Start-Process -FilePath') and 'Select-Object -ExpandProperty Id' in c
            for c in ps['folded']))
    chk('PowerShell route exposes check, stop, read and cleanup',
        all(any(needle in c for c in ps['steps']) for needle in
            ('Get-Process wp', 'Stop-Process -Name wp', 'Get-Content -Path',
             "Remove-Item -LiteralPath (Join-Path $env:TEMP 'wp.txt')")))

    cmd = route('cmd (rev shell)')
    chk('cmd route runs in background without a $p assignment',
        any(c.startswith('powershell -NoProfile -Command "Start-Process')
            and '$' not in c and '[IO.Path]::GetTempPath()' in c
            and 'Select-Object -ExpandProperty Id' in c
            for c in cmd['steps']))
    chk('cmd route exposes process check, stop, read and cleanup',
        all(any(needle in c for c in cmd['steps']) for needle in
            ('tasklist /FI', 'taskkill /F /IM wp.exe',
             'type %TEMP%\\wp.txt', 'del /f /q %TEMP%\\wp.txt')))
    chk('no JavaScript errors', not errors, str(errors))

chk.finish()
