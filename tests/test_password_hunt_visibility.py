"""Password-hunting methods stay visible on both Windows shell routes."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from pw import Checks, atlas

chk = Checks()
CARD = '.task-card[data-id="v3-sa-41"]'

with atlas(960, 1200, settle=800) as (page, js, _, __, ___, errors):
    js("""const c=data.find(i=>i.id==='v3-sa-41');
          setPhase(c.phase);rememberCollapse(c.id,false);renderAll()""")

    def choose(shell, route):
        js("setShellChoice(arguments[0][0]);setAccessChoice('v3-sa-41',arguments[0][1]);renderAll()",
           [shell, route])
        return js("""return [...document.querySelectorAll('.task-card[data-id="v3-sa-41"] .cmd-list > .cmd-block')]
          .filter(b=>!b.classList.contains('access-hide'))
          .map(b=>b.querySelector('code.cmd-code')?.textContent||'')""")

    ps = choose('ps', 'PowerShell (evil-winrm)')
    chk('alternatives are an ordered workflow', js("return data.find(i=>i.id==='v3-sa-41').workflow===true"))
    chk('PowerShell shows the full on-box hunt, not only four starter commands',
        len(ps) >= 14 and all(any(lead in cmd for cmd in ps) for lead in
                              ('cmdkey /list', 'ConsoleHost_history', 'windows.old',
                               'impacket-secretsdump', 'zip2john', 'Winlogon',
                               '.kdbx', 'Public', '.sqlite', 'unattend.xml',
                               'C:\\inetpub', 'rc.exe')),
        str([cmd[:35] for cmd in ps]))
    chk('PowerShell callback syntax is visible',
        any('cd $env:TEMP' in cmd and 'rc.exe' in cmd for cmd in ps))
    chk('Kali hive extraction is clearly badged',
        js("""const b=[...document.querySelectorAll('.task-card[data-id="v3-sa-41"] .cmd-block')]
          .find(x=>x.querySelector('code.cmd-code')?.textContent.startsWith('impacket-secretsdump'));
          return !!b&&b.querySelector('.kali-badge')?.textContent==='RUN ON KALI'"""))
    links = page.locator(CARD + ' .step-links button').all_text_contents()
    chk('Kali server and listener have jump buttons to their home cards',
        any(x.startswith('Kali HTTP server setup') for x in links)
        and any(x.startswith('Reverse shell listeners') for x in links), str(links))

    cmd = choose('cmd', 'cmd (rev shell)')
    chk('cmd route shows scripts, app files, unattended setup and its own callback',
        len(cmd) >= 14 and all(any(lead in line for line in cmd) for lead in
                               ('cmdkey /list', 'windows.old', 'Public', '.sqlite',
                                'unattend.xml', 'rc.exe'))
        and any('%TEMP%\\rc.exe' in line and '-r' in line for line in cmd),
        str([line[:35] for line in cmd]))
    chk('shared card remains domain neutral',
        not js("""const c=data.find(i=>i.id==='v3-sa-41');
          return (c.commands||[]).concat(c.alternatives||[])
            .some(a=>/DCSync|tom_admin|secretsdump.*-just-dc/i.test(a.cmd||''))"""))
    chk('no JavaScript errors', not errors, str(errors))

chk.finish()
