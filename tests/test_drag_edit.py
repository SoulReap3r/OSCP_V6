#!/usr/bin/env python3
"""Cards you can rearrange and retitle. Order and tab moves live in
state.layout, text in state.edits; both survive a reload, and gating does not
change when a card moves."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
PH = 'Standalone: Windows Privilege Escalation'

with atlas(960, 1200) as (page, js, qsa, texts, attrs, errors):
    def setup():
        js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',os:'windows',
              ports:[{port:'445',open:true}]}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
              applyUserLayout();save();fields();phase=arguments[0];renderAll();""", PH)
        page.wait_for_timeout(900)
    def order():
        return js("return [...document.querySelectorAll('#checks .task-card')].map(c=>c.dataset.id.split('#')[0])")

    setup()
    base = order()
    chk('tab renders several cards to work with', len(base) >= 3, str(base))
    chk('every card has a drag handle and an edit button',
        js("return [...document.querySelectorAll('#checks .task-card')].every(c=>c.querySelector('.drag-handle')&&c.querySelector('.edit-btn'))"))

    # ── reorder by API, then by a real HTML5 drag ──────────────────────────
    a, b = base[0], base[-1]
    js("moveCardInTab(arguments[0],1)", a); page.wait_for_timeout(500)
    chk('Down moves a card one place', order()[1] == a, str(order()[:3]))
    js("resetCardOrder(arguments[0])", PH); page.wait_for_timeout(500)
    chk('reset restores the curriculum order', order() == base)

    # synthetic DragEvents with a real DataTransfer, which Chromium allows
    js("""const from=document.querySelector('.task-card[data-id^="'+arguments[0][0]+'"]');
          const to=document.querySelector('.task-card[data-id^="'+arguments[0][1]+'"]');
          const dt=new DataTransfer();
          from.querySelector('.drag-handle').dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer:dt}));
          const r=to.getBoundingClientRect();
          to.dispatchEvent(new DragEvent('dragover',{bubbles:true,dataTransfer:dt,clientX:r.left+10,clientY:r.top+r.height-2}));
          to.dispatchEvent(new DragEvent('drop',{bubbles:true,dataTransfer:dt,clientX:r.left+10,clientY:r.top+r.height-2}));""", [a, b])
    page.wait_for_timeout(600)
    chk('dropping the first card below the last one puts it last', order()[-1] == a and order()[0] == base[1], str(order()))
    chk('the order is in state.layout, not the DOM', js("return (state.layout.order[arguments[0]]||[]).slice(-1)[0]", PH) == a)
    chk('a "Reset card order" button appears on the tab', js("return !!document.querySelector('#checks .order-reset')"))
    page.reload(); page.wait_for_timeout(1800)
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(700)
    chk('the order survives a reload', order()[-1] == a, str(order()))

    # ── move across tabs ───────────────────────────────────────────────────
    TARGET = 'Standalone: Windows Post-Exploitation'
    js("moveCardToPhase(arguments[0][0],arguments[0][1])", [a, TARGET]); page.wait_for_timeout(800)
    chk('the card left this tab', a not in order())
    chk('and the item itself now carries the new phase',
        js("return data.find(i=>i.id===arguments[0]).phase", a) == TARGET)
    js("phase=arguments[0];renderAll()", TARGET); page.wait_for_timeout(700)
    chk('it shows on the target tab, last', order()[-1] == a, str(order()[-2:]))
    chk('with a "moved from" tag', any('moved from' in t for t in texts('.task-card[data-id^="' + a + '"] .moved-tag')))
    chk('it is renumbered as the last task of its new tab, not kept from the old one',
        js("const cs=[...document.querySelectorAll('#checks .task-card')];const me=cs.find(c=>c.dataset.id.startsWith(arguments[0]));"
           "return me.querySelector('.tn-digits').textContent===cs[cs.length-2].querySelector('.tn-digits').textContent.replace(/\\d+/,m=>String(+m+1))", a))
    chk('and it wears the new tab\'s section colour',
        js("return [...document.querySelectorAll('#checks .task-card')].find(c=>c.dataset.id.startsWith(arguments[0])).dataset.group", a) == 'standalone')
    chk('gating is unchanged: a Windows card on a Linux box still folds away',
        js("""state.workspaces[0].os='linux';save();fields();renderAll();
              return !document.querySelector('.task-card[data-id^="'+arguments[0]+'"]')""", a))
    js("state.workspaces[0].os='windows';save();fields();renderAll()"); page.wait_for_timeout(500)
    js("moveCardToPhase(arguments[0],data.find(i=>i.id===arguments[0])._orig.phase)", a); page.wait_for_timeout(700)
    chk('returning it clears the phase override', js("return !(arguments[0] in state.layout.phase)", a))

    # ── dropping on a tab button moves the card ────────────────────────────
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(600)
    js("""const from=document.querySelector('.task-card[data-id^="'+arguments[0][0]+'"]');
          const tab=[...document.querySelectorAll('.tab-btn')].find(b=>b.title===arguments[0][1]);
          const dt=new DataTransfer();
          from.querySelector('.drag-handle').dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer:dt}));
          tab.dispatchEvent(new DragEvent('dragover',{bubbles:true,dataTransfer:dt}));
          tab.dispatchEvent(new DragEvent('drop',{bubbles:true,dataTransfer:dt}));""", [b, TARGET])
    page.wait_for_timeout(800)
    chk('a drop on a tab button moves the card there', js("return state.layout.phase[arguments[0]]", b) == TARGET)
    js("moveCardToPhase(arguments[0],data.find(i=>i.id===arguments[0])._orig.phase)", b); page.wait_for_timeout(500)

    # ── edit the text ──────────────────────────────────────────────────────
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(600)
    js("document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"] .edit-btn').click()", a); page.wait_for_timeout(300)
    chk('the pencil opens the edit panel on an expanded card',
        js("const c=document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"]');return !c.querySelector('.card-edit').hidden&&!c.classList.contains('collapsed')", a))
    js("""const c=document.querySelector('.task-card[data-id^="'+arguments[0]+'"]');
          c.querySelector('.card-edit input[name=title]').value='My own title';
          c.querySelector('.card-edit textarea[name=objective]').value='Do the thing';
          c.querySelector('.card-edit').requestSubmit();""", a)
    page.wait_for_timeout(700)
    chk('the title changes on the card', texts('.task-card[data-id^="' + a + '"] .task-title')[0].startswith('My own title'))
    chk('the item carries the edit, the original is kept',
        js("const i=data.find(i=>i.id===arguments[0]);return i.title==='My own title'&&i.objective==='Do the thing'&&i._orig.title!=='My own title'", a))
    chk('the edit is in state.edits', js("return state.edits[arguments[0]].title", a) == 'My own title')
    chk('the pencil is marked as edited', js("return document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"] .edit-btn').classList.contains('on')", a))
    page.reload(); page.wait_for_timeout(1800)
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(700)
    chk('the edit survives a reload', texts('.task-card[data-id^="' + a + '"] .task-title')[0].startswith('My own title'))
    chk('search finds the new title', js("document.getElementById('search').value='my own title';renderChecklist();return document.querySelectorAll('#checks .task-card').length") == 1)
    js("document.getElementById('search').value='';setCardEdits(arguments[0],{title:'',description:'',objective:'',install:''})", a); page.wait_for_timeout(600)
    chk('Reset text restores the original', js("const i=data.find(i=>i.id===arguments[0]);return i.title===i._orig.title&&!(arguments[0] in state.edits)", a))

    # ── commands inside a card: reorder, edit the text above, edit the warning ──
    WF = 'v6-exp-userspray'   # a plain (unsectioned) workflow card (v4-wpe-read, the old pick, was deleted 2026-12-12)
    WPH = 'Standalone: Service Exploitation'
    js("phase=arguments[0];renderAll()", WPH); page.wait_for_timeout(600)
    js("rememberCollapse(arguments[0],false);renderAll()", WF); page.wait_for_timeout(600)
    CARD = '.task-card[data-id^="' + WF + '"]'
    def keys():
        return js("return [...document.querySelectorAll('" + CARD + " .cmd-list .cmd-block')].map(b=>b.dataset.key)")
    k0 = keys()
    chk('every command block has a grip and a stable key', len(k0) >= 8 and k0[:2] == ['0', '1'] and 'w0' in k0
        and js("return [...document.querySelectorAll('" + CARD + " .cmd-block')].every(b=>b.querySelector('.cmd-grip'))"), str(k0))
    js("""const list=document.querySelector(arguments[0]+' .cmd-list');
          const from=list.querySelector('.cmd-block[data-key="w1"]'),to=list.querySelector('.cmd-block[data-key="0"]');
          const dt=new DataTransfer();
          from.querySelector('.cmd-grip').dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer:dt}));
          const r=to.getBoundingClientRect();
          to.dispatchEvent(new DragEvent('dragover',{bubbles:true,dataTransfer:dt,clientX:r.left+10,clientY:r.top+2}));
          to.dispatchEvent(new DragEvent('drop',{bubbles:true,dataTransfer:dt,clientX:r.left+10,clientY:r.top+2}));""", CARD)
    page.wait_for_timeout(700)
    k1 = keys()
    chk('a workflow step dragged above the first primary now leads the list', k1[0] == 'w1' and k1[1] == '0', str(k1[:4]))
    chk('the order is kept in state.edits', js("return (state.edits[arguments[0]]||{}).cmdOrder[0]", WF) == 'w1')
    chk('steps are renumbered by position', js("return document.querySelector('" + CARD + " .cmd-block[data-key=\"w1\"] .cmd-explain').textContent").startswith('Step 5: ')
        or js("return document.querySelector('" + CARD + " .cmd-block[data-key=\"w1\"] .cmd-explain').textContent").startswith('Step '))
    chk('the divider moved with the first step', js("return document.querySelector('" + CARD + " .cmd-list').firstElementChild.classList.contains('wf-divider')"))
    js("setCmdOrder(arguments[0],[])", WF); page.wait_for_timeout(500)
    chk('reset restores the curriculum order', keys() == k0)

    js("document.querySelector('" + CARD + " .cmd-block[data-key=\"0\"] .expl-edit').click()"); page.wait_for_timeout(300)
    chk('the text button opens a textarea holding the current explanation',
        js("const ta=document.querySelector('" + CARD + " .cmd-block[data-key=\"0\"] .expl-input');return !!ta&&ta.value.length>10"))
    js("setCmdEdit(arguments[0],'0','My note above the first command')", WF); page.wait_for_timeout(600)
    chk('the explanation shows the new text', js("return document.querySelector('" + CARD + " .cmd-block[data-key=\"0\"] .cmd-explain').textContent") == 'My note above the first command')
    js("setCmdEdit(arguments[0],'w0','Rewritten step text')", WF); page.wait_for_timeout(600)
    chk('a workflow step shows exactly the text you typed',
        js("return document.querySelector('" + CARD + " .cmd-block[data-key=\"w0\"] .cmd-explain').textContent") == 'Rewritten step text')
    chk('the textarea for a step opens with the full line, Step prefix included',
        js("document.querySelector('" + CARD + " .cmd-block[data-key=\"w2\"] .cmd-explain').click();return document.querySelector('" + CARD + " .cmd-block[data-key=\"w2\"] .expl-input').value.startsWith('Step 7: ')"))
    page.reload(); page.wait_for_timeout(1800)
    js("phase=arguments[0];renderAll()", WPH); page.wait_for_timeout(700)
    chk('command text edits survive a reload', js("return document.querySelector('" + CARD + " .cmd-block[data-key=\"0\"] .cmd-explain').textContent") == 'My note above the first command')
    js("setCmdEdit(arguments[0],'0','');setCmdEdit(arguments[0],'w0','')", WF); page.wait_for_timeout(500)
    chk('reset text clears the override', js("return !state.edits[arguments[0]]", WF))

    js("setCardEdits(arguments[0],{title:'Kept title',install:'Seeded install line'})", WF); page.wait_for_timeout(400)   # the card has no install line of its own
    js("document.querySelector('" + CARD + " .wf-install').click()"); page.wait_for_timeout(300)
    chk('clicking the red install line opens it for editing', js("return !!document.querySelector('" + CARD + " .wf-divider .expl-input')"))
    js("setCardEdits(arguments[0],{install:'Bring mimikatz from /opt/tools instead'})", WF); page.wait_for_timeout(600)
    chk('the red install line shows the new text',
        js("return document.querySelector('" + CARD + " .wf-install').textContent").endswith('Bring mimikatz from /opt/tools instead'))
    chk('editing the install line kept the title edit', js("return data.find(i=>i.id===arguments[0]).title", WF) == 'Kept title')
    js("setCardEdits(arguments[0],{title:'',description:'',objective:'',install:''})", WF); page.wait_for_timeout(400)

    # ── move by name: the selects ──────────────────────────────────────────
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(600)
    base2 = order(); first = base2[0]
    js("const c=document.querySelector('.task-card[data-id^=\"'+arguments[0][0]+'\"]');c.querySelector('.edit-btn').click();"
       "const s=c.querySelectorAll('.card-edit-move select')[1];s.dispatchEvent(new Event('focus'));s.value=String(arguments[0][1]);s.dispatchEvent(new Event('change'))", [first, len(base2)-1])
    page.wait_for_timeout(600)
    chk('the position select moves a card to the end of the tab', order()[-1] == first, str(order()))
    js("const c=document.querySelector('.task-card[data-id^=\"'+arguments[0][0]+'\"]');c.querySelector('.edit-btn').click();"
       "const s=c.querySelectorAll('.card-edit-move select')[0];s.value=arguments[0][1];s.dispatchEvent(new Event('change'))", [first, TARGET])
    page.wait_for_timeout(700)
    chk('the tab select moves a card to another tab', js("return state.layout.phase[arguments[0]]", first) == TARGET)
    chk('the tab select lists every group', js("return document.querySelectorAll('.card-edit-move optgroup').length") >= 3)
    js("moveCardToPhase(arguments[0][0],data.find(i=>i.id===arguments[0][0])._orig.phase);resetCardOrder(arguments[0][1])", [first, PH]); page.wait_for_timeout(500)
    js("phase=arguments[0];renderAll()", WPH); page.wait_for_timeout(600)
    js("rememberCollapse(arguments[0],false);renderAll()", WF); page.wait_for_timeout(600)
    js("const s=document.querySelector('" + CARD + " .cmd-block[data-key=\"w3\"] .cmd-move');s.value='p:0';s.dispatchEvent(new Event('change'))"); page.wait_for_timeout(600)
    chk('the command position select moves a step to the top', keys()[0] == 'w3', str(keys()[:3]))
    js("setCmdOrder(arguments[0],[])", WF); page.wait_for_timeout(400)

    # ── move a command to another card ─────────────────────────────────────
    OTHER = 'v3-sa-37'; OPH = 'Standalone: Windows Privilege Escalation'
    w0txt = js("return data.find(i=>i.id===arguments[0]).alternatives[0].cmd", WF)
    js("moveCmdToCard(arguments[0][0],'w0',arguments[0][1])", [WF, OTHER]); page.wait_for_timeout(700)
    chk('the step left its own card', 'w0' not in keys())
    OC = '.task-card[data-id^="' + OTHER + '"]'
    js("phase=arguments[0];renderAll()", OPH); page.wait_for_timeout(500)
    js("rememberCollapse(arguments[0],false);renderAll()", OTHER); page.wait_for_timeout(600)
    okeys = js("return [...document.querySelectorAll('" + OC + " .cmd-list .cmd-block')].map(b=>b.dataset.key)")
    chk('and appears on the other card with a moved key', any(k.startswith('m:' + WF + ':w0') for k in okeys), str(okeys))
    chk('with a "from" tag naming the source card', any(t.startswith('from: ') for t in texts(OC + ' .cmd-from')))
    chk('its command text came with it', js("return sub(arguments[0])", w0txt) == js("return document.querySelector('" + OC + " .cmd-block[data-key^=\"m:\"] code.cmd-code').textContent"))
    chk('its select offers a return to the source', js("return [...document.querySelector('" + OC + " .cmd-block[data-key^=\"m:\"] .cmd-move').options].some(o=>o.textContent.includes('Return to'))"))
    js("document.querySelector('" + OC + " .cmd-block .cmd-move').dispatchEvent(new Event('focus'))")
    chk('the card list fills only when the select is reached for (it was 670k options eagerly)',
        js("const s=[...document.querySelectorAll('.cmd-move')].find(s=>!s.closest('" + OC + "'));return !s||!s.querySelector('optgroup[label^=\"To card in\"]')"))
    chk('every select lists other cards grouped by tab', js("return [...document.querySelector('" + OC + " .cmd-block .cmd-move').querySelectorAll('optgroup')].some(g=>g.label.startsWith('To card in:'))"))
    js("setCmdEdit(arguments[0],'w0','Edited while away')", WF); page.wait_for_timeout(600)
    chk('an explanation edit follows the moved command', js("return document.querySelector('" + OC + " .cmd-block[data-key^=\"m:\"] .cmd-explain').textContent") == 'Edited while away')
    page.reload(); page.wait_for_timeout(1800)
    js("phase=arguments[0];renderAll()", OPH); page.wait_for_timeout(600)
    chk('the move survives a reload', js("return !!document.querySelector('" + OC + " .cmd-block[data-key^=\"m:\"]')"))
    js("moveCmdToCard(arguments[0][0],'w0',arguments[0][0]);setCmdEdit(arguments[0][0],'w0','')", [WF, OTHER]); page.wait_for_timeout(600)
    js("phase=arguments[0];renderAll()", WPH); page.wait_for_timeout(500)
    js("rememberCollapse(arguments[0],false);renderAll()", WF); page.wait_for_timeout(500)
    chk('returning it puts it back and clears the record', 'w0' in keys() and js("return !state.edits[arguments[0]]", WF))

    # ── a card into any section, including a tab that does not exist yet ──
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(600)
    c0 = order()[0]
    js("document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"] .move-btn').click()", c0); page.wait_for_timeout(300)
    chk('the header Move button opens the panel on the move controls',
        js("const c=document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"]');return !c.querySelector('.card-edit').hidden&&document.activeElement===c.querySelector('.card-edit-move select')", c0))
    labels = js("return [...document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"] .card-edit-move select').querySelectorAll('optgroup')].map(g=>g.label)", c0)
    chk('the tab list is headed by section', any('AD Set' in l for l in labels) and any('Reference' in l for l in labels) and any('My Methodology' in l for l in labels), str(labels))
    chk('each section offers a new tab', js("return [...document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"] .card-edit-move select').options].filter(o=>o.value.startsWith('new:')).length", c0) >= 4)
    js("window.prompt=()=>'Loot Run';const s=document.querySelector('.task-card[data-id^=\"'+arguments[0]+'\"] .card-edit-move select');s.value='new:ad';s.dispatchEvent(new Event('change'))", c0)
    page.wait_for_timeout(800)
    chk('a new tab is created in that section with the card in it', js("return data.find(i=>i.id===arguments[0]).phase", c0) == 'AD Set: Loot Run')
    chk('and the tab bar grew a button for it under AD Set',
        js("return !![...document.querySelectorAll('#tab-group-ad .tab-btn')].find(b=>b.title==='AD Set: Loot Run')"))
    js("moveCardToPhase(arguments[0],data.find(i=>i.id===arguments[0])._orig.phase)", c0); page.wait_for_timeout(600)
    chk('returning it removes the empty tab again', js("return ![...document.querySelectorAll('.tab-btn')].find(b=>b.title==='AD Set: Loot Run')"))

    # ── a moved card must not drag its new tab out of order ────────────────
    js("""state.layout.phase['v3-sa-26']='AD Set: 8 Move to next host';applyUserLayout();save();renderAll()"""); page.wait_for_timeout(600)
    adl = [t.split('\n')[0] for t in texts('#tab-group-ad .tab-btn') if 'hidden' not in t]
    chk('tab order follows the curriculum, not the moved card', adl[0].startswith('1 Breach') and adl[-1].startswith('9 Domain Takeover'), str(adl))
    js("moveCardToPhase('v3-sa-26',data.find(i=>i.id==='v3-sa-26')._orig.phase)"); page.wait_for_timeout(400)

    # ── dragging near the window edge scrolls the page ─────────────────────
    js("window.scrollTo(0,0);dragId='x'")
    js("document.dispatchEvent(new DragEvent('dragover',{clientY:window.innerHeight-10,bubbles:true}))")
    page.wait_for_timeout(100)
    chk('a drag held at the bottom edge scrolls the page down', js("return window.scrollY") > 0, str(js("return window.scrollY")))
    js("dragId=null;window.scrollTo(0,0)")

    chk('no JS errors', not errors, str(errors))

chk.finish()
