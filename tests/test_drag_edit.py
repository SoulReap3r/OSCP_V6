#!/usr/bin/env python3
"""Cards you can rearrange and retitle. Order and tab moves live in
state.layout, text in state.edits; both survive a reload, and gating does not
change when a card moves."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
PH = 'Standalone: Windows Post-Exploitation'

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
    TARGET = 'Standalone: Windows Privilege Escalation'
    js("moveCardToPhase(arguments[0][0],arguments[0][1])", [a, TARGET]); page.wait_for_timeout(800)
    chk('the card left this tab', a not in order())
    chk('and the item itself now carries the new phase',
        js("return data.find(i=>i.id===arguments[0]).phase", a) == TARGET)
    js("phase=arguments[0];renderAll()", TARGET); page.wait_for_timeout(700)
    chk('it shows on the target tab, last', order()[-1] == a, str(order()[-2:]))
    chk('with a "moved from" tag', any('moved from' in t for t in texts('.task-card[data-id^="' + a + '"] .moved-tag')))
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
    js("document.getElementById('search').value='';setCardEdits(arguments[0],{})", a); page.wait_for_timeout(600)
    chk('Reset text restores the original', js("const i=data.find(i=>i.id===arguments[0]);return i.title===i._orig.title&&!(arguments[0] in state.edits)", a))

    chk('no JS errors', not errors, str(errors))

chk.finish()
