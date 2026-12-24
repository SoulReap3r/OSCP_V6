"""Regression test for saved workflow row state across curriculum reordering."""
from pw import atlas

with atlas() as (page, js, _, __, ___, errors):
    js("""const w=fresh('Fixture');
          state.workspaces=[w];state.active=0;
          w.checks['v3-sa-37']={status:'working',note:'',out:{w19:'fixture output'},
            edit:{w19:'echo edited'},res:{w19:'good'},recordedCommands:{w19:'echo original'}};
          save();fields();setPhase(data.find(i=>i.id==='v3-sa-37').phase);
          rememberCollapse('v3-sa-37',false);renderAll();""")
    card = page.locator('.task-card[data-id="v3-sa-37"]')
    row = card.locator('.cmd-block[data-key="w19"]')
    def verify_row():
        assert js("""const card=data.find(i=>i.id==='v3-sa-37');
            return cmdObjForKey(card,'w19')===card.alternatives.find(a=>a.rowKey==='w19') &&
                cmdObjForKey(card,'w23')===card.alternatives.find(a=>a.rowKey==='w23')""")
        assert row.locator('.cmd-code').text_content() == 'echo edited'
        assert row.locator('.cmd-out').input_value() == 'fixture output'
        assert 'res-good' in row.get_attribute('class')
        assert row.locator('.output-origin pre').text_content() == 'echo original'
    verify_row()
    row.locator('.hide-btn').evaluate('(button)=>button.click()')
    assert row.count() == 0
    js("return pushServer()")
    page.reload()
    js("setPhase(data.find(i=>i.id==='v3-sa-37').phase);renderAll()")
    assert row.count() == 0
    card.get_by_role('button', name='1 hidden — show', include_hidden=True).evaluate('(button)=>button.click()')
    verify_row()
    assert not errors, errors
print('Saved row identity, hide, reload and restore passed.')
