#!/usr/bin/env python3
"""Validate a converted slice against its source. Enforces the no-invention rule."""
import json, io, sys, os

STATUSES={'done','done_find','done_none','na','blocked','review','todo','working'}
NEEDS={'target','domain','dc','cred','hosts','scan','shell','root'}
ENVS={'kali','windows','linux','either'}

def main(src_p, out_p):
    src={i['id']:i for i in json.load(io.open(src_p,encoding='utf-8'))}
    try:
        out=json.load(io.open(out_p,encoding='utf-8'))
    except Exception as e:
        print('FATAL: output is not valid JSON:',e); return 1
    errs=[]
    if not isinstance(out,list): print('FATAL: not a JSON array'); return 1
    seen=set()
    for it in out:
        i=it.get('id')
        if i not in src: errs.append(f'{i}: unknown id (invented task?)'); continue
        seen.add(i); s=src[i]
        for k in ('phase','title'):
            if it.get(k)!=s.get(k): errs.append(f'{i}: {k} was modified')
        # THE invariant: command set preserved exactly
        orig={c['cmd'] for c in s['commands']}
        new={c['cmd'] for c in it.get('commands',[])}|{a['cmd'] for a in it.get('alternatives',[])}
        for miss in sorted(orig-new): errs.append(f'{i}: DELETED command: {miss[:70]}')
        for add  in sorted(new-orig): errs.append(f'{i}: INVENTED command: {add[:70]}')
        kind=it.get('kind')
        if kind not in ('check','reference'): errs.append(f'{i}: kind must be check|reference, got {kind!r}')
        if not it.get('objective'): errs.append(f'{i}: missing objective')
        if it.get('env') not in ENVS: errs.append(f'{i}: bad env {it.get("env")!r}')
        np=len(it.get('commands',[]))
        if np==0: errs.append(f'{i}: no primary commands')
        if np>4: errs.append(f'{i}: {np} primary commands (max 4)')
        if kind=='check':
            for f in ('expected','interpretation'):
                if not it.get(f): errs.append(f'{i}: check missing {f}')
            dec=it.get('decision') or []
            if len(dec)<2: errs.append(f'{i}: check needs >=2 decision rows')
            for dd in dec:
                if dd.get('set') not in STATUSES: errs.append(f'{i}: bad decision status {dd.get("set")!r}')
                if not dd.get('when'): errs.append(f'{i}: decision row missing "when"')
            for p in it.get('prereqs') or []:
                if not isinstance(p,dict) or not p.get('text'): errs.append(f'{i}: bad prereq {p!r}')
                elif p.get('need') and p['need'] not in NEEDS: errs.append(f'{i}: bad prereq need {p["need"]!r}')
        c=it.get('conditional')
        if c is not None and (not isinstance(c,dict) or not c.get('when')):
            errs.append(f'{i}: conditional must be {{"when":...}}')
        if '$SUBNET/24' in json.dumps(it): errs.append(f'{i}: $SUBNET/24 double-/24 bug')
    for miss in sorted(set(src)-seen): errs.append(f'{miss}: task missing from output')
    print(f'{os.path.basename(out_p)}: {len(out)}/{len(src)} tasks, {len(errs)} errors')
    for e in errs[:40]: print('  ',e)
    if len(errs)>40: print(f'   ... and {len(errs)-40} more')
    return 1 if errs else 0

if __name__=='__main__':
    sys.exit(main(sys.argv[1],sys.argv[2]))
