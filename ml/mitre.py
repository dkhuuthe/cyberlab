"""Conservative candidate mapping; never asserts a technique was executed."""
RULES={'DNS_TUNNEL_HEURISTIC':('T1071.004','DNS','Command and Control','Inspect query payload patterns and legitimate DNS applications.'),'DNS_DGA_HEURISTIC':('T1568.002','Domain Generation Algorithms','Command and Control','Verify generated-domain patterns against legitimate software.'),'SYN_SCAN':('T1046','Network Service Discovery','Discovery','Verify destination ports, source ownership and authorized scanning.')}
def candidates(events):
    found={}
    for e in events:
        kind=e.get('type')
        if kind not in RULES or e.get('weight',0)<=0:continue
        tid,name,tactic,verify=RULES[kind]
        row=found.setdefault(tid,dict(technique=tid,name=name,tactic=tactic,status='candidate_only',verification=verify,event_type=kind,count=0,first_seen=e['timestamp'],last_seen=e['timestamp']))
        row['count']+=1;row['first_seen']=min(row['first_seen'],e['timestamp']);row['last_seen']=max(row['last_seen'],e['timestamp'])
    return list(found.values())
