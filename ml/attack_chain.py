"""Conservative temporal correlation, not proof of causal attack stages."""
import incident
import mitre

STAGES={'signature':'Rule match','dns':'DNS anomaly','behavior':'Behavior anomaly','ml':'ML anomaly'}

def analyze(snapshot,device=''):
    report=incident.investigate(snapshot,device)
    for case in report['cases']:
        groups={}
        for event in case['timeline']:
            category=event['category']
            if category not in STAGES or event['weight']<=0:continue
            group=groups.setdefault(category,{'category':category,'label':STAGES[category],'first_seen':event['timestamp'],'last_seen':event['timestamp'],'count':0,'types':[]})
            group['last_seen']=event['timestamp'];group['count']+=1
            if event['type'] not in group['types']:group['types'].append(event['type'])
        stages=sorted(groups.values(),key=lambda g:(g['first_seen'],g['category']))
        links=[]
        for a,b in zip(stages,stages[1:]):
            if a['last_seen']<b['first_seen']:
                links.append({'from':a['category'],'to':b['category'],'gap_seconds':b['first_seen']-a['last_seen'],'relation':'temporal_only'})
        case['stages']=stages;case['links']=links
        case['mitre_candidates']=mitre.candidates(case['timeline'])
        case['assessment']='multiple_signal_types' if len(stages)>1 else 'single_signal_type' if stages else 'no_positive_signal'
    report['limitations']+=['Temporal order is not causality or a confirmed attack chain.','Overlapping or equal-time signals are not ordered.','Behavior and ML may share underlying features. Unassigned signatures are not linked.']
    return report
