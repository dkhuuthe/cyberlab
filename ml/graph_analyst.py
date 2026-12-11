"""Bounded graph briefing. Never sends free-text evidence or executes actions."""
import json
import analyst, distributed
KINDS={'case','device','observation','report','hypothesis'}
REL={'case_subject','recorded_for','manual_association','exact_device_id','report_contains_device','report_contains_baseline','hypothesis_only'}
def briefing(graph,limit=40):
    nodes=[]; mapping={}
    for n in graph['nodes'][:limit]:
        if n['kind'] not in KINDS:continue
        key='N'+str(len(nodes)+1);mapping[n['id']]=key
        label=n.get('label'); nodes.append({'ref':key,'kind':n['kind'],'event':label if isinstance(label,str) and label in analyst.KINDS else None,'timestamp':n.get('timestamp') if type(n.get('timestamp')) is int else None,'report_state':n.get('state') if n.get('state') in ('done','partial','failed','interrupted','unavailable','running') else None})
    edges=[{'source':mapping[e['source']],'target':mapping[e['target']],'relation':e['relation']} for e in graph['edges'] if e['source'] in mapping and e['target'] in mapping and e['relation'] in REL]
    return {'nodes':nodes,'edges':edges,'limited':graph['limited'] or len(nodes)<len(graph['nodes']),'missing_reports':sum(n['report_state']=='unavailable' for n in nodes),'scope':'saved case only; no causal inference'}
def guidance(b):
    return ['Xác minh sự kiện gốc và thời điểm ghi nhận.','Đối chiếu Device ID và baseline; không suy luận từ IP hiện tại.','Kiểm tra báo cáo thiếu hoặc partial.' if b['missing_reports'] or b['limited'] else 'Kiểm tra phạm vi evidence và các nguồn chưa thu thập.','Chỉ chỉnh rule sau khi xác minh false positive; validate và review thủ công.']
def narrative(b,backend,model,config):
    if model not in analyst.models(backend):raise ValueError('Model unavailable')
    prompt='Phân tích graph đã lưu bằng tiếng Việt. Chỉ dẫn chiếu ref N1... có trong dữ liệu. Phân biệt quan sát, giả thuyết, dữ liệu thiếu và bước xác minh. Không kết luận tấn công, không đề xuất thực thi tự động. Kết thúc bằng END_REPORT. JSON: '+json.dumps(b,separators=(',',':'),allow_nan=False)
    if backend=='ollama':
        v=distributed.request(backend,'/api/generate',{'model':model,'prompt':prompt,'stream':False,'options':{'num_predict':config['max_tokens'],'temperature':0.1}},timeout=config['timeout']); text=v.get('response'); reason=v.get('done_reason'); tokens=v.get('eval_count')
    else:
        v=distributed.request(backend,'/v1/chat/completions',{'model':model,'messages':[{'role':'user','content':prompt}],'stream':False,'max_tokens':config['max_tokens'],'temperature':0.1},timeout=config['timeout']); text=v['choices'][0]['message']['content'];reason=v['choices'][0].get('finish_reason');tokens=v.get('usage',{}).get('completion_tokens')
    if not isinstance(text,str) or not text.strip():raise ValueError('Empty response')
    complete=text.rstrip().endswith('END_REPORT') and reason!='length' and len(text)<=12000 and not(type(tokens) is int and tokens>=config['max_tokens'])
    return {'state':'done' if complete else 'partial','text':text[:12000],'metrics':{'finish_reason':reason,'output_tokens':tokens,'report_complete':complete}}
