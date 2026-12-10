from pathlib import Path
import sys
root=Path(sys.argv[1]); f=root/'server.py'; s=f.read_text()
a="        current,_=response_ai.evidence(ROOT,ident)\n        if current!=revision:raise ValueError('Case changed')\n        result=dict(state='done',plan=plan)\n    except Exception:result=dict(state='failed',error='Inference, policy validation or case revision failed')"
b="""        try:current,_=response_ai.evidence(ROOT,ident)
        except Exception:raise response_ai.Diagnostic('CASE_UNAVAILABLE','case_revision') from None
        if current!=revision:raise response_ai.Diagnostic('CASE_CHANGED','case_revision')
        result=dict(state='done',plan=plan,stage='complete')
    except response_ai.Diagnostic as e:
        result=dict(state='failed',error=e.code,stage=e.stage)
        print('AI Response:',e.stage,e.code,flush=True)
    except Exception as e:
        result=dict(state='failed',error='INTERNAL_ERROR',stage='internal',error_type=type(e).__name__)
        print('AI Response internal:',type(e).__name__,flush=True)"""
if s.count(a)!=1:raise ValueError('Incompatible worker baseline')
s=s.replace(a,b);compile(s,str(f),'exec');f.write_text(s)
