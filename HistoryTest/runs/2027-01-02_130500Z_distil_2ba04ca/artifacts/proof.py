# One lesson in one piece, and the same lesson killed three times and continued; everything must be equal.
import json,re,subprocess,time,os,signal,sys
B='/tmp/dp/bin3/nexus-runtime'; M='/tmp/dst/models'; W='/tmp/dp/tt/proof'
os.makedirs(W,exist_ok=True)
st,te,items=sys.argv[1:4]
for n,k in (('train',10),('heldout',12)):
    open(f'{W}/{n}.jsonl','w').writelines(open(f'/tmp/dst/rows_pc/{n}.jsonl').readlines()[:k])
env=dict(os.environ,HOME=W+'/home'); os.makedirs(W+'/home',exist_ok=True)
def cmd(tag,ck): return [B,'distil','--student',st,'--teacher',te,'--train',W+'/train.jsonl','--heldout',W+'/heldout.jsonl','--benchmark',items,
  '--text','teacher','--steps','30','--lr','0.0002','--check-answers','12','--out',f'{W}/{tag}.nxu','--report',f'{W}/{tag}.json','--key',f'{W}/{tag}.key']+(['--checkpoint',W+'/ck'] if ck else [])
def go(tag,until=None):
    t=time.time(); out=open(f'{W}/{tag}.out','a')
    p=subprocess.Popen(cmd(tag,until is not None or tag=='cut'),stdout=out,stderr=out,env=env)
    while p.poll() is None:
        if until and until():
            p.send_signal(signal.SIGKILL); p.wait(); print(tag,'killed after %.0f s'%(time.time()-t),{f:os.path.getsize(W+'/ck/'+f) for f in sorted(os.listdir(W+'/ck'))},flush=True); return
        time.sleep(.2)
    print(tag,'ended',p.returncode,'%.0f s'%(time.time()-t),flush=True)
def size(f,n): return lambda: os.path.exists(W+'/ck/'+f) and os.path.getsize(W+'/ck/'+f)>n
HEAD=76
if sys.argv[4]=='cut':
    go('cut',size('lessons.log',200000))
    seen=[]
    def after25():
        if size('train-0.state',10**6)(): seen.append(time.time())
        return bool(seen) and time.time()-seen[0]>12
    go('cut',after25)
    go('cut',size('answers.log',HEAD+45*4))
    go('cut')
else: go('one')
