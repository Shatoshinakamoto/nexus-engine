# Sends the three-reports task to a model/combo on the router; prints time, answer, and the route/attempts.
import json,urllib.request,time,sys
F=["The committee reviewed the quarterly logistics notes and agreed to revisit the shipping schedule next week.","Several teams reported that the new scheduling board made planning meetings shorter and easier to follow.","Maintenance crews replaced worn parts on the loading docks and logged the work in the facilities system.","A short survey showed most staff preferred written summaries over long recorded video updates.","The archive project moved older paper records into labelled boxes stored in the north wing basement.","Visitors are asked to sign in at the front desk and wear their badges while inside the building.","The cafeteria will try a new vegetarian menu on Thursdays for the rest of the season.","Budget reviews will happen every second month, with notes shared on the internal wiki."]
fill=lambda n,s:" ".join(F[(i*5+s)%8] for i in range(n))
rep=lambda r,n,s:f"REPORT {r}\n{fill(50,s)} Incidents recorded this quarter in the {r} region: {n}. {fill(40,s+2)}"
q="Read the three regional reports below and give the total number of incidents recorded this quarter across all regions. Answer with the number only.\n\n"+"\n\n".join([rep("North",14,1),rep("South",23,4),rep("West",8,6)])
body={"model":sys.argv[1],"stream":False,"max_tokens":512,"messages":[{"role":"user","content":q}]}
t=time.time()
r=urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:20129/v1/chat/completions",data=json.dumps(body).encode(),headers={"content-type":"application/json"}),timeout=1200)
d=json.load(r); print(sys.argv[1], round(time.time()-t),"s |", d["choices"][0]["message"].get("content","")[:300].replace("\n"," "))
s=json.load(urllib.request.urlopen("http://127.0.0.1:20129/api/status"))
x=s["recent"][-1]; print("  route:",x["route"],"|",x["phase"]); [print("  ",a["model"],a["outcome"],a["ms"]) for a in x["attempts"]]
