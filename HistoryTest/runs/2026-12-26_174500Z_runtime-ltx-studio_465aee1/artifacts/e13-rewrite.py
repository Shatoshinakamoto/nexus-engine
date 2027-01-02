import json,sys,urllib.request,time
model=sys.argv[1]; port=sys.argv[2]; out=sys.argv[3]; style=sys.argv[4]
SYS={"free":"Rewrite a picture description so that an image model paints it better. Answer with one line of at most 40 words. Keep every object, number, colour, action and place of the description. Add only fitting details of light, surroundings and camera. Never add names, people, objects or text that the description does not have.","details":"You write the second half of a picture description. The first half is given. Answer with 6 to 16 words, separated by commas, about light, surroundings, camera and materials that fit it. Do not repeat the first half. Do not add names, people, animals, objects, text, numbers or colours. Answer with the words only.","plain":"You improve prompts for a text-to-image model. Rewrite the user's prompt as one line of at most 40 words. Keep every object, number, colour, action and place the user names, and keep them first. Add only fitting details of light, surroundings and camera. Do not add people, objects, text or a style the user did not ask for. Answer with the prompt only."}
for i,p in enumerate(open("prompts.txt").read().splitlines()):
    body={"model":model,"messages":[{"role":"system","content":SYS[style]},{"role":"user","content":p}],"temperature":0,"max_tokens":90}
    t=time.time()
    r=urllib.request.Request(f"http://127.0.0.1:{port}/v1/chat/completions",json.dumps(body).encode(),{"content-type":"application/json"})
    try: a=json.load(urllib.request.urlopen(r,timeout=600))["choices"][0]["message"]["content"]
    except urllib.error.HTTPError as e: a="ERR "+e.read().decode()[:300]
    print(json.dumps({"i":i,"typed":p,"rewritten":a.strip(),"s":round(time.time()-t,2)}),file=open(out,"a"),flush=True)
