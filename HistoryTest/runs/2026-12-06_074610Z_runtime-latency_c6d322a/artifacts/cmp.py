import json,sys
a=json.load(open(sys.argv[1]));b=json.load(open(sys.argv[2]))
print('tokenize ms', round(a['tokenize']['ms'],2), round(b['tokenize']['ms'],2))
for x,y in zip(a['prefill'],b['prefill']): print('prefill',x['prompt_tokens'],round(x['ttft_ms']),round(y['ttft_ms']),'x%.2f'%(x['ttft_ms']/y['ttft_ms']))
for x,y in zip(a['decode'],b['decode']):
    same = x['token_ids']==y['token_ids']
    print(x['row'],round(x['tok_s'],2),round(y['tok_s'],2),'x%.2f'%(y['tok_s']/x['tok_s']),'same_tokens' if same else 'DIFF')
