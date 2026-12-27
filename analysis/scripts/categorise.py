import re, os, collections, json

path="extracted/analysis/strings_ascii.txt"
outdir="extracted/analysis/categories"
os.makedirs(outdir, exist_ok=True)

# Load lines: offset\ttab string ; strings file may be huge but ok streaming
patterns = {
 "urls": re.compile(r'https?://[^\s"\'<>\)\]]+'),
 "proto_files": re.compile(r'[A-Za-z0-9_/.-]+\.proto\b'),
 "embedded_filenames": re.compile(r'[A-Za-z0-9_/.-]+\.(?:md|txt|json|yaml|yml|tmpl|tpl|j2|prompt)\b'),
 "model_names": re.compile(r'(?i)\b(?:gemini[-0-9a-z._]*|claude[-0-9a-z._]*|gpt[-0-9a-z._]*|antigravity[-0-9a-z._]*)\b'),
 "go_source_paths": re.compile(r'google3/[^\s]+?\.go\b'),
 "jetski_paths": re.compile(r'[A-Za-z0-9_/.-]*jetski[A-Za-z0-9_/.-]*'),
 "env_vars": re.compile(r'\b[A-Z][A-Z0-9_]{3,}\b'),
}
# We'll collect counters and unique examples per category stored to files (dedup)
collections_data={k:collections.Counter() for k in patterns}
collections_data["flags"]=collections.Counter()
collections_data["you_are"]=[]
collections_data["prompt_lines"]=[]

flag_re=re.compile(r'--[a-z][a-z0-9_-]{1,60}\b')
you_re=re.compile(r'You are\b')
prompt_re=re.compile(r'(?i)(system prompt|agent prompt|instruction prompt)')

n=0
with open(path,encoding="utf-8",errors="surrogateescape") as f:
    for line in f:
        n+=1
        # strip offset
        try:
            off, s = line.rstrip("\n").split("\t",1)
        except:
            continue
        for k,pat in patterns.items():
            if k=="env_vars":
                continue # handled separately filtered
            for m in pat.finditer(s):
                txt=m.group(0)
                # trim trailing punctuation for urls?
                collections_data[k][txt]+=1
                if len(collections_data[k])>200000:
                    pass
        for m in flag_re.finditer(s):
            collections_data["flags"][m.group(0)]+=1
        if you_re.search(s):
            if len(collections_data["you_are"])<200:
                collections_data["you_are"].append((off,s[:2000]))
        if prompt_re.search(s):
            if len(collections_data["prompt_lines"])<200:
                collections_data["prompt_lines"].append((off,s[:2000]))

print("lines scanned",n)
for k in patterns:
    if k=="env_vars": continue
    c=collections_data[k]
    print(f"\n=== {k}: {len(c)} unique, {sum(c.values())} total ===")
    for txt,cnt in c.most_common(80):
        print(cnt, txt[:250])
    with open(f"{outdir}/{k}.txt","w") as out:
        for txt,cnt in c.most_common():
            out.write(f"{cnt}\t{txt}\n")

print("\n=== flags ===")
c=collections_data["flags"]
print(len(c), sum(c.values()))
for txt,cnt in c.most_common(120):
    print(cnt,txt)
with open(f"{outdir}/flags.txt","w") as out:
    for txt,cnt in c.most_common():
        out.write(f"{cnt}\t{txt}\n")

print("\n=== You are ===")
for off,s in collections_data["you_are"][:50]:
    print(off, s[:600])
with open(f"{outdir}/you_are.txt","w") as out:
    for off,s in collections_data["you_are"]:
        out.write(f"{off}\t{s}\n")
print("\n=== prompt_lines ===")
for off,s in collections_data["prompt_lines"][:50]:
    print(off, s[:600])
