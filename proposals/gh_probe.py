import json,time,urllib.request,urllib.parse,sys

QUERIES = {
 "A_readme_link_check": "readme link checker in:name,description",
 "B_license_drift": "license compliance checker dependencies in:name,description",
 "C_cron_dst": "cron expression explainer in:name,description",
 "D_changelog_verify": "changelog generator in:name,description",
 "E_apk_diff": "apk diff analyzer in:name,description",
 "F_doc_code_exec": "documentation code examples test in:name,description",
 "G_env_drift": "environment drift reproducible shell in:name,description",
 "H_repo_sustain": "repository health score badge in:name,description",
}

def q(qs):
    url = "https://api.github.com/search/repositories?" + urllib.parse.urlencode(
        {"q": qs, "sort": "stars", "order": "desc", "per_page": 8})
    req = urllib.request.Request(url, headers={"Accept":"application/vnd.github+json","User-Agent":"probe"})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.load(r)

out = {}
for k, qs in QUERIES.items():
    try:
        d = q(qs)
        out[k] = {"query": qs, "total": d.get("total_count"), "top": [
            {"repo": i["full_name"], "stars": i["stargazers_count"],
             "pushed": i["pushed_at"][:10], "desc": (i["description"] or "")[:110]}
            for i in d.get("items", [])]}
        print(k, "total=", d.get("total_count"), file=sys.stderr, flush=True)
    except Exception as e:
        out[k] = {"query": qs, "error": f"{type(e).__name__}: {e}"}
        print(k, "ERR", e, file=sys.stderr, flush=True)
    time.sleep(8)

json.dump(out, open("/root/.dsh/bot/workspace/proposals/gh_probe.json","w"), ensure_ascii=False, indent=1)
print("DONE")
