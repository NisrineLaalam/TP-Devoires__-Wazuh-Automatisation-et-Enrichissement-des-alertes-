import json, collections
F = "wazuh_alerts_advanced_ctf.json"
alerts = [json.loads(l) for l in open(F, encoding="utf-8")]
print(len(alerts), "alertes")
print("Niveaux:", sorted(collections.Counter(a["rule"]["level"] for a in alerts).items()))
print("Machines:", collections.Counter(a["agent"]["name"] for a in alerts).most_common())
c = collections.Counter((a["rule"]["level"], a["rule"]["id"], a["rule"]["description"]) for a in alerts)
for k, v in sorted(c.items(), key=lambda x: (-x[0][0], -x[1]))[:25]:
    print(v, k)