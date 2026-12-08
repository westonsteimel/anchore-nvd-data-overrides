import json
import os
import uuid

from copy import deepcopy
from glob import iglob


namespace = uuid.uuid5(
    uuid.NAMESPACE_URL, "https://github.com/anchore/nvd-data-overrides"
)


class MatchCriteriaIdGenerator:
    def __init__(self):
        self._nvd_known_id_lookup = None

    def _load_known_nvd_id_lookups(self):
        self._nvd_known_id_lookup: dict[str, str] = {}

        for nvd_file in iglob(
            ".tmp/national-vulnerability-database/data/**/CVE-*.json", recursive=True
        ):
            with open(nvd_file) as f:
                data = json.load(f)

            cpe_configs = data.get("cve", {}).get("configurations", [])

            for c in cpe_configs:
                for n in c.get("nodes", []):
                    for m in n.get("cpeMatch", []):
                        match_id = m["matchCriteriaId"]
                        del m["matchCriteriaId"]
                        del m["vulnerable"]
                        self._nvd_known_id_lookup[json.dumps(m, sort_keys=True)] = (
                            match_id
                        )

    def generate(self, match_criteria: dict) -> str:
        """
        Creates a stable UUID for a given set of match criteria.  It will use any known values from the NVD
        before attempting to create a new one. If in future we discover exactly how the NVD
        generation works then in theory we should be able to exactly match any of their existing ids,
        but I have not found any documentation around that so far.  This will ensure they at least
        match across the override dataset.  We are not using the criteriaMatchId for anything, but others
        might so we'll at least make them non-random
        """
        data = deepcopy(match_criteria)
        if self._nvd_known_id_lookup is None:
            self._load_known_nvd_id_lookups()

        if "matchCriteriaId" in data:
            del data["matchCriteriaId"]

        if "vulnerable" in data:
            del data["vulnerable"]

        s = json.dumps(data, sort_keys=True)
        return self._nvd_known_id_lookup.get(s, str(uuid.uuid5(namespace, s))).upper()


platform_to_cpe_lookup = {
    "android": "cpe:2.3:o:google:android:-:*:*:*:*:*:*:*",
    "ios": "cpe:2.3:o:apple:iphone_os:-:*:*:*:*:*:*:*",
    "macos": "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*",
    "windows":  "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*",
    "linux": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*",
    "gentoo": "cpe:2.3:o:gentoo:linux:-:*:*:*:*:*:*:*",
    "debian": "cpe:2.3:o:debian:debian_linux:-:*:*:*:*:*:*:*",
}

def make_comparable(cpe_config: dict) -> dict:
    if not cpe_config:
        return cpe_config

    for c in cpe_config:
        for n in c["nodes"]:
            for m in n["cpeMatch"]:
                if "fix" in m:
                    del m["fix"]
                if "matchCriteriaId" in m:
                    del m["matchCriteriaId"]
            if len(n["cpeMatch"]) > 1:
                n["cpeMatch"] = sorted(n["cpeMatch"], key=lambda k: json.dumps(k, sort_keys=True))
        if len(c["nodes"]) > 1:
            c["nodes"] = sorted(c["nodes"], key=lambda n: json.dumps(n, sort_keys=True))
    if len(cpe_config) > 1:
        cpe_config = sorted(cpe_config, key=lambda c: json.dumps(c, sort_keys=True))

    return cpe_config

def cpe_configs_are_equivalent(upstream: dict, override: dict) -> bool:
    u = make_comparable(deepcopy(upstream))
    o = make_comparable(deepcopy(override))
    return o == u

def generate():
    generator = MatchCriteriaIdGenerator()

    for anchore_enriched in iglob(".tmp/cve5-enriched/data/**/CVE-*.json", recursive=True):
        with open(anchore_enriched) as f:
            enriched = json.load(f)

        cve_metadata = enriched.get("cveMetadata")
        if not cve_metadata:
            continue

        cve_id = cve_metadata.get("cveId")
        if not cve_id:
            continue

        containers = enriched.get("containers")
        if not containers:
            continue

        year = cve_id.split("-")[1]
        current_nvd_path = os.path.join(".tmp/national-vulnerability-database/data/", year, f"{cve_id}.json")
        current_nvd_record = None
        current_nvd_cpe_config = None
        current_nvd_references: set[str] = set()
        if os.path.exists(current_nvd_path):
            with open(current_nvd_path) as f:
                current_nvd_record = json.load(f)
                cve_section = current_nvd_record.get("cve")
                if cve_section:
                    current_nvd_cpe_config = cve_section.get("configurations")
                    for ref in cve_section.get("references", []):
                        current_nvd_references.add(ref["url"])

        for adp in containers.get("adp", []):
            provider_metadata = adp.get("providerMetadata")

            if not provider_metadata:
                continue

            if provider_metadata.get("shortName") != "anchoreadp":
                continue

            override = {
                "_annotation": {
                    "cve_id": cve_id,
                },
                "cve": {},
            }

            descriptions = adp.get("descriptions")
            if descriptions:
                for desc in descriptions:
                    if desc.get("lang") == "en":
                        override["_annotation"]["description"] = desc.get("value")

            assigner = cve_metadata.get("assignerShortName")
            if assigner:
                override["_annotation"]["cna"] = assigner.lower()

            references = adp.get("references")
            if references:
                override["_annotation"]["references"] = []
                for r in references:
                    ref_url = r["url"]
                    override["_annotation"]["references"].append(ref_url)

            published = cve_metadata.get("datePublished")
            if published:
                override["_annotation"]["published"] = published

            modified = provider_metadata.get("dateUpdated")
            if modified:
                override["_annotation"]["modified"] = modified

            state = cve_metadata.get("state")
            anchore_metadata = adp.get("x_anchore")
            suppressed = False
            if anchore_metadata:
                suppression = anchore_metadata.get("suppression")
                if suppression:
                    suppressed = suppression.get("enabled", False)


            if state and state.upper() == "REJECTED":
                override["_annotation"]["reason"] = "Emptying previously overridden CVE record because the CVE has been rejected."
            elif suppressed:
                # For now it is necessary to put some sort of CPE config in so that the override will take 
                # precendence over NVD
                override["cve"]["configurations"] = [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:null:null:*:*:*:*:*:*:*:*",
                                        "matchCriteriaId": "D946F4FD-8E0C-537B-ACD4-D734367DE712",
                                        "vulnerable": False,
                                    }
                                ], 
                                "negate": False, 
                                "operator": "OR"
                            }
                        ],
                    }
                ]
            else:
                cpe_applicability = adp.get("cpeApplicability")
                if not cpe_applicability:
                    break
                override["cve"]["configurations"] = deepcopy(cpe_applicability)

                for config in override["cve"]["configurations"]:
                    for node in config.get("nodes", []):
                        for cpe_match in node.get("cpeMatch", []):
                            cpe_match["matchCriteriaId"] = generator.generate(cpe_match)

                references = adp.get("references")
                if references:
                    refs = []

                    for r in references:
                        ref_url = r["url"]
                        if ref_url not in current_nvd_references:
                            refs.append({
                                "url": ref_url,
                                "source": "anchoreadp",
                            })

                    if refs:
                        override["cve"]["references"] = sorted(refs, key = lambda k: k["url"])

                if len(override["cve"]["configurations"]) == 0 or (current_nvd_cpe_config and cpe_configs_are_equivalent(current_nvd_cpe_config, override["cve"]["configurations"])):
                    if not override["cve"].get("references"):
                        del override["cve"]["configurations"]
                        print(f"No differences from upstream NVD CPE configuration for {cve_id}.  Skipping...")
                        break

            override_path = f"data/{year}"

            if not os.path.exists(override_path):
                os.makedirs(override_path)

            with open(os.path.join(override_path, f"{cve_id}.json"), "w") as f:
                json.dump(override, f, ensure_ascii=False, sort_keys=True, indent=2)


if __name__ == "__main__":
    generate()
