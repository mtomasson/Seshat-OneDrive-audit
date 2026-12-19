"""Content groups and structural comparisons. All returned data is private."""
from collections import Counter, defaultdict
from itertools import combinations

from .scan import base


def group(rows, field):
    result = defaultdict(list)
    for row in rows:
        result[row[field]].append(row)
    return result


def counts(rows):
    files = [r for r in rows if not r["directory"]]
    ok = [r for r in files if r["status"] == "verified"]
    by_hash = group(ok, "sha256")
    repeated = [g for g in by_hash.values() if len(g) > 1]
    return dict(files=len(files), verified=len(ok), unique=len(by_hash),
                declared_bytes=sum(r["size"] for r in files),
                duplicate_groups=len(repeated),
                duplicate_occurrences=sum(map(len, repeated)),
                extra_copies=len(ok) - len(by_hash),
                singleton_hashes=len(by_hash) - len(repeated))


def prefix(a, b):
    """Length of an exact, ordered common history prefix."""
    return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y),
                min(len(a), len(b)))


def version_evidence(left, right):
    """Report inspectable signals, without assigning a predecessor."""
    a, b = left.get("history", []), right.get("history", [])
    if not isinstance(a, list) or not isinstance(b, list):
        a, b = [], []
    project = left.get("project")
    same = bool(project) and project == right.get("project")
    length = prefix(a, b)
    fields = ("ids", "command_ids", "images", "data_hashes")
    result = {}
    for field in fields:
        common = {x for x in left.get(field, []) if isinstance(x, str)}
        common.intersection_update(x for x in right.get(field, []) if isinstance(x, str))
        if common:
            result["shared_" + field] = len(common)
    if same:
        result.update(same_project=True, histories=[len(a), len(b)],
                      common_prefix=length,
                      strict_extension=bool(length and length == min(len(a), len(b))
                                            and len(a) != len(b)))
    return result


def workspace_candidates(rows, flows, details):
    """Match a GUID first. Fall back to a complete four-field tuple."""
    names = ("$DATE", "$BTIM", "$TOT", "$FIL")
    guid_index, fields_index = defaultdict(list), defaultdict(list)

    def keys(kw):
        fields = tuple(kw.get(n, "").strip().casefold() for n in names)
        return kw.get("GUID") or kw.get("$GUID"), fields

    for h, flow in flows.items():
        guid, fields = keys(flow.get("kw", {}))
        if guid:
            guid_index[guid].append(h)
        if all(fields):
            fields_index[fields].append(h)
    for row in rows:
        doc = details.get(row["sha256"], {})
        for sample in doc.get("sample_meta", []):
            guid, fields = keys(sample["kw"])
            hits = guid_index.get(guid, [])
            matches = fields_index.get(fields, [])
            yield dict(oid=row["oid"], sample=sample["id"], basename=base(sample["uri"]),
                       method="guid" if hits else "metadata" if matches else "unresolved",
                       candidates=hits or matches,
                       conflicting_sets=bool(hits and matches and set(hits) != set(matches)))


def compare_parents(parent_rows, flows, complete):
    signatures = {}
    for name, group_rows in parent_rows.items():
        contents = Counter(row["sha256"] for row in group_rows)
        events = {flows[h]["data_sha256"] for h in contents
                  if flows.get(h, {}).get("data_sha256")}
        signatures[name] = contents, events, group_rows[0]["parent_sha256"]
    for left, right in combinations(signatures, 2):
        a, x, h = signatures[left]
        b, y, k = signatures[right]
        shared = len(a.keys() & b.keys())
        data = len(x & y)
        if shared or data:
            yield dict(left=left, right=right, same_container=h == k,
                       shared_contents=shared, shared_data=data,
                       jaccard=shared / len(a.keys() | b.keys()),
                       observed_multiset_equal=a == b,
                       possible_repack=bool(h != k and a == b and
                                            complete[left] and complete[right]))


def analyze(scan, pair_limit=500):
    rows, flows, details = scan["rows"], scan["flows"], scan["details"]
    outer = [r for r in rows if not r["depth"]]
    nested = [r for r in rows if r["depth"]]
    ok = [r for r in rows if r["status"] == "verified"]
    by_hash = group(ok, "sha256")
    by_name = group(ok, "filename")
    by_parent = group(ok, "parent")
    paths = defaultdict(list)
    complete = defaultdict(lambda: True)
    for r in rows:
        paths[r["parent"], r["path"]].append(r["oid"])
        if r["status"] == "unread":
            complete[r["parent"]] = False

    events = defaultdict(list)
    sidecars, warnings = [], []
    for r in rows:
        if r["warnings"]:
            warnings.append({"oid": r["oid"], "flags": r["warnings"]})
        name = r["filename"]
        if name.startswith(("._", "~$")):
            target = r["path"][:-len(name)] + name[2:]
            sidecars.append(dict(oid=r["oid"], candidates=paths.get((r["parent"], target), []),
                                 observed_format=r.get("format")))
        event = flows.get(r["sha256"], {}).get("data_sha256")
        if event:
            events[event].append(r)

    def ids(g):
        return [r["oid"] for r in g]

    event_matches = {}
    for event, members in events.items():
        if len(members) < 2:
            continue
        hashes = sorted({r["sha256"] for r in members})
        keywords = [flows[h]["kw"] for h in hashes]
        fields = {k for kw in keywords for k in kw}
        different = sorted(k for k in fields if len({kw.get(k) for kw in keywords}) > 1)
        event_matches[event] = dict(oids=ids(members), file_hashes=hashes,
                                    changed_fields=different)

    skips, overlaps, projects = [], [], []
    if len(by_parent) > pair_limit:
        skips.append("parent_pair_limit")
    else:
        overlaps = list(compare_parents(by_parent, flows, complete))
    documents = [h for h, doc in details.items()
                 if any(doc.get(k) for k in ("ids", "project", "images", "data_hashes"))]
    if len(documents) > pair_limit:
        skips.append("document_pair_limit")
    else:
        for a, b in combinations(documents, 2):
            evidence = version_evidence(details[a], details[b])
            if evidence:
                projects.append(dict(left=a, right=b, **evidence))

    outer_counts = counts(outer)
    outer_counts["redundant_bytes"] = sum(
        (len(g) - 1) * g[0]["size"] for h, g in group(outer, "sha256").items() if h)
    return dict(outer=outer_counts, nested=counts(nested), combined=counts(rows),
                fcs_occurrences=sum(r["sha256"] in flows for r in ok),
                fcs_unique=len(flows), distinct_data=len(events),
                duplicate_groups={h: ids(g) for h, g in by_hash.items() if len(g) > 1},
                same_name_different_content={n: ids(g) for n, g in by_name.items()
                                             if len({r["sha256"] for r in g}) > 1},
                event_matches=event_matches, container_overlap=overlaps,
                project_comparisons=projects, sidecars=sidecars,
                workspace_references=list(workspace_candidates(ok, flows, details)),
                warnings=warnings, skipped=skips)

